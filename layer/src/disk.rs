//! The disk under the engine: whole sectors, changes gathered and written in a safe order.
//!
//! The engine changes a few bytes at a time, about 13 writes for one small file. Here they wait
//! in memory and go to the disk together, in steps with a barrier after each:
//!
//!  1. content, into places free until now;
//!  2. clusters and records being taken into use (nothing given back yet) and content of places
//!     used before;
//!  3. new records and folder blocks, whose content is on the disk by now;
//!  4. records of files that were there, those that continue another one first;
//!  5. blocks of folders, then records of folders, which make names lead to those records;
//!  6. records no longer used;
//!  7. their places are given back.
//!
//! So wherever the power goes off, a name that was on the disk leads to a file that is whole.
//! After the content everything else is written down in our journal (see `journal`): with it the
//! program finishes the work later. The order is for a computer that does not know the journal.
//! Something given back is not taken again before the giving back has reached the disk.
//!
//! An operation the engine could not finish is undone here whole, as if it never started.

use crate::journal::{check, Change, Journal, ANY};
use fs_ntfs::block_io::BlockIo;
use std::collections::{BTreeMap, HashMap};

/// Whole-sector access to the partition: FSKit's resource, a file descriptor or a test recorder.
pub trait Raw: Send {
    fn read(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String>;
    fn write(&mut self, offset: u64, buf: &[u8]) -> Result<(), String>;
    /// Everything written before this call reaches the disk before anything written after it.
    fn barrier(&mut self) -> Result<(), String>;
}

/// Changes go to the disk when this much of them waits.
const WAITING_LIMIT: usize = 8 << 20;
/// What was read is kept up to this much; the engine reads the same places again and again.
const CACHE_LIMIT: usize = 8 << 20;
/// Reads are made in blocks of at least this much.
const BLOCK: usize = 4096;
/// Content written in pieces this large does not wait.
const LARGE: usize = 64 << 10;
/// The longest single write to the disk.
const WRITE_LIMIT: usize = 1 << 20;

/// Where the volume keeps "in use" bits, one per cluster and one per file record.
#[derive(Default)]
pub struct Map {
    pub record_size: usize,
    pub index_block: usize,
    /// Byte ranges on the disk.
    pub bitmaps: Vec<(u64, u64)>,
    /// Those of them, in order, that have a bit for every cluster, and the size of a cluster.
    pub clusters: Vec<(u64, u64)>,
    pub cluster: u64,
    /// The record of the file table itself.
    pub table: u64,
}

/// The step at which a sector goes to the disk.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Step {
    /// What is no longer used. Least of all: a sector that holds something else goes with that.
    Unused,
    /// Content of files, and everything else nothing leads to yet.
    Content,
    /// The same in a place that was in use already.
    Again,
    /// A record or a folder block not used before.
    New,
    /// A record that continues another one; that one leads to it.
    Extension,
    File,

    Block,
    Folder,
    /// "In use" bits: the added ones before the new records, the removed ones last, on their own.
    Bits,
}

const ORDER: [Step; 9] = [
    Step::Content,
    Step::Again,
    Step::New,
    Step::Extension,
    Step::File,
    Step::Block,
    Step::Folder,
    Step::Unused,
    Step::Bits,
];

#[derive(Clone)]
struct Waiting {
    step: Step,
    data: Vec<u8>,
    /// For `Step::Bits`, what the disk holds now.
    was: Vec<u8>,
}

pub struct Disk<R> {
    pub raw: R,
    pub map: Map,
    pub journal: Option<Journal>,
    size: u64,
    sector: usize,
    waiting: BTreeMap<u64, Waiting>,
    /// How many of them are not content.
    changes: usize,
    /// What waited before the operation that is going on, for the sectors it changed.
    before: Option<HashMap<u64, Option<Waiting>>>,
    /// The operation needs something that was given back and is not on the disk yet.
    pub commit_first: bool,
    /// Where the engine found the last free places, see `BlockIo::searched`.
    searched: [u64; 3],
    /// Clusters taken since the disk was opened, less those given back.
    pub taken: i64,
    /// Content went past the queue and no barrier followed it yet.
    unordered: bool,
    cache: HashMap<u64, Vec<u8>>,
}

impl<R: Raw> Disk<R> {
    pub fn new(raw: R, size: u64, sector: u32) -> Result<Self, String> {
        if !sector.is_power_of_two() || !(512..=65536).contains(&sector) || !size.is_multiple_of(u64::from(sector)) {
            return Err(format!("sector size {sector}, disk size {size}"));
        }
        Ok(Disk {
            raw,
            map: Map::default(),
            journal: None,
            size,
            sector: sector as usize,
            waiting: BTreeMap::new(),
            changes: 0,
            before: None,
            commit_first: false,
            searched: [0; 3],
            taken: 0,
            unordered: false,
            cache: HashMap::new(),
        })
    }

    pub fn sector(&self) -> usize {
        self.sector
    }

    fn check(&self, offset: u64, len: usize) -> Result<(), String> {
        match offset.checked_add(len as u64) {
            Some(end) if end <= self.size => Ok(()),
            _ => Err(format!("{len} bytes at {offset} do not fit in a disk of {}", self.size)),
        }
    }

    /// The disk as it is now, whatever waits here.
    fn read_disk(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        if buf.len() >= LARGE {
            return self.raw.read(offset, buf);
        }
        let block = self.sector.max(BLOCK) as u64;
        let end = offset + buf.len() as u64;
        let mut at = offset / block * block;
        while at < end {
            if !self.cache.contains_key(&at) {
                // The last block of the disk may be short.
                let mut d = vec![0; block.min(self.size - at) as usize];
                self.raw.read(at, &mut d)?;
                if self.cache.len() * block as usize >= CACHE_LIMIT {
                    self.cache.clear();
                }
                self.cache.insert(at, d);
            }
            let d = &self.cache[&at];
            let (a, b) = (at.max(offset), (at + d.len() as u64).min(end));
            buf[(a - offset) as usize..(b - offset) as usize].copy_from_slice(&d[(a - at) as usize..(b - at) as usize]);
            at += block;
        }
        Ok(())
    }

    fn write_disk(&mut self, offset: u64, data: &[u8]) -> Result<(), String> {
        let block = self.sector.max(BLOCK) as u64;
        let mut at = offset / block * block;
        while at < offset + data.len() as u64 {
            self.cache.remove(&at);
            at += block;
        }
        self.raw.write(offset, data)
    }

    /// An operation starts: until `keep` or `undo` only content goes to the disk.
    pub fn begin(&mut self) {
        self.before = Some(HashMap::new());
        self.commit_first = false;
    }

    pub fn keep(&mut self) {
        self.before = None;
    }

    pub fn undo(&mut self) {
        // What the operation has taken is free again.
        self.searched[2] = 0;
        for (at, w) in self.before.take().into_iter().flatten() {
            self.wait(at, w);
        }
    }

    /// Enough waits for a commit: memory is short, or the journal, where one more operation has
    /// to fit too.
    pub fn is_full(&self) -> bool {
        let room = self.journal.as_ref().map_or(usize::MAX, |j| j.room() / 4 * 3);
        self.waiting.len() * self.sector >= WAITING_LIMIT || self.changes >= room
    }

    /// Everything the engine changed is on the disk when this returns. After an error it all
    /// still waits: the disk may hold a part of it, and every step can be repeated.
    pub fn commit(&mut self) -> Result<(), String> {
        let mut waiting = std::mem::take(&mut self.waiting);
        let done = self.write_out(&mut waiting);
        match done {
            Ok(()) => self.changes = 0,
            Err(_) => {
                self.changes = waiting.values().filter(|w| w.step != Step::Content).count();
                self.waiting = waiting;
                // Some of it may be there: a barrier comes before the journal is written again.
                self.unordered = true;
            }
        }
        done
    }

    /// Whether the cluster at `at` was in use before these changes, and whether it is after them.
    fn in_use(&mut self, at: u64, waiting: &BTreeMap<u64, Waiting>) -> Result<(bool, bool), String> {
        let bit = at / self.map.cluster;
        let mut byte = bit / 8;
        for i in 0..self.map.clusters.len() {
            let (from, to) = self.map.clusters[i];
            if byte >= to - from {
                byte -= to - from;
                continue;
            }
            let place = from + byte;
            let sector = place / self.sector as u64 * self.sector as u64;
            let skip = (place - sector) as usize;
            let (was, is) = match waiting.get(&sector) {
                Some(w) if w.step == Step::Bits => (w.was[skip], w.data[skip]),
                _ => {
                    let mut b = [0];
                    self.read_on_disk(place, &mut b)?;
                    (b[0], b[0])
                }
            };
            return Ok((was >> (bit % 8) & 1 == 1, is >> (bit % 8) & 1 == 1));
        }
        Ok((true, true))
    }

    /// Tells content of places used before from the rest, and drops what lies in places given
    /// back: nothing will lead there. Places marked free all along are not in the journal, for
    /// something else may be written there before the next record.
    fn sort_out(&mut self, waiting: &mut BTreeMap<u64, Waiting>) -> Result<(), String> {
        if self.map.clusters.is_empty() {
            return Ok(());
        }
        let (mut cluster, mut used) = (u64::MAX, (true, true));
        let all: Vec<u64> = waiting
            .iter()
            .filter(|(_, w)| w.step != Step::Bits)
            .map(|(&at, _)| at)
            .collect();
        for at in all {
            if at / self.map.cluster != cluster {
                cluster = at / self.map.cluster;
                used = self.in_use(at, waiting)?;
            }
            let w = waiting.get_mut(&at).expect("just listed");
            match used {
                (true, false) => drop(waiting.remove(&at)),
                (false, false) => w.step = Step::Content,
                (true, true) if w.step == Step::Content => w.step = Step::Again,
                _ => {}
            }
        }
        // Content in a used place may stay out of a journal too short for it: then it is on the
        // disk before the journal tells of the files it belongs to.
        let room = self.journal.as_ref().map_or(0, Journal::room);
        if waiting.values().filter(|w| w.step != Step::Content).count() > room {
            let again = waiting.values_mut().filter(|w| w.step == Step::Again);
            again.for_each(|w| w.step = Step::Content);
        }
        Ok(())
    }

    /// Content first is in its place, now everything else is written down.
    fn write_down(&mut self, waiting: &BTreeMap<u64, Waiting>) -> Result<(), String> {
        let Some(mut journal) = self.journal.take() else {
            return Ok(());
        };
        let mut done = Ok(());
        let count = waiting.values().filter(|w| w.step != Step::Content).count();
        if count > journal.room() {
            done = journal.erase(&mut self.raw);
        } else if count > 0 {
            let mut changes = Vec::new();
            for (&at, w) in waiting.iter().filter(|(_, w)| w.step != Step::Content) {
                // Large content goes past the queue and may be there before the next record.
                let mut before = ANY;
                if w.step != Step::Again {
                    let mut old = vec![0; self.sector];
                    self.read_disk(at, &mut old)?;
                    // The bits taken into use are there before the ones given back are cleared.
                    let between = w.was.iter().zip(&w.data).map(|(o, n)| o | n).collect::<Vec<_>>();
                    before = [check(&old), check(&between)];
                }
                changes.push(Change {
                    at,
                    new: w.data.clone(),
                    before,
                });
            }
            done = journal.write(&mut self.raw, &changes).and_then(|()| self.raw.barrier());
        }
        self.journal = Some(journal);
        done
    }

    /// Changes found in the journal after a power cut wait again; `commit` finishes them.
    pub fn take_up(&mut self, changes: Vec<Change>) {
        for c in changes {
            let step = Step::Again;
            self.wait(
                c.at,
                Some(Waiting {
                    step,
                    data: c.new,
                    was: Vec::new(),
                }),
            );
        }
    }

    fn write_out(&mut self, waiting: &mut BTreeMap<u64, Waiting>) -> Result<(), String> {
        self.sort_out(waiting)?;
        let waiting = &*waiting;
        for step in ORDER {
            if step == Step::Again {
                self.write_down(waiting)?;
            }
            let mut run: Vec<u8> = Vec::new();
            let (mut start, mut wrote) = (0, false);
            for (&at, w) in waiting {
                let mut data = std::borrow::Cow::Borrowed(&w.data);
                match (w.step, step) {
                    (Step::Bits, Step::Again) => data.to_mut().iter_mut().zip(&w.was).for_each(|(n, o)| *n |= o),
                    (Step::Bits, Step::Bits) if w.was.iter().zip(&w.data).all(|(o, n)| o & !n == 0) => continue,
                    (a, b) if a == b => {}
                    _ => continue,
                }
                if !run.is_empty() && (at != start + run.len() as u64 || run.len() >= WRITE_LIMIT) {
                    self.write_disk(start, &run)?;
                    run.clear();
                }
                if run.is_empty() {
                    start = at;
                }
                run.extend_from_slice(&data);
                wrote = true;
            }
            if wrote {
                self.write_disk(start, &run)?;
            }
            if wrote || (step == Step::Content && self.unordered) {
                self.raw.barrier()?;
                self.unordered = false;
            }
        }
        Ok(())
    }

    /// The sector as the engine left it: waiting here or read from the disk.
    fn sector_at(&mut self, at: u64) -> Result<Vec<u8>, String> {
        if let Some(w) = self.waiting.get(&at) {
            return Ok(w.data.clone());
        }
        let mut d = vec![0; self.sector];
        self.read_disk(at, &mut d)?;
        Ok(d)
    }

    /// The step for a whole record or folder block; `Content` for anything else.
    fn step_of(&mut self, offset: u64, buf: &[u8]) -> Result<Step, String> {
        // The last test keeps out content that only looks like a folder block or a record.
        let words = buf.len() / 512 + 1;
        if buf.starts_with(b"INDX") && buf.len() == self.map.index_block && usize::from(buf[6]) == words {
            let mut now = [0; 4];
            self.read_on_disk(offset, &mut now)?;
            let new = !now.starts_with(b"INDX");
            return Ok(if new { Step::New } else { Step::Block });
        }
        if !buf.starts_with(b"FILE") || buf.len() != self.map.record_size || usize::from(buf[6]) != words {
            return Ok(Step::Content);
        }
        if buf[0x16] & 1 == 0 {
            return Ok(Step::Unused);
        }
        let mut now = [0; 0x17];
        self.read_on_disk(offset, &mut now)?;
        Ok(if !now.starts_with(b"FILE") || now[0x16] & 1 == 0 {
            Step::New
        } else if buf[0x20..0x26] != [0; 6] || offset == self.map.table {
            // The table tells where its own new part is, and records there may continue others.
            Step::Extension
        } else if buf[0x16] & 2 != 0 {
            Step::Folder
        } else {
            Step::File
        })
    }

    fn put(&mut self, at: u64, from: usize, part: &[u8], step: Step) -> Result<(), String> {
        let whole = part.len() == self.sector;
        let mut data = if whole && step != Step::Bits {
            vec![0; self.sector]
        } else {
            self.sector_at(at)?
        };
        let old = self.waiting.get(&at);
        if step == Step::Bits {
            let was = match old {
                Some(w) if w.step == Step::Bits => w.was.clone(),
                // The place has just become a bitmap: the disk holds no bits there yet.
                Some(_) => vec![0; self.sector],
                None => data.clone(),
            };
            if part
                .iter()
                .enumerate()
                .any(|(i, n)| n & !data[from + i] & was[from + i] != 0)
            {
                self.commit_first = true;
                return Err("given back and not on the disk yet".into());
            }
            data[from..from + part.len()].copy_from_slice(part);
            self.wait(at, Some(Waiting { step, data, was }));
            return Ok(());
        }
        // Several records in one sector, or a part of a record: the sector keeps the later step.
        let step = match old {
            Some(w) if !whole => w.step.max(step),
            _ => step,
        };
        data[from..from + part.len()].copy_from_slice(part);
        self.wait(
            at,
            Some(Waiting {
                step,
                data,
                was: Vec::new(),
            }),
        );
        Ok(())
    }

    /// How many clusters more are in use with this sector than without it.
    fn takes(&self, at: u64, w: &Waiting) -> i64 {
        if w.step != Step::Bits || !self.map.clusters.iter().any(|&(from, to)| (from..to).contains(&at)) {
            return 0;
        }
        let ones = |bytes: &[u8]| bytes.iter().map(|b| i64::from(b.count_ones())).sum::<i64>();
        ones(&w.data) - ones(&w.was)
    }

    fn wait(&mut self, at: u64, w: Option<Waiting>) {
        let counts = |w: &Waiting| (w.step != Step::Content) as usize;
        self.changes += w.as_ref().map_or(0, counts);
        self.taken += w.as_ref().map_or(0, |w| self.takes(at, w));
        let old = match w {
            Some(w) => self.waiting.insert(at, w),
            None => self.waiting.remove(&at),
        };
        self.changes -= old.as_ref().map_or(0, counts);
        self.taken -= old.as_ref().map_or(0, |w| self.takes(at, w));
        if let Some(before) = &mut self.before {
            before.entry(at).or_insert(old);
        }
    }

    /// Content goes to the disk at once: nothing leads to it yet, or it is the file's own place.
    fn write_content(&mut self, at: u64, data: &[u8]) -> Result<(), String> {
        self.write_disk(at, data)?;
        self.unordered = true;
        let old: Vec<u64> = self
            .waiting
            .range(at..at + data.len() as u64)
            .map(|(&k, _)| k)
            .collect();
        old.into_iter().for_each(|k| self.wait(k, None));
        Ok(())
    }

    /// One long operation must not fill the memory with content.
    fn spill_content(&mut self) -> Result<(), String> {
        let all: Vec<(u64, Vec<u8>)> = self
            .waiting
            .iter()
            .filter(|(_, w)| w.step == Step::Content)
            .map(|(&at, w)| (at, w.data.clone()))
            .collect();
        let mut run: (u64, Vec<u8>) = (0, Vec::new());
        for (at, data) in all {
            if at != run.0 + run.1.len() as u64 || run.1.len() >= WRITE_LIMIT {
                if !run.1.is_empty() {
                    self.write_content(run.0, &run.1)?;
                }
                run = (at, Vec::new());
            }
            run.1.extend_from_slice(&data);
        }
        if run.1.is_empty() {
            Ok(())
        } else {
            self.write_content(run.0, &run.1)
        }
    }
}

impl<R: Raw> BlockIo for Disk<R> {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        self.check(offset, buf.len())?;
        if buf.is_empty() {
            return Ok(());
        }
        self.read_on_disk(offset, buf)?;
        let s = self.sector as u64;
        let (from, end) = (offset / s * s, offset + buf.len() as u64);
        let to = end.div_ceil(s) * s;
        for (&at, w) in self.waiting.range(from..to) {
            let (a, b) = (at.max(offset), (at + s).min(end));
            buf[(a - offset) as usize..(b - offset) as usize]
                .copy_from_slice(&w.data[(a - at) as usize..(b - at) as usize]);
        }
        Ok(())
    }

    fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
        self.check(offset, buf.len())?;
        let (s, end) = (self.sector as u64, offset + buf.len() as u64);
        let step = if self.map.bitmaps.iter().any(|&(a, b)| offset < b && end > a) {
            Step::Bits
        } else {
            self.step_of(offset, buf)?
        };
        let mut at = offset / s * s;
        while at < end {
            if step == Step::Content && at >= offset && (end - at) as usize >= LARGE {
                let n = ((end - at) as usize).min(WRITE_LIMIT) / self.sector * self.sector;
                self.write_content(at, &buf[(at - offset) as usize..(at - offset) as usize + n])?;
                at += n as u64;
                continue;
            }
            let (a, b) = (at.max(offset), (at + s).min(end));
            self.put(
                at,
                (a - at) as usize,
                &buf[(a - offset) as usize..(b - offset) as usize],
                step,
            )?;
            at += s;
        }
        if step == Step::Content && self.waiting.len() * self.sector >= 2 * WAITING_LIMIT {
            self.spill_content()?;
        }
        Ok(())
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn holds_back(&self) -> bool {
        true
    }

    fn searched(&mut self) -> Option<&mut [u64; 3]> {
        Some(&mut self.searched)
    }

    fn read_on_disk(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        self.check(offset, buf.len())?;
        let s = self.sector as u64;
        let (from, end) = (offset / s * s, offset + buf.len() as u64);
        let to = end.div_ceil(s) * s;
        if from == offset && to == end {
            return self.read_disk(offset, buf);
        }
        let mut whole = vec![0; (to - from) as usize];
        self.read_disk(from, &mut whole)?;
        let skip = (offset - from) as usize;
        buf.copy_from_slice(&whole[skip..skip + buf.len()]);
        Ok(())
    }

    /// The engine asks for order here. The steps give it.
    fn sync(&mut self) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Ram(Vec<u8>, Vec<String>);
    impl Raw for Ram {
        fn read(&mut self, o: u64, b: &mut [u8]) -> Result<(), String> {
            assert!(o % 4096 == 0 && b.len() % 4096 == 0, "not whole sectors");
            b.copy_from_slice(&self.0[o as usize..o as usize + b.len()]);
            Ok(())
        }
        fn write(&mut self, o: u64, b: &[u8]) -> Result<(), String> {
            assert!(o % 4096 == 0 && b.len() % 4096 == 0, "not whole sectors");
            self.0[o as usize..o as usize + b.len()].copy_from_slice(b);
            self.1.push(format!("{}+{}", o / 4096, b.len() / 4096));
            Ok(())
        }
        fn barrier(&mut self) -> Result<(), String> {
            self.1.push("|".into());
            Ok(())
        }
    }

    fn disk_of(mb: usize, record_size: usize) -> Disk<Ram> {
        let mut d = Disk::new(Ram(vec![0; mb << 20], vec![]), (mb as u64) << 20, 4096).unwrap();
        d.map = Map {
            record_size,
            index_block: 4096,
            bitmaps: vec![(10 * 4096, 11 * 4096)],
            ..Map::default()
        };
        d
    }
    fn disk() -> Disk<Ram> {
        disk_of(1, 4096)
    }

    fn index() -> Vec<u8> {
        let mut r = vec![0; 4096];
        r[..4].copy_from_slice(b"INDX");
        r[6] = 9;
        r
    }
    fn record(size: usize, used: bool, folder: bool) -> Vec<u8> {
        let mut r = vec![0; size];
        r[..4].copy_from_slice(b"FILE");
        r[6] = (size / 512 + 1) as u8;
        r[0x16] = used as u8 | (folder as u8) << 1;
        r
    }

    #[test]
    fn bytes_become_whole_sectors() {
        let mut d = disk();
        d.write_all_at(4090, &[1; 10]).unwrap();
        d.write_all_at(8192, &[2; 4096]).unwrap();
        let mut b = [9; 14];
        d.read_exact_at(4088, &mut b).unwrap();
        assert_eq!(b, [0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0], "a read sees what waits");
        assert!(d.raw.1.is_empty(), "little waits, nothing is written");
        d.commit().unwrap();
        d.commit().unwrap();
        assert_eq!(d.raw.1, ["0+3", "|"]);
        assert_eq!(
            (d.raw.0[4089], d.raw.0[4090], d.raw.0[4099], d.raw.0[4100]),
            (0, 1, 1, 0)
        );
        assert!(d.write_all_at((1 << 20) - 1, &[0; 2]).is_err(), "past the end");
    }

    #[test]
    fn steps_go_in_order() {
        let mut d = disk();
        for at in [20, 22, 24, 26, 28] {
            d.write_all_at(at * 4096, &record(4096, true, at == 28)).unwrap();
        }
        d.map.table = 26 * 4096;
        d.write_all_at(30 * 4096, &index()).unwrap();
        d.write_all_at(10 * 4096, &[0b0011]).unwrap();
        d.commit().unwrap();
        assert_eq!(
            d.raw.1,
            ["10+1", "|", "20+1", "22+1", "24+1", "26+1", "28+1", "30+1", "|"],
            "new things go first"
        );
        d.raw.1.clear();

        d.write_all_at(28 * 4096, &record(4096, true, true)).unwrap();
        d.write_all_at(24 * 4096, &record(4096, false, false)).unwrap();
        d.write_all_at(30 * 4096, &index()).unwrap();
        d.write_all_at(20 * 4096, &record(4096, true, false)).unwrap();
        d.write_all_at(10 * 4096, &[0b0110]).unwrap();
        let mut more = record(4096, true, false);
        more[0x20] = 7;
        d.write_all_at(22 * 4096, &more).unwrap();
        // The table tells where its new part is before a file goes on there.
        d.write_all_at(26 * 4096, &record(4096, true, false)).unwrap();
        d.write_all_at(40 * 4096, &[5; 100]).unwrap();
        d.write_all_at(41 * 4096, b"INDX is how this text begins").unwrap();
        d.commit().unwrap();
        assert_eq!(
            d.raw.1,
            [
                "40+2", "|", "10+1", "|", "22+1", "26+1", "|", "20+1", "|", "30+1", "|", "28+1", "|", "24+1", "|",
                "10+1", "|"
            ]
        );
        assert_eq!(d.raw.0[10 * 4096], 0b0110);
    }

    #[test]
    fn records_that_share_a_sector_go_with_the_one_that_matters() {
        let mut d = disk_of(1, 1024);
        d.write_all_at(20 * 4096, &record(1024, true, false)).unwrap();
        d.commit().unwrap();
        d.raw.1.clear();
        d.write_all_at(20 * 4096 + 1024, &record(1024, true, false)).unwrap();
        d.write_all_at(20 * 4096, &record(1024, false, false)).unwrap();
        d.write_all_at(30 * 4096, &index()).unwrap();
        d.commit().unwrap();
        assert_eq!(
            d.raw.1,
            ["20+1", "30+1", "|"],
            "the new record does not wait for the unused one"
        );
    }

    #[test]
    fn what_is_given_back_is_not_taken_before_it_reached_the_disk() {
        let mut d = disk();
        d.write_all_at(10 * 4096, &[0b1111]).unwrap();
        d.commit().unwrap();
        d.raw.1.clear();
        d.write_all_at(10 * 4096, &[0b1011]).unwrap();
        d.write_all_at(10 * 4096, &[0b1_1011]).unwrap();
        assert!(d.write_all_at(10 * 4096, &[0b1_1111]).is_err() && d.commit_first);
        d.commit().unwrap();
        assert_eq!(d.raw.1, ["10+1", "|", "10+1", "|"]);
        assert_eq!(d.raw.0[10 * 4096], 0b1_1011);
        d.write_all_at(10 * 4096, &[0b1_1111]).unwrap();
        d.commit().unwrap();
        assert_eq!(d.raw.0[10 * 4096], 0b1_1111);
    }

    #[test]
    fn a_new_place_for_bits() {
        let mut d = disk();
        d.raw.0[12 * 4096] = 0xff;
        d.write_all_at(12 * 4096, &[0; 4096]).unwrap();
        d.map.bitmaps.push((12 * 4096, 13 * 4096));
        d.write_all_at(12 * 4096, &[1]).unwrap();
        d.commit().unwrap();
        assert_eq!(
            (d.raw.0[12 * 4096], d.raw.1.join(" ")),
            (1, "12+1 |".into()),
            "what was there before is not bits"
        );
    }

    #[test]
    fn giving_back_a_large_file_waits_too() {
        let mut d = disk_of(2, 4096);
        d.map.bitmaps = vec![(10 * 4096, 60 * 4096)];
        d.raw.0[10 * 4096..60 * 4096].fill(0xff);
        d.write_all_at(10 * 4096, &[0; 100_000]).unwrap();
        assert!(d.raw.1.is_empty(), "the clusters are still the file's on the disk");
        assert!(d.write_all_at(10 * 4096, &[1]).is_err() && d.commit_first);
    }

    #[test]
    fn an_operation_is_undone_whole() {
        let mut d = disk();
        d.write_all_at(0, &[1; 10]).unwrap();
        d.begin();
        d.write_all_at(5, &[2; 10]).unwrap();
        d.write_all_at(8192, &[2]).unwrap();
        d.undo();
        let mut b = [0; 12];
        d.read_exact_at(0, &mut b).unwrap();
        assert_eq!(b, [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0]);
        d.commit().unwrap();
        assert_eq!(d.raw.1, ["0+1", "|"]);
    }

    #[test]
    fn large_content_does_not_wait() {
        let mut d = disk();
        let mut b = [0; 4];
        d.read_exact_at(50 * 4096, &mut b).unwrap();
        d.write_all_at(50 * 4096, &[1; 4096]).unwrap();
        d.write_all_at(50 * 4096, &[9; 48 * 4096]).unwrap();
        d.read_exact_at(50 * 4096, &mut b).unwrap();
        assert_eq!(b, [9; 4], "a read sees it");
        d.commit().unwrap();
        assert_eq!(d.raw.1, ["50+48", "|"], "a barrier follows, though nothing else waited");
        assert!(d.raw.0[50 * 4096..50 * 4096 + 48 * 4096].iter().all(|&b| b == 9));
    }

    #[test]
    fn one_long_operation_does_not_fill_the_memory() {
        let mut d = disk_of(64, 4096);
        d.begin();
        for at in 100..15_000u64 {
            d.write_all_at(at * 4096, &[7; 4096]).unwrap();
            assert!(d.waiting.len() * 4096 <= 2 * WAITING_LIMIT);
        }
        d.keep();
        d.commit().unwrap();
        assert!(d.raw.0[100 * 4096..15_000 * 4096].iter().all(|&b| b == 7));
    }
}
