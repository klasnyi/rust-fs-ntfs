//! The volume gets another size, and every file stays.
//!
//! Smaller: whatever lies past the new end goes to free places before it, one file after another; then the first sector tells of
//! the new size, and then the map of used places becomes shorter. Larger: the map becomes longer, then the first sector tells of it.
//! So wherever the power goes off, the map is never too short: Windows does not open such a disk (seen 30.12.2026). A map that
//! was left too long is cut when the volume is opened (`settle`).
//!
//! A new place is marked as used in the same change that leads to it: Windows, mending a disk, writes over what is marked as free.
//!
//! The beginning of the table of files, the log and what Windows keeps of earlier states of files stay where they are.

use crate::disk::{Disk, Raw};
use crate::holes::Holes;
use crate::volume::{Result, Volume};
use fs_ntfs::attr_io::{self, AttrType};
use fs_ntfs::block_io::BlockIo;
use fs_ntfs::data_runs::{self, DataRun};
use fs_ntfs::error::Error;
use fs_ntfs::mft_io::{self, BootParams};
use fs_ntfs::{attr_resize, bitmap, mft_bitmap, mft_inventory};

/// So much is moved in one change at most, and no more than this waits to be written down.
const STEP: u64 = 1 << 30;
/// The table of files is read in pieces of this length.
const READ: u64 = 1 << 20;
const MB: u64 = 1 << 20;

const TABLE: u64 = 0;
const COPY: u64 = 1;
const LOG: u64 = 2;
const MAP: u64 = 6;
const BOOT: u64 = 7;
const BAD: u64 = 8;
/// In the name of a file with earlier states of others. Windows knows its place by itself and loses them all if it moves (seen
/// 30.12.2026).
const SNAPSHOTS: &str = "{3808876b-c176-4e48-b7ae-04046e6cc752}";

/// What does not let the volume be smaller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wall {
    Files = 1,
    System = 2,
    Snapshots = 3,
}

/// Lengths of the partition, in bytes.
#[derive(Clone, Copy, Debug)]
pub struct Room {
    pub least: u64,
    pub now: u64,
    pub wall: Wall,
}

#[derive(Clone, Copy, Debug)]
pub struct Resized {
    pub size: u64,
    pub moved: u64,
}

/// Something of a file that lies outside its record, or a part of it.
struct Part {
    record: u64,
    /// Which attribute of the record it is, and of what kind.
    nth: usize,
    kind: u32,
    /// The file it belongs to.
    file: u64,
    /// In a record that continues that of the file.
    is_more: bool,
    /// Blocks come in so many at least: a record of the table may be longer than a block, and lies in one piece.
    whole: bool,
    runs: Vec<DataRun>,
    /// So many bytes the list of its places may take.
    room: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Move {
    from: u64,
    to: u64,
    length: u64,
}

struct Survey {
    boot: BootParams,
    /// Clusters now, and how many of them are used.
    all: u64,
    used: u64,
    map: Vec<u8>,
    /// Where what never moves ends.
    system: u64,
    snapshots: u64,
    /// The places of the map itself: how much of it is needed depends on the size.
    own: Vec<DataRun>,
    copy: Vec<DataRun>,
}

fn u32_at(r: &[u8], at: usize) -> usize {
    r.get(at..at + 4)
        .map_or(0, |b| u32::from_le_bytes(b.try_into().expect("4 bytes")) as usize)
}

fn end(runs: &[DataRun]) -> u64 {
    let ends = runs.iter().filter_map(|r| Some(r.lcn?.saturating_add(r.length)));
    ends.max().unwrap_or(0)
}

fn length(runs: &[DataRun]) -> u64 {
    runs.iter().fold(0, |n, r| n.saturating_add(r.length))
}

/// The places that hold the first `count` clusters of it.
fn cut(runs: &[DataRun], count: u64) -> Vec<DataRun> {
    let some = runs.iter().filter(|r| r.starting_vcn < count);
    some.map(|r| DataRun {
        length: r.length.min(count - r.starting_vcn),
        ..*r
    })
    .collect()
}

/// The list of places after some of it has moved.
fn moved(runs: &[DataRun], moves: &[Move]) -> Vec<DataRun> {
    let mut out: Vec<DataRun> = Vec::new();
    let mut add = |lcn: Option<u64>, length: u64| {
        if length == 0 {
            return;
        }
        let vcn = out.last().map_or(0, |l| l.starting_vcn + l.length);
        match out.last_mut() {
            Some(l) if l.lcn.is_some() && l.lcn.map(|at| at + l.length) == lcn => l.length += length,
            _ => out.push(DataRun {
                starting_vcn: vcn,
                length,
                lcn,
            }),
        }
    };
    for r in runs {
        let Some(lcn) = r.lcn else {
            add(None, r.length);
            continue;
        };
        let (mut at, last) = (lcn, lcn + r.length);
        while at < last {
            let next = moves.iter().find(|m| (m.from..m.from + m.length).contains(&at));
            let Some(m) = next else {
                let before = moves
                    .iter()
                    .map(|m| m.from)
                    .filter(|&f| f > at && f < last)
                    .min()
                    .unwrap_or(last);
                add(Some(at), before - at);
                at = before;
                continue;
            };
            let n = (m.from + m.length).min(last) - at;
            add(Some(m.to + at - m.from), n);
            at += n;
        }
    }
    out
}

/// Another list of places in the attribute, and other lengths of it: allocated, of the data, of what has been written.
fn put(r: &mut [u8], nth: usize, runs: &[DataRun], lengths: Option<[u64; 3]>) -> Result<()> {
    let a = attr_io::iter_attributes(r)
        .nth(nth)
        .ok_or_else(|| Error::io("the attribute is gone"))?;
    let head = usize::from(
        a.non_resident_mapping_pairs_offset
            .ok_or_else(|| Error::io("the attribute is another one"))?,
    );
    let mut new = r[a.attr_offset..a.attr_offset + head].to_vec();
    if let Some([allocated, data, written]) = lengths {
        let last = length(runs).wrapping_sub(1);
        for (at, value) in [(0x18, last), (0x28, allocated), (0x30, data), (0x38, written)] {
            new[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
    }
    new.extend(data_runs::encode_runs(runs)?);
    new.resize(new.len().next_multiple_of(8), 0);
    let n = new.len() as u32;
    new[4..8].copy_from_slice(&n.to_le_bytes());
    attr_resize::replace_attribute(r, a.attr_offset, &new)
}

/// Everything in the record that lies outside it.
fn parts_in(number: u64, r: &[u8], cluster: u64) -> Result<Vec<Part>> {
    let owner = r
        .get(0x20..0x26)
        .map_or(0, |b| b.iter().rev().fold(0, |n, &b| n << 8 | u64::from(b)));
    // A part of the table itself tells of record 0 only by the number of times that one was used.
    let is_more = r.get(0x20..0x28).is_some_and(|b| b != [0; 8]);
    let spare = u32_at(r, 0x1C).saturating_sub(u32_at(r, 0x18)) / 8 * 8;
    let mut out = Vec::new();
    for (nth, a) in attr_io::iter_attributes(r).enumerate().filter(|(_, a)| !a.is_resident) {
        let head = usize::from(a.non_resident_mapping_pairs_offset.unwrap_or(0));
        let list = r.get(a.attr_offset + head..a.attr_offset + a.attr_length);
        let list = list.ok_or_else(|| Error::io(format!("the record {number} is damaged")))?;
        out.push(Part {
            record: number,
            nth,
            kind: a.type_code,
            file: if is_more { owner } else { number },
            is_more,
            whole: number == TABLE && cluster < r.len() as u64,
            runs: data_runs::decode_runs(list)?,
            room: list.len() + spare,
        });
    }
    Ok(out)
}

/// Goes through every record in use. One that cannot be read stops it: nobody knows what it tells of.
fn each_record<R: Raw>(d: &mut Disk<R>, f: &mut dyn FnMut(&mut Disk<R>, u64, &[u8]) -> Result<()>) -> Result<()> {
    let (boot, count) = mft_inventory::mft_slot_count_io(d)?;
    let in_use = mft_bitmap::locate_io(d)?;
    let size = boot.file_record_size;
    let many = (READ / size).max(1);
    let mut first = 0;
    while first < count {
        let n = many.min(count - first);
        let at = mft_io::mft_record_offset_io(d, &boot, first)?;
        let last = mft_io::mft_record_offset_io(d, &boot, first + n - 1)?;
        let mut all = vec![0; (n * size) as usize];
        if last.wrapping_sub(at) == (n - 1) * size {
            d.read_exact_at(at, &mut all)?;
        }
        for (number, r) in (first..).zip(all.chunks_exact_mut(size as usize)) {
            // Its own number is there too: the piece may not lie in a row after all.
            let is_it = r.starts_with(b"FILE")
                && mft_io::apply_fixup_on_read(r, boot.bytes_per_sector).is_ok()
                && u32_at(r, 0x2C) as u64 == number & 0xFFFF_FFFF;
            if is_it {
                if mft_io::record_flags(r) & 1 == 1 {
                    f(d, number, r)?;
                }
            } else if mft_bitmap::is_allocated_io(d, &in_use, number)? {
                let (_, r) = mft_io::read_mft_record_io(d, number)?;
                f(d, number, &r)?;
            }
        }
        first += n;
    }
    Ok(())
}

fn holds_snapshots(r: &[u8]) -> bool {
    let names = attr_io::iter_attributes(r).filter(|a| a.type_code == AttrType::FileName as u32);
    names.into_iter().any(|a| {
        let at = a.attr_offset + usize::from(a.resident_value_offset.unwrap_or(0));
        let count = r.get(at + 64).map_or(0, |&n| usize::from(n));
        let name = r.get(at + 66..at + 66 + 2 * count).unwrap_or_default();
        let units: Vec<u16> = name.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
        String::from_utf16_lossy(&units).to_lowercase().contains(SNAPSHOTS)
    })
}

fn clusters(boot: &BootParams, sectors: u64) -> u64 {
    sectors / boot.sectors_per_cluster
}

/// The bits of the map for so many clusters go in words of 8 bytes.
fn map_bytes(all: u64) -> u64 {
    all.div_ceil(64) * 8
}

impl Survey {
    fn of<R: Raw>(d: &mut Disk<R>) -> Result<Self> {
        let boot = mft_io::read_boot_params_io(d)?;
        if d.sector() != 512 || boot.bytes_per_sector != 512 {
            return Err(Error::refused("sectors of another size"));
        }
        let all = clusters(&boot, boot.total_sectors);
        let map = bitmap::locate_bitmap_io(d)?;
        let bits = bitmap::read_range_io(d, &map, 0, all)?;
        let used = Holes::used(&bits, all);
        let mut s = Survey {
            boot,
            all,
            used,
            map: bits,
            system: 0,
            snapshots: 0,
            own: Vec::new(),
            copy: Vec::new(),
        };
        each_record(d, &mut |d, number, r| {
            for p in parts_in(number, r, s.boot.cluster_size)? {
                s.note(d, p, r)?;
            }
            Ok(())
        })?;
        Ok(s)
    }

    fn note<R: Raw>(&mut self, d: &mut Disk<R>, p: Part, r: &[u8]) -> Result<()> {
        let end = end(&p.runs);
        // Whatever is moved goes to places marked as free: nothing may lie there.
        let mut used = p.runs.iter().filter_map(|r| Some((r.lcn?, r.length)));
        if end > self.all || !used.all(|(at, n)| Holes::is_used(&self.map, at, n)) {
            return Err(Error::refused(format!(
                "the places of record {} are not marked as used",
                p.record
            )));
        }
        match p.file {
            BAD if end > 0 => return Err(Error::refused("the disk has bad places")),
            // The first sector tells where the table begins; it tells of the rest itself.
            TABLE if !p.is_more => self.system = self.system.max(p.first_of_table()),
            TABLE | LOG | BOOT => self.system = self.system.max(end),
            MAP => self.own = p.runs,
            COPY => self.copy = p.runs,
            _ if end > self.snapshots => {
                let is_first = p.file == p.record;
                let mine = is_first && holds_snapshots(r)
                    || !is_first && holds_snapshots(&mft_io::read_mft_record_io(d, p.file)?.1);
                if mine {
                    self.snapshots = end;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// The end of what never moves, for a volume of so many clusters.
    fn wall(&self, all: u64) -> u64 {
        let own = cut(&self.own, map_bytes(all).div_ceil(self.boot.cluster_size));
        self.system.max(self.snapshots).max(end(&own))
    }

    /// The files that lie past `all`, by their records, and how many clusters of them; `None` if they do not fit before it.
    fn far<R: Raw>(&self, d: &mut Disk<R>, all: u64) -> Result<Option<(Vec<u64>, u64)>> {
        let mut holes = Holes::new(&self.map, all);
        if self.wall(all) > all || end(&self.copy) > all && holes.one(length(&self.copy)).is_none() {
            return Ok(None);
        }
        let (mut some, mut count, mut fits) = (Vec::new(), 0, true);
        each_record(d, &mut |_, number, r| {
            if !fits {
                return Ok(());
            }
            for p in parts_in(number, r, self.boot.cluster_size)?
                .into_iter()
                .filter(|p| p.moves() && end(&p.runs) > all)
            {
                match p.steps(&mut holes, all, self.boot.cluster_size)? {
                    Some(steps) => count += steps.iter().flatten().map(|m| m.length).sum::<u64>(),
                    None => fits = false,
                }
                if some.last() != Some(&number) {
                    some.push(number);
                }
            }
            Ok(())
        })?;
        Ok(fits.then_some((some, count)))
    }
}

impl Part {
    fn moves(&self) -> bool {
        ![COPY, LOG, MAP, BOOT, BAD].contains(&self.file) && (self.file != TABLE || !self.is_more)
    }

    /// Where the first piece of the table itself ends; its other attribute is the map of its records.
    fn first_of_table(&self) -> u64 {
        if self.kind == AttrType::Data as u32 {
            end(&self.runs[..self.runs.len().min(1)])
        } else {
            0
        }
    }

    /// What goes where, change by change; `None` if there is no place for it, or no room in its record to tell of so many pieces.
    fn steps(&self, holes: &mut Holes, all: u64, cluster: u64) -> Result<Option<Vec<Vec<Move>>>> {
        let most = (STEP / cluster).max(1);
        let mut steps = vec![Vec::new()];
        let mut left = most;
        for r in &self.runs {
            let Some(lcn) = r.lcn.filter(|at| at + r.length > all) else {
                continue;
            };
            let mut from = if self.whole { lcn } else { lcn.max(all) };
            let count = lcn + r.length - from;
            let pieces = if self.whole {
                holes.one(count).map(|at| vec![(at, count)])
            } else {
                holes.take(count)
            };
            let Some(pieces) = pieces else {
                return Ok(None);
            };
            for (mut to, mut count) in pieces {
                while count > 0 {
                    let length = count.min(left);
                    steps.last_mut().expect("never empty").push(Move { from, to, length });
                    (from, to, count, left) = (from + length, to + length, count - length, left - length);
                    if left == 0 {
                        steps.push(Vec::new());
                        left = most;
                    }
                }
            }
        }
        steps.retain(|s| !s.is_empty());
        let mut runs = self.runs.clone();
        for s in &steps {
            runs = moved(&runs, s);
            if data_runs::encode_runs(&runs)?.len().next_multiple_of(8) > self.room {
                return Ok(None);
            }
        }
        Ok(Some(steps))
    }
}

/// The map and the list of bad places are as long as a volume of `all` clusters needs; `more`: free places the map takes for that.
fn fit_map<R: Raw>(d: &mut Disk<R>, all: u64, more: &[(u64, u64)]) -> Result<()> {
    let boot = mft_io::read_boot_params_io(d)?;
    let cluster = boot.cluster_size;
    let map = bitmap::locate_bitmap_io(d)?;
    let (_, r) = mft_io::read_mft_record_io(d, MAP)?;
    let is_map = |r: &[u8], a: &attr_io::AttrLocation| {
        !a.is_resident && a.type_code == AttrType::Data as u32 && attr_io::attr_name_equals(r, a, "")
    };
    let nth = attr_io::iter_attributes(&r)
        .position(|a| is_map(&r, &a))
        .ok_or_else(|| Error::io("no map of used places"))?;
    let old = parts_in(MAP, &r, boot.cluster_size)?
        .into_iter()
        .find(|p| p.nth == nth)
        .expect("just found")
        .runs;
    let before = map.total_bits;
    for &(at, n) in more {
        bitmap::allocate_io(d, &map, at, n)?;
    }
    let mut runs = old.clone();
    for &(at, n) in more {
        let vcn = length(&runs);
        match runs.last_mut() {
            Some(l) if l.lcn.map(|lcn| lcn + l.length) == Some(at) => l.length += n,
            _ => runs.push(DataRun {
                starting_vcn: vcn,
                length: n,
                lcn: Some(at),
            }),
        }
    }
    let (bytes, need) = (map_bytes(all), map_bytes(all).div_ceil(cluster));
    let runs = cut(&runs, need);
    if length(&runs) != need {
        return Err(Error::no_space("the map of used places"));
    }

    // Places the map had no bits for are free, and what is past the end is marked as used.
    let place = |byte: u64| {
        let r = runs
            .iter()
            .rev()
            .find(|r| r.starting_vcn <= byte / cluster)
            .expect("the first one starts at 0");
        (r.lcn.unwrap_or(0) + byte / cluster - r.starting_vcn) * cluster + byte % cluster
    };
    let (known, had) = (
        clusters(&boot, boot.total_sectors).min(all),
        length(&old).min(need) * cluster,
    );
    let mut at = known / 64 * 8;
    while at < bytes.max(had.min(bytes.next_multiple_of(cluster))) {
        // To the end of the cluster; what the map has just taken holds nothing yet.
        let n = (cluster - at % cluster) as usize;
        let mut b = vec![0; n];
        if at < had {
            d.read_exact_at(place(at), &mut b)?;
        }
        for (byte, b) in (at..).zip(b.iter_mut()) {
            for bit in 0..8 {
                let c = byte * 8 + bit;
                let is_used = c >= all && byte < bytes || c < known && *b >> bit & 1 == 1;
                *b = *b & !(1 << bit) | u8::from(is_used) << bit;
            }
        }
        d.write_all_at(place(at), &b)?;
        at += n as u64;
    }
    mft_io::update_mft_record_io(d, MAP, |r| put(r, nth, &runs, Some([need * cluster, bytes, bytes])))?;
    let is_bad = |r: &[u8], a: &attr_io::AttrLocation| !a.is_resident && attr_io::attr_name_equals(r, a, "$Bad");
    mft_io::update_mft_record_io(d, BAD, |r| {
        let nth = attr_io::iter_attributes(r)
            .position(|a| is_bad(r, &a))
            .ok_or_else(|| Error::io("no list of bad places"))?;
        let mut runs = cut(
            &parts_in(BAD, r, cluster)?
                .into_iter()
                .find(|p| p.nth == nth)
                .expect("just found")
                .runs,
            all,
        );
        let missing = all - length(&runs);
        let vcn = length(&runs);
        match runs.last_mut() {
            Some(l) if l.lcn.is_none() => l.length += missing,
            _ if missing > 0 => runs.push(DataRun {
                starting_vcn: vcn,
                length: missing,
                lcn: None,
            }),
            _ => {}
        }
        put(r, nth, &runs, Some([all * cluster, all * cluster, 0]))
    })?;

    // What the map does not need any more, unless it lies past the end.
    let map = bitmap::locate_bitmap_io(d)?;
    for r in old.iter().filter(|r| r.starting_vcn + r.length > need && before > 0) {
        let skip = need.saturating_sub(r.starting_vcn);
        let (from, to) = (r.lcn.unwrap_or(0) + skip, (r.lcn.unwrap_or(0) + r.length).min(all));
        if from < to {
            bitmap::free_io(d, &map, from, to - from)?;
        }
    }
    Ok(())
}

impl<R: Raw> Volume<R> {
    /// How small the volume may become, and how large it is now.
    pub fn room(&mut self) -> Result<Room> {
        let s = Survey::of(&mut self.disk)?;
        let sector = u64::from(s.boot.bytes_per_sector);
        let now = (s.boot.total_sectors + 1) * sector;
        let size = |all: u64| (all * s.boot.cluster_size + sector).next_multiple_of(MB).min(now);
        // An NTFS volume full to the last place cannot be worked with.
        let files = s.used + s.used / 50 + 4 * MB / s.boot.cluster_size;
        let mut all = files.max(s.wall(files)).min(s.all);
        let mut wall = Wall::Files;
        if all > files {
            wall = if all == s.snapshots {
                Wall::Snapshots
            } else {
                Wall::System
            };
        }
        loop {
            let least = size(all);
            if least >= now {
                return Ok(Room { least: now, now, wall });
            }
            if s.far(&mut self.disk, clusters(&s.boot, least / sector - 1))?.is_some() {
                return Ok(Room { least, now, wall });
            }
            all += ((s.all - all) / 4).max(MB / s.boot.cluster_size).max(1);
        }
    }

    /// `size`: that of the partition from now on, of the one the volume lies in at most. `told` hears how many bytes of how many have
    /// moved; its `false` stops the work, and the size stays. Whatever fails, every file is whole.
    pub fn resize(&mut self, size: u64, told: &mut dyn FnMut(u64, u64) -> bool) -> Result<Resized> {
        let boot = mft_io::read_boot_params_io(&mut self.disk)?;
        let sector = u64::from(boot.bytes_per_sector);
        if size > self.disk.size() || size % sector != 0 || size < MB || self.disk.journal.is_none() {
            return Err(Error::refused("such a size cannot be made"));
        }
        let total = size / sector - 1;
        let moved = if total < boot.total_sectors {
            self.shrink(total, told)?
        } else {
            self.grow(total)?;
            0
        };
        // What was counted before is of another map.
        self.free = None;
        self.disk.taken = 0;
        Ok(Resized { size, moved })
    }

    fn shrink(&mut self, total: u64, told: &mut dyn FnMut(u64, u64) -> bool) -> Result<u64> {
        let s = Survey::of(&mut self.disk)?;
        let all = clusters(&s.boot, total);
        let Some((far, count)) = s.far(&mut self.disk, all)? else {
            return Err(Error::no_space("the files do not fit"));
        };
        // The same places in the same order as `far` has found them.
        let mut holes = Holes::new(&s.map, all);
        if end(&s.copy) > all {
            let to = holes
                .one(length(&s.copy))
                .ok_or_else(|| Error::no_space("the copy of the table"))?;
            self.move_copy(&s, to)?;
        }
        let cluster = s.boot.cluster_size;
        let (mut done, mut unsaved) = (0, 0);
        for number in far {
            let (_, r) = mft_io::read_mft_record_io(&mut self.disk, number)?;
            for p in parts_in(number, &r, cluster)?
                .into_iter()
                .filter(|p| p.moves() && end(&p.runs) > all)
            {
                let steps = p
                    .steps(&mut holes, all, cluster)?
                    .ok_or_else(|| Error::no_space("the files do not fit"))?;
                let mut runs = p.runs.clone();
                let is_table = p.file == TABLE;
                for step in steps {
                    if is_table {
                        // Nothing else waits: records changed by now would be copied together with their changes.
                        self.sync()?;
                    }
                    if !told(done * cluster, count * cluster) {
                        self.sync()?;
                        return Err(Error::refused("stopped"));
                    }
                    runs = moved(&runs, &step);
                    self.change(|d| {
                        let map = bitmap::locate_bitmap_io(d)?;
                        step.iter()
                            .try_for_each(|m| bitmap::allocate_io(d, &map, m.to, m.length))?;
                        step.iter()
                            .try_for_each(|m| d.copy(m.from * cluster, m.to * cluster, m.length * cluster))?;
                        mft_io::update_mft_record_io(d, p.record, |r| put(r, p.nth, &runs, None))?;
                        // Anew: until now these places may have been those of the disk itself.
                        let map = bitmap::locate_bitmap_io(d)?;
                        step.iter().try_for_each(|m| bitmap::free_io(d, &map, m.from, m.length))
                    })?;
                    let n: u64 = step.iter().map(|m| m.length).sum();
                    done += n;
                    unsaved += n * cluster;
                    if unsaved >= STEP || is_table {
                        self.sync()?;
                        unsaved = 0;
                    }
                }
            }
        }
        told(count * cluster, count * cluster);
        self.sync()?;
        self.disk
            .change_first(|b| b[0x28..0x30].copy_from_slice(&total.to_le_bytes()))?;
        self.change(|d| fit_map(d, all, &[]))?;
        self.sync()?;
        Ok(count * cluster)
    }

    /// The copy of the first records of the table goes to `to`. Until the first sector tells of the new place, both are the same.
    fn move_copy(&mut self, s: &Survey, to: u64) -> Result<()> {
        let (count, cluster) = (length(&s.copy), s.boot.cluster_size);
        let old = s
            .copy
            .first()
            .and_then(|r| r.lcn)
            .ok_or_else(|| Error::io("no copy of the table"))?;
        if s.copy.len() != 1 || old != s.boot.mft_mirror_lcn {
            return Err(Error::refused("the copy of the table lies in pieces"));
        }
        self.change(|d| {
            let map = bitmap::locate_bitmap_io(d)?;
            bitmap::allocate_io(d, &map, to, count)?;
            let run = DataRun {
                starting_vcn: 0,
                length: count,
                lcn: Some(to),
            };
            let nth = parts_in(COPY, &mft_io::read_mft_record_io(d, COPY)?.1, cluster)?
                .first()
                .map_or(0, |p| p.nth);
            mft_io::update_mft_record_io(d, COPY, |r| put(r, nth, &[run], None))?;
            // From the table itself: the engine keeps the copy up to date where the record leads, and that is the new place by now.
            let boot = mft_io::read_boot_params_io(d)?;
            let mut b = vec![0; (count * cluster) as usize];
            d.read_exact_at(old * cluster, &mut b)?;
            for (number, r) in
                (0..mft_io::mirror_records_bound(&boot)).zip(b.chunks_exact_mut(boot.file_record_size as usize))
            {
                let at = mft_io::mft_record_offset_io(d, &boot, number)?;
                d.read_exact_at(at, r)?;
            }
            for at in [old, to] {
                d.write_all_at(at * cluster, &b)?;
            }
            Ok(())
        })?;
        self.sync()?;
        self.lead_to_copy(old, to, count)
    }

    fn lead_to_copy(&mut self, old: u64, to: u64, count: u64) -> Result<()> {
        self.disk
            .change_first(|b| b[0x38..0x40].copy_from_slice(&to.to_le_bytes()))?;
        self.change(|d| {
            let map = bitmap::locate_bitmap_io(d)?;
            bitmap::free_io(d, &map, old, count)
        })?;
        self.sync()
    }

    fn grow(&mut self, target: u64) -> Result<()> {
        loop {
            let boot = mft_io::read_boot_params_io(&mut self.disk)?;
            if boot.total_sectors == target {
                return Ok(());
            }
            let now = clusters(&boot, boot.total_sectors);
            let map = bitmap::locate_bitmap_io(&mut self.disk)?;
            let (_, r) = mft_io::read_mft_record_io(&mut self.disk, MAP)?;
            let have = parts_in(MAP, &r, boot.cluster_size)?
                .first()
                .map_or(0, |p| length(&p.runs));
            let need = map_bytes(clusters(&boot, target)).div_ceil(boot.cluster_size).max(have);
            let bits = bitmap::read_range_io(&mut self.disk, &map, 0, now)?;
            // On a full disk the map grows as far as it can, and then there are free places for the rest of it.
            let free = now - Holes::used(&bits, now);
            let can = need.min(have + free);
            let total = target.min(can * boot.cluster_size * 8 * boot.sectors_per_cluster);
            if total <= boot.total_sectors {
                return Err(Error::no_space("the map of used places cannot grow"));
            }
            let more = Holes::new(&bits, now)
                .take(can - have)
                .ok_or_else(|| Error::no_space("the map of used places"))?;
            let all = clusters(&boot, total);
            self.change(|d| fit_map(d, all, &more))?;
            self.sync()?;
            self.disk
                .change_first(|b| b[0x28..0x30].copy_from_slice(&total.to_le_bytes()))?;
        }
    }

    /// Finishes what a power cut has left half done: the first sector is what counts. On a damaged disk there is nothing to finish.
    pub(crate) fn settle(&mut self) -> Result<()> {
        if let Some(all) = self.map_too_long() {
            self.change(|d| fit_map(d, all, &[]))?;
            self.sync()?;
        }
        if let Some((old, to, count)) = self.other_copy() {
            self.lead_to_copy(old, to, count)?;
        }
        Ok(())
    }

    /// The map and the list of bad places both tell of the same longer volume. Gives the clusters there really are.
    fn map_too_long(&mut self) -> Option<u64> {
        let d = &mut self.disk;
        let boot = mft_io::read_boot_params_io(d).ok()?;
        let all = clusters(&boot, boot.total_sectors);
        let bad = parts_in(BAD, &mft_io::read_mft_record_io(d, BAD).ok()?.1, boot.cluster_size).ok()?;
        let longer = bad.iter().map(|p| length(&p.runs)).max()?;
        // The engine counts no more of it than the first sector tells of.
        let map = mft_io::read_mft_record_io(d, MAP).ok()?.1;
        let bytes = attr_io::find_attribute(&map, AttrType::Data, None)?.non_resident_value_length?;
        (longer > all && bytes == map_bytes(longer)).then_some(all)
    }

    /// The first sector still leads to the old copy of the table, and the new one is right: the old place, the new one, how long they are.
    fn other_copy(&mut self) -> Option<(u64, u64, u64)> {
        let d = &mut self.disk;
        let boot = mft_io::read_boot_params_io(d).ok()?;
        let parts = parts_in(COPY, &mft_io::read_mft_record_io(d, COPY).ok()?.1, boot.cluster_size).ok()?;
        let [run] = parts.first()?.runs[..] else {
            return None;
        };
        let (old, to, count) = (boot.mft_mirror_lcn, run.lcn?, run.length);
        let bytes = count.checked_mul(boot.cluster_size).filter(|&n| n <= MB)?;
        if old == to {
            return None;
        }
        let size = boot.file_record_size as usize;
        let [mut before, mut now] = [vec![0; bytes as usize], vec![0; bytes as usize]];
        d.read_exact_at(old.checked_mul(boot.cluster_size)?, &mut before).ok()?;
        d.read_exact_at(to.checked_mul(boot.cluster_size)?, &mut now).ok()?;
        for (n, (before, now)) in before
            .chunks_exact(size)
            .zip(now.chunks_exact(size))
            .take(4)
            .enumerate()
        {
            let mut right = vec![0; size];
            let at = mft_io::mft_record_offset_io(d, &boot, n as u64).ok()?;
            d.read_exact_at(at, &mut right).ok()?;
            // The old place is given back: nothing but these very records may be there.
            if now != right || !before.starts_with(b"FILE") || u32_at(before, 0x2C) != n {
                return None;
            }
        }
        Some((old, to, count))
    }
}
