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
use std::collections::HashSet;

/// So much is moved in one change at most, and no more than this waits to be written down.
const STEP: u64 = 1 << 30;
/// The table of files is read in pieces of this length.
const READ: u64 = 1 << 20;
const MB: u64 = 1 << 20;
/// Clusters of a volume.
const MOST: u64 = u32::MAX as u64;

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
    /// Windows takes no volume with more blocks.
    pub most: u64,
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
    /// It has a name of its own: another content beside the main one.
    named: bool,
    /// The file it belongs to.
    file: u64,
    /// In a record that continues that of the file.
    is_more: bool,
    /// Blocks come in so many at least: a record of the table may be longer than a block, and lies in one piece.
    whole: bool,
    runs: Vec<DataRun>,
    /// So many bytes the list of its places takes, and so many it may take.
    list: usize,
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

fn u64_at(r: &[u8], at: usize) -> u64 {
    r.get(at..at + 8)
        .map_or(0, |b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
}

/// The file the record belongs to, and whether it only continues that of the file.
fn owner(number: u64, r: &[u8]) -> (u64, bool) {
    // A part of the table itself tells of record 0 only by the number of times that one was used.
    match u64_at(r, 0x20) {
        0 => (number, false),
        n => (n & 0xFFFF_FFFF_FFFF, true),
    }
}

/// Everything in the record that lies outside it. A record that does not tell all of it is an error: what it hides would be cut off.
fn parts_in(number: u64, r: &[u8], cluster: u64) -> Result<Vec<Part>> {
    let damaged = || Error::io(format!("the record {number} is damaged"));
    let (file, is_more) = owner(number, r);
    let spare = u32_at(r, 0x1C).saturating_sub(u32_at(r, 0x18)) / 8 * 8;
    let first = r
        .get(0x14..0x16)
        .map_or(0, |b| usize::from(u16::from_le_bytes([b[0], b[1]])));
    let last = attr_io::iter_attributes(r)
        .last()
        .map_or(first, |a| a.attr_offset + a.attr_length);
    if u32_at(r, last) != 0xFFFF_FFFF {
        return Err(damaged());
    }
    let mut out = Vec::new();
    for (nth, a) in attr_io::iter_attributes(r).enumerate().filter(|(_, a)| !a.is_resident) {
        let head = usize::from(a.non_resident_mapping_pairs_offset.unwrap_or(0));
        let list = r.get(a.attr_offset + head..a.attr_offset + a.attr_length);
        let list = list.ok_or_else(damaged)?;
        let runs = data_runs::decode_runs(list)?;
        // The first cluster of the file told of here, and the last one.
        let [from, to] = [0x10, 0x18].map(|at| u64_at(r, a.attr_offset + at));
        if to.wrapping_add(1).wrapping_sub(from) != length(&runs) {
            return Err(damaged());
        }
        out.push(Part {
            record: number,
            nth,
            kind: a.type_code,
            named: a.name_length != 0,
            file,
            is_more,
            whole: number == TABLE && cluster < r.len() as u64,
            runs,
            list: list.len(),
            room: list.len() + spare,
        });
    }
    Ok(out)
}

/// Goes through every record in use until it hears `false`. One that cannot be read stops it: nobody knows what it tells of.
fn each_record<R: Raw>(d: &mut Disk<R>, f: &mut dyn FnMut(u64, &[u8]) -> Result<bool>) -> Result<()> {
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
                if mft_io::record_flags(r) & 1 == 1 && !f(number, r)? {
                    return Ok(());
                }
            } else if mft_bitmap::is_allocated_io(d, &in_use, number)? {
                let (_, r) = mft_io::read_mft_record_io(d, number)?;
                if !f(number, &r)? {
                    return Ok(());
                }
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
        // What nobody has told of yet.
        let mut left = bits.clone();
        let mut names = HashSet::new();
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
        each_record(d, &mut |number, r| {
            if holds_snapshots(r) {
                names.insert(owner(number, r).0);
            }
            for p in parts_in(number, r, s.boot.cluster_size)? {
                s.note(p, &mut left)?;
            }
            Ok(true)
        })?;
        // The name may be told in another record than the places, and after them.
        if !names.is_empty() {
            each_record(d, &mut |number, r| {
                if names.contains(&owner(number, r).0) {
                    let ends = parts_in(number, r, s.boot.cluster_size)?
                        .into_iter()
                        .map(|p| end(&p.runs));
                    s.snapshots = ends.fold(s.snapshots, u64::max);
                }
                Ok(true)
            })?;
        }
        Ok(s)
    }

    fn note(&mut self, p: Part, left: &mut [u8]) -> Result<()> {
        let end = end(&p.runs);
        // Whatever is moved goes to places marked as free: nothing may lie there. And what it leaves becomes free: it has to be of one file.
        let mut used = p.runs.iter().filter_map(|r| Some((r.lcn?, r.length)));
        if end > self.all || !used.all(|(at, n)| Holes::strike(left, at, n)) {
            return Err(Error::refused(format!(
                "the places of record {} are not marked as used, or are those of another file too",
                p.record
            )));
        }
        match p.file {
            BAD if end > 0 => return Err(Error::refused("the disk has bad places")),
            MAP | COPY | BAD if p.is_more => return Err(Error::refused("the map is told of in several records")),
            // The first sector tells where the table begins; it tells of the rest itself.
            TABLE if !p.is_more => self.system = self.system.max(p.first_of_table()),
            TABLE | LOG | BOOT => self.system = self.system.max(end),
            MAP if !p.named => self.own = p.runs,
            MAP => self.system = self.system.max(end),
            COPY => self.copy = p.runs,
            _ => {}
        }
        Ok(())
    }

    /// The end of what never moves, for a volume of so many clusters.
    fn wall(&self, all: u64) -> u64 {
        let own = cut(&self.own, map_bytes(all).div_ceil(self.boot.cluster_size));
        self.system.max(self.snapshots).max(end(&own))
    }

    /// The files that lie past `all`, by their records, and how many clusters of them. If they do not fit before it, the first that does not.
    #[allow(clippy::type_complexity)]
    fn far<R: Raw>(&self, d: &mut Disk<R>, all: u64) -> Result<std::result::Result<(Vec<u64>, u64), Option<Part>>> {
        let mut holes = Holes::new(&self.map, all);
        if self.wall(all) > all || end(&self.copy) > all && holes.one(length(&self.copy)).is_none() {
            return Ok(Err(None));
        }
        let (mut some, mut count, mut not) = (Vec::new(), 0, None);
        each_record(d, &mut |number, r| {
            // One record has room for the longer lists of all its parts together.
            let mut longer = 0;
            for mut p in parts_in(number, r, self.boot.cluster_size)?
                .into_iter()
                .filter(|p| p.moves() && end(&p.runs) > all)
            {
                let room = p.room;
                p.room = room.saturating_sub(longer);
                let Some((steps, list)) = p.steps(&mut holes, all, self.boot.cluster_size)? else {
                    not = Some(Part { room, ..p });
                    return Ok(false);
                };
                count += steps.iter().flatten().map(|m| m.length).sum::<u64>();
                longer += list.saturating_sub(p.list);
                if some.last() != Some(&number) {
                    some.push(number);
                }
            }
            Ok(true)
        })?;
        Ok(match not {
            Some(p) => Err(Some(p)),
            None => Ok((some, count)),
        })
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

    /// What goes where, change by change, and how long the list of its places is then; `None` if there is no place for it, or no room in
    /// its record to tell of so many pieces.
    #[allow(clippy::type_complexity)]
    fn steps(&self, holes: &mut Holes, all: u64, cluster: u64) -> Result<Option<(Vec<Vec<Move>>, usize)>> {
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
                holes.one(count).map(|at| (at, count)).into_iter().collect()
            } else {
                // The list has at least 3 bytes for each of them.
                holes.take(count, self.room / 3)
            };
            if pieces.iter().map(|p| p.1).sum::<u64>() < count {
                return Ok(None);
            }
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
        let (mut runs, mut list) = (self.runs.clone(), self.list);
        for s in &steps {
            runs = moved(&runs, s);
            list = data_runs::encode_runs(&runs)?.len().next_multiple_of(8);
            if list > self.room {
                return Ok(None);
            }
        }
        Ok(Some((steps, list)))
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
        self.can_change()?;
        let s = Survey::of(&mut self.disk)?;
        let sector = u64::from(s.boot.bytes_per_sector);
        let now = (s.boot.total_sectors + 1) * sector;
        let most = MOST * s.boot.cluster_size + sector;
        let mut hard: Vec<Part> = Vec::new();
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
                return Ok(Room {
                    least: now,
                    now,
                    most,
                    wall,
                });
            }
            let there = clusters(&s.boot, least / sector - 1);
            // To go through the whole table takes long on a large disk: first those that did not fit before.
            let mut fits = true;
            for p in &hard {
                fits = fits
                    && p.steps(&mut Holes::new(&s.map, there), there, s.boot.cluster_size)?
                        .is_some();
            }
            if fits {
                match s.far(&mut self.disk, there)? {
                    Ok(_) => return Ok(Room { least, now, most, wall }),
                    Err(not) => hard.extend(not),
                }
            }
            all += ((s.all - all) / 4).max(MB / s.boot.cluster_size).max(1);
        }
    }

    /// Without a journal nothing would finish the work after a power cut.
    fn can_change(&self) -> Result<()> {
        match self.disk.journal {
            Some(_) => Ok(()),
            None => Err(Error::refused("the disk has no journal, or an unusual one")),
        }
    }

    /// `size`: that of the partition from now on, of the one the volume lies in at most. `told` hears how many bytes of how many have
    /// moved; its `false` stops the work: `None`, and the size stays. Whatever fails, every file is whole.
    pub fn resize(&mut self, size: u64, told: &mut dyn FnMut(u64, u64) -> bool) -> Result<Option<Resized>> {
        self.can_change()?;
        let boot = mft_io::read_boot_params_io(&mut self.disk)?;
        let sector = u64::from(boot.bytes_per_sector);
        if size > self.disk.size() || size % sector != 0 || size < MB {
            return Err(Error::refused("such a size cannot be made"));
        }
        let total = size / sector - 1;
        if clusters(&boot, total) > MOST {
            return Err(Error::refused("Windows takes no volume with so many blocks"));
        }
        let moved = if total < boot.total_sectors {
            self.shrink(total, told)?
        } else {
            self.grow(total)?;
            Some(0)
        };
        // What was counted before is of another map.
        self.free = None;
        self.disk.taken = 0;
        Ok(moved.map(|moved| Resized { size, moved }))
    }

    /// The first sector, where it tells of the volume and of its table.
    fn set_first(&mut self, at: usize, value: u64) -> Result<()> {
        let done = self
            .disk
            .change_first(|b| b[at..at + 8].copy_from_slice(&value.to_le_bytes()));
        self.broken |= done.is_err();
        Ok(done?)
    }

    fn shrink(&mut self, total: u64, told: &mut dyn FnMut(u64, u64) -> bool) -> Result<Option<u64>> {
        let s = Survey::of(&mut self.disk)?;
        let all = clusters(&s.boot, total);
        let Ok((far, count)) = s.far(&mut self.disk, all)? else {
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
                let (steps, _) = p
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
                        return Ok(None);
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
        let goes_on = told(count * cluster, count * cluster);
        self.sync()?;
        if !goes_on {
            return Ok(None);
        }
        self.set_first(0x28, total)?;
        self.change(|d| fit_map(d, all, &[]))?;
        self.sync()?;
        Ok(Some(count * cluster))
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
            d.write_all_at(to * cluster, &b)?;
            // The old one still counts: record by record, a large piece would go past the journal.
            for (at, r) in (old * cluster..)
                .step_by(boot.file_record_size as usize)
                .zip(b.chunks(boot.file_record_size as usize))
            {
                d.write_all_at(at, r)?;
            }
            Ok(())
        })?;
        self.sync()?;
        self.lead_to_copy(old, to, count)
    }

    fn lead_to_copy(&mut self, old: u64, to: u64, count: u64) -> Result<()> {
        self.set_first(0x38, to)?;
        self.change(|d| {
            let map = bitmap::locate_bitmap_io(d)?;
            bitmap::free_io(d, &map, old, count)
        })?;
        self.sync()
    }

    fn grow(&mut self, target: u64) -> Result<()> {
        // The map may have to take free places, and on a damaged disk a file may lie there.
        Survey::of(&mut self.disk)?;
        loop {
            let boot = mft_io::read_boot_params_io(&mut self.disk)?;
            if boot.total_sectors == target {
                return Ok(());
            }
            let now = clusters(&boot, boot.total_sectors);
            let map = bitmap::locate_bitmap_io(&mut self.disk)?;
            let (_, r) = mft_io::read_mft_record_io(&mut self.disk, MAP)?;
            let parts = parts_in(MAP, &r, boot.cluster_size)?;
            let own = parts
                .iter()
                .find(|p| !p.named)
                .ok_or_else(|| Error::io("no map of used places"))?;
            let have = length(&own.runs);
            let need = map_bytes(clusters(&boot, target)).div_ceil(boot.cluster_size).max(have);
            let bits = bitmap::read_range_io(&mut self.disk, &map, 0, now)?;
            // On a full disk the map grows as far as it can, and then there are free places for the rest of it.
            let free = now - Holes::used(&bits, now);
            // Its record has room for so many pieces, and for one more next time: a piece takes 11 bytes at most.
            let most = ((own.room - own.list) / 12).saturating_sub(1).max(1);
            let more = Holes::new(&bits, now).take(need.min(have + free) - have, most);
            let can = have + more.iter().map(|p| p.1).sum::<u64>();
            let total = if can == need {
                target
            } else {
                can * boot.cluster_size * 8 * boot.sectors_per_cluster
            };
            if total <= boot.total_sectors {
                return Err(Error::no_space("the map of used places cannot grow"));
            }
            let all = clusters(&boot, total);
            self.change(|d| fit_map(d, all, &more))?;
            self.sync()?;
            self.set_first(0x28, total)?;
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
        // Whoever has changed the size has changed it in the copy of the first sector too. Otherwise it is damaged, and the map is right.
        let mut copy = [0; 512];
        d.read_exact_at(boot.total_sectors.checked_mul(512)?, &mut copy).ok()?;
        if u64_at(&copy, 0x28) != boot.total_sectors {
            return None;
        }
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
