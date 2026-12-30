//! What a record of the table tells of the places of its file, and how they move.

use crate::disk::{Disk, Raw};
use crate::holes::Holes;
use crate::volume::Result;
use fs_ntfs::attr_io::{self, AttrType};
use fs_ntfs::block_io::BlockIo;
use fs_ntfs::data_runs::{self, DataRun};
use fs_ntfs::error::Error;
use fs_ntfs::{attr_resize, mft_bitmap, mft_inventory, mft_io};

/// So much is moved in one change at most, and no more than this waits to be written down. Between two of them the work can be stopped:
/// before the Mac falls asleep there is half a minute for that, also with a slow flash drive.
pub(super) const STEP: u64 = 1 << 26;
/// The table of files is read in pieces of this length.
const READ: u64 = 1 << 20;

pub(super) const TABLE: u64 = 0;
pub(super) const COPY: u64 = 1;
pub(super) const LOG: u64 = 2;
pub(super) const MAP: u64 = 6;
pub(super) const BOOT: u64 = 7;
pub(super) const BAD: u64 = 8;
/// In the name of a file with earlier states of others. Windows knows its place by itself and loses them all if it moves (seen
/// 30.12.2026).
const SNAPSHOTS: &str = "{3808876b-c176-4e48-b7ae-04046e6cc752}";

/// Something of a file that lies outside its record, or a part of it.
pub(super) struct Part {
    pub(super) record: u64,
    /// Which attribute of the record it is, and of what kind.
    pub(super) nth: usize,
    pub(super) kind: u32,
    /// It has a name of its own: another content beside the main one.
    pub(super) named: bool,
    /// The file it belongs to.
    pub(super) file: u64,
    /// In a record that continues that of the file.
    pub(super) is_more: bool,
    /// Blocks come in so many at least: a record of the table may be longer than a block, and lies in one piece.
    pub(super) whole: bool,
    pub(super) runs: Vec<DataRun>,
    /// So many bytes the list of its places takes, and so many it may take.
    pub(super) list: usize,
    pub(super) room: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Move {
    pub(super) from: u64,
    pub(super) to: u64,
    pub(super) length: u64,
}

pub(super) fn u32_at(r: &[u8], at: usize) -> usize {
    r.get(at..at + 4)
        .map_or(0, |b| u32::from_le_bytes(b.try_into().expect("4 bytes")) as usize)
}

pub(super) fn end(runs: &[DataRun]) -> u64 {
    let ends = runs.iter().filter_map(|r| Some(r.lcn?.saturating_add(r.length)));
    ends.max().unwrap_or(0)
}

pub(super) fn length(runs: &[DataRun]) -> u64 {
    runs.iter().fold(0, |n, r| n.saturating_add(r.length))
}

/// The places that hold the first `count` clusters of it.
pub(super) fn cut(runs: &[DataRun], count: u64) -> Vec<DataRun> {
    let some = runs.iter().filter(|r| r.starting_vcn < count);
    some.map(|r| DataRun {
        length: r.length.min(count - r.starting_vcn),
        ..*r
    })
    .collect()
}

/// The list of places after some of it has moved.
pub(super) fn moved(runs: &[DataRun], moves: &[Move]) -> Vec<DataRun> {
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
pub(super) fn put(r: &mut [u8], nth: usize, runs: &[DataRun], lengths: Option<[u64; 3]>) -> Result<()> {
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

pub(super) fn u64_at(r: &[u8], at: usize) -> u64 {
    r.get(at..at + 8)
        .map_or(0, |b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
}

/// The file the record belongs to, and whether it only continues that of the file.
pub(super) fn owner(number: u64, r: &[u8]) -> (u64, bool) {
    // A part of the table itself tells of record 0 only by the number of times that one was used.
    match u64_at(r, 0x20) {
        0 => (number, false),
        n => (n & 0xFFFF_FFFF_FFFF, true),
    }
}

/// Everything in the record that lies outside it. A record that does not tell all of it is an error: what it hides would be cut off.
pub(super) fn parts_in(number: u64, r: &[u8], cluster: u64) -> Result<Vec<Part>> {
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
pub(super) fn each_record<R: Raw>(d: &mut Disk<R>, f: &mut dyn FnMut(u64, &[u8]) -> Result<bool>) -> Result<()> {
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

pub(super) fn holds_snapshots(r: &[u8]) -> bool {
    let names = attr_io::iter_attributes(r).filter(|a| a.type_code == AttrType::FileName as u32);
    names.into_iter().any(|a| {
        let at = a.attr_offset + usize::from(a.resident_value_offset.unwrap_or(0));
        let count = r.get(at + 64).map_or(0, |&n| usize::from(n));
        let name = r.get(at + 66..at + 66 + 2 * count).unwrap_or_default();
        let units: Vec<u16> = name.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
        String::from_utf16_lossy(&units).to_lowercase().contains(SNAPSHOTS)
    })
}

impl Part {
    pub(super) fn moves(&self) -> bool {
        ![COPY, LOG, MAP, BOOT, BAD].contains(&self.file) && (self.file != TABLE || !self.is_more)
    }

    /// Where the first piece of the table itself ends; its other attribute is the map of its records.
    pub(super) fn first_of_table(&self) -> u64 {
        if self.kind == AttrType::Data as u32 {
            end(&self.runs[..self.runs.len().min(1)])
        } else {
            0
        }
    }

    /// What goes where, change by change, and how long the list of its places is then; `None` if there is no place for it, or no room in
    /// its record to tell of so many pieces.
    #[allow(clippy::type_complexity)]
    pub(super) fn steps(&self, holes: &mut Holes, all: u64, cluster: u64) -> Result<Option<(Vec<Vec<Move>>, usize)>> {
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
