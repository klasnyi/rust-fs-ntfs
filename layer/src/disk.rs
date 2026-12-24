//! The disk under the engine: whole sectors, changes gathered and written in a safe order.
//!
//! The engine changes a few bytes at a time, about 13 writes for one small file. Here they wait
//! in memory and go to the disk together, in four steps with a barrier after each:
//!
//!  1. new content, and clusters and records being taken into use (nothing given back yet);
//!  2. records of files;
//!  3. folders, which make names lead to those records;
//!  4. what is no longer used is given back.
//!
//! So wherever the power goes off, a name that was on the disk leads to a file that is whole.
//! Something given back is not taken again before the giving back has reached the disk.

use fs_ntfs::block_io::BlockIo;
use std::collections::BTreeMap;

/// Whole-sector access to the partition: FSKit's resource, a file descriptor or a test recorder.
pub trait Raw: Send {
    fn read(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String>;
    fn write(&mut self, offset: u64, buf: &[u8]) -> Result<(), String>;
    /// Everything written before this call reaches the disk before anything written after it.
    fn barrier(&mut self) -> Result<(), String>;
}

/// Changes go to the disk when this much of them waits.
const WAITING_LIMIT: usize = 8 << 20;
/// Content written in pieces this large does not wait.
const LARGE: usize = 64 << 10;
/// The longest single write to the disk.
const WRITE_LIMIT: usize = 1 << 20;

/// Where the volume keeps "in use" bits, one per cluster and one per file record.
#[derive(Default)]
pub struct Map {
    pub record_size: usize,
    /// Byte ranges on the disk.
    pub bitmaps: Vec<(u64, u64)>,
}

/// The step at which a sector goes to the disk.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Step {
    /// Content, a record or a folder block not used before, a record that continues another one.
    New = 1,
    File = 2,
    Folder = 3,
    Unused = 4,
    /// "In use" bits: the added ones first, the removed ones last.
    Bits = 5,
}

struct Waiting {
    step: Step,
    data: Vec<u8>,
    /// For `Step::Bits`, what the disk holds now.
    was: Vec<u8>,
}

pub struct Disk<R> {
    pub raw: R,
    pub map: Map,
    size: u64,
    sector: usize,
    waiting: BTreeMap<u64, Waiting>,
}

impl<R: Raw> Disk<R> {
    pub fn new(raw: R, size: u64, sector: u32) -> Result<Self, String> {
        if !sector.is_power_of_two() || !(512..=65536).contains(&sector) {
            return Err(format!("sector size {sector}"));
        }
        Ok(Disk {
            raw,
            map: Map::default(),
            size,
            sector: sector as usize,
            waiting: BTreeMap::new(),
        })
    }

    fn check(&self, offset: u64, len: usize) -> Result<(), String> {
        match offset.checked_add(len as u64) {
            Some(end) if end <= self.size => Ok(()),
            _ => Err(format!(
                "{len} bytes at {offset} do not fit in a disk of {}",
                self.size
            )),
        }
    }

    /// Everything the engine changed is on the disk when this returns.
    pub fn commit(&mut self) -> Result<(), String> {
        for step in [Step::New, Step::File, Step::Folder, Step::Unused] {
            let mut run: Vec<u8> = Vec::new();
            let (mut start, mut wrote) = (0, false);
            for (&at, w) in &self.waiting {
                let mut data = std::borrow::Cow::Borrowed(&w.data);
                match (w.step, step) {
                    (Step::Bits, Step::New) => data
                        .to_mut()
                        .iter_mut()
                        .zip(&w.was)
                        .for_each(|(n, o)| *n |= o),
                    (Step::Bits, Step::Unused)
                        if w.was.iter().zip(&w.data).any(|(o, n)| o & !n != 0) => {}
                    (a, b) if a == b => {}
                    _ => continue,
                }
                if !run.is_empty() && (at != start + run.len() as u64 || run.len() >= WRITE_LIMIT) {
                    self.raw.write(start, &run)?;
                    run.clear();
                }
                if run.is_empty() {
                    start = at;
                }
                run.extend_from_slice(&data);
                wrote = true;
            }
            if wrote {
                self.raw.write(start, &run)?;
                self.raw.barrier()?;
            }
        }
        self.waiting.clear();
        Ok(())
    }

    /// The sector as the engine left it: waiting here or read from the disk.
    fn sector_at(&mut self, at: u64) -> Result<Vec<u8>, String> {
        if let Some(w) = self.waiting.get(&at) {
            return Ok(w.data.clone());
        }
        let mut d = vec![0; self.sector];
        self.raw.read(at, &mut d)?;
        Ok(d)
    }

    /// The first bytes of something as the disk holds it now, whatever waits here.
    fn on_disk(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        let from = offset / self.sector as u64 * self.sector as u64;
        let mut d = vec![0; self.sector];
        self.raw.read(from, &mut d)?;
        let skip = (offset - from) as usize;
        Ok(d[skip..skip + len].to_vec())
    }

    /// The step for a whole record or index block; `None` for anything else.
    fn step_of(&mut self, offset: u64, buf: &[u8]) -> Result<Option<Step>, String> {
        if buf.starts_with(b"INDX") {
            let new = !self.on_disk(offset, 4)?.starts_with(b"INDX");
            return Ok(Some(if new { Step::New } else { Step::Folder }));
        }

        if !buf.starts_with(b"FILE") || buf.len() != self.map.record_size {
            return Ok(None);
        }
        let (used, folder) = (buf[0x16] & 1 != 0, buf[0x16] & 2 != 0);
        if !used {
            return Ok(Some(Step::Unused));
        }
        // The record number of the first record of the file, when this one continues it.
        if buf[0x20..0x26] != [0; 6] {
            return Ok(Some(Step::New));
        }
        let now = self.on_disk(offset, 0x17)?;
        let new = !now.starts_with(b"FILE") || now[0x16] & 1 == 0;
        Ok(Some(if new {
            Step::New
        } else if folder {
            Step::Folder
        } else {
            Step::File
        }))
    }

    fn put(&mut self, at: u64, from: usize, part: &[u8], step: Option<Step>) -> Result<(), String> {
        let bits = self.map.bitmaps.iter().any(|&(a, b)| (a..b).contains(&at));
        let mut data = if part.len() == self.sector && !bits {
            vec![0; self.sector]
        } else {
            self.sector_at(at)?
        };
        if bits {
            let was = match self.waiting.get(&at) {
                Some(w) if w.step == Step::Bits => w.was.clone(),
                _ => data.clone(),
            };
            let again = part
                .iter()
                .enumerate()
                .any(|(i, n)| n & !data[from + i] & was[from + i] != 0);
            data[from..from + part.len()].copy_from_slice(part);
            if again {
                self.commit()?;
                let was = self.sector_at(at)?;
                self.waiting.insert(
                    at,
                    Waiting {
                        step: Step::Bits,
                        data,
                        was,
                    },
                );
            } else {
                self.waiting.insert(
                    at,
                    Waiting {
                        step: Step::Bits,
                        data,
                        was,
                    },
                );
            }
            return Ok(());
        }
        data[from..from + part.len()].copy_from_slice(part);
        // A part of something keeps the step of the whole.
        let step = step
            .or(self.waiting.get(&at).map(|w| w.step))
            .unwrap_or(Step::New);
        self.waiting.insert(
            at,
            Waiting {
                step,
                data,
                was: Vec::new(),
            },
        );
        Ok(())
    }
}

impl<R: Raw> BlockIo for Disk<R> {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        self.check(offset, buf.len())?;
        if buf.is_empty() {
            return Ok(());
        }
        let s = self.sector as u64;
        let (from, end) = (offset / s * s, offset + buf.len() as u64);
        let to = end.div_ceil(s) * s;
        if from == offset && to == end {
            self.raw.read(from, buf)?;
        } else {
            let mut whole = vec![0; (to - from) as usize];
            self.raw.read(from, &mut whole)?;
            let skip = (offset - from) as usize;
            buf.copy_from_slice(&whole[skip..skip + buf.len()]);
        }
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
        let step = self.step_of(offset, buf)?;
        let mut at = offset / s * s;
        while at < end {
            // The clusters are not in use on the disk yet, or it is this file's own content.
            if step.is_none() && at >= offset && (end - at) as usize >= LARGE {
                let n = ((end - at) as usize).min(WRITE_LIMIT) / self.sector * self.sector;
                let old: Vec<u64> = self
                    .waiting
                    .range(at..at + n as u64)
                    .map(|(&k, _)| k)
                    .collect();
                old.iter().for_each(|k| drop(self.waiting.remove(k)));
                self.raw
                    .write(at, &buf[(at - offset) as usize..(at - offset) as usize + n])?;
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
        Ok(())
    }

    fn size(&self) -> u64 {
        self.size
    }

    /// The engine asks for order here. The order of the steps gives it, so nothing is written
    /// until enough waits; stopping here leaves at worst something in use that nobody uses.
    fn sync(&mut self) -> Result<(), String> {
        if self.waiting.len() * self.sector >= WAITING_LIMIT {
            self.commit()?;
        }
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

    fn disk() -> Disk<Ram> {
        let mut d = Disk::new(Ram(vec![0; 1 << 20], vec![]), 1 << 20, 4096).unwrap();
        d.map = Map {
            record_size: 4096,
            bitmaps: vec![(10 * 4096, 11 * 4096)],
        };
        d
    }

    fn record(used: bool, folder: bool, continues: u8) -> Vec<u8> {
        let mut r = vec![0; 4096];
        r[..4].copy_from_slice(b"FILE");
        r[0x16] = used as u8 | (folder as u8) << 1;
        r[0x20] = continues;
        r
    }

    #[test]
    fn bytes_become_whole_sectors() {
        let mut d = disk();
        d.write_all_at(4090, &[1; 10]).unwrap();
        d.write_all_at(8192, &[2; 4096]).unwrap();
        let mut b = [9; 14];
        d.read_exact_at(4088, &mut b).unwrap();
        assert_eq!(
            b,
            [0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0],
            "a read sees what waits"
        );
        d.sync().unwrap();
        assert!(d.raw.1.is_empty(), "little waits, nothing is written");
        d.commit().unwrap();
        d.commit().unwrap();
        assert_eq!(d.raw.1, ["0+3", "|"]);
        assert_eq!(
            (d.raw.0[4089], d.raw.0[4090], d.raw.0[4099], d.raw.0[4100]),
            (0, 1, 1, 0)
        );
        assert!(
            d.write_all_at((1 << 20) - 1, &[0; 2]).is_err(),
            "past the end"
        );
    }

    #[test]
    fn steps_go_in_order() {
        let mut d = disk();
        for at in [20, 22, 24] {
            d.write_all_at(at * 4096, &record(true, false, 0)).unwrap();
        }
        d.write_all_at(10 * 4096, &[0b0011]).unwrap();
        d.commit().unwrap();
        assert_eq!(
            d.raw.1,
            ["10+1", "20+1", "22+1", "24+1", "|"],
            "records not used before go first"
        );
        d.raw.1.clear();

        d.write_all_at(24 * 4096, &record(false, false, 0)).unwrap();
        d.raw.0[30 * 4096..][..4].copy_from_slice(b"INDX");
        d.write_all_at(30 * 4096, b"INDX").unwrap();
        d.write_all_at(31 * 4096, b"INDX").unwrap();
        d.write_all_at(20 * 4096, &record(true, false, 0)).unwrap();
        d.write_all_at(10 * 4096, &[0b0110]).unwrap();
        d.write_all_at(26 * 4096, &record(true, false, 7)).unwrap();
        d.write_all_at(40 * 4096, &[5; 100]).unwrap();
        d.commit().unwrap();
        assert_eq!(
            d.raw.1,
            ["10+1", "26+1", "31+1", "40+1", "|", "20+1", "|", "30+1", "|", "10+1", "24+1", "|"]
        );
        assert_eq!(d.raw.0[10 * 4096], 0b0110);
    }

    #[test]
    fn what_is_given_back_is_not_taken_before_it_reached_the_disk() {
        let mut d = disk();
        d.write_all_at(10 * 4096, &[0b1111]).unwrap();
        d.commit().unwrap();
        d.raw.1.clear();
        d.write_all_at(10 * 4096, &[0b1011]).unwrap();
        d.write_all_at(10 * 4096, &[0b1_1011]).unwrap();
        assert!(d.raw.1.is_empty());
        d.write_all_at(10 * 4096, &[0b1_1111]).unwrap();
        assert_eq!(d.raw.1, ["10+1", "|", "10+1", "|"]);
        assert_eq!(d.raw.0[10 * 4096], 0b1_1011);
        d.commit().unwrap();
        assert_eq!(d.raw.0[10 * 4096], 0b1_1111);
    }

    #[test]
    fn large_content_does_not_wait() {
        let mut d = disk();
        d.write_all_at(50 * 4096, &[1; 4096]).unwrap();
        d.write_all_at(50 * 4096, &[9; 200_000]).unwrap();
        d.commit().unwrap();
        assert!(d.raw.0[50 * 4096..50 * 4096 + 200_000]
            .iter()
            .all(|&b| b == 9));
        assert_eq!(d.raw.0[50 * 4096 + 200_000], 0);
    }
}
