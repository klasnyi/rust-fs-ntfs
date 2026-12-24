//! The disk under the engine: whole sectors, in the order the engine asked for.
//!
//! The engine writes a few bytes at a time and calls `sync` where the order matters. A raw disk
//! takes whole sectors only, so writes wait here, joined into sectors, until the next `sync`:
//! everything before it reaches the disk before anything after it.

use fs_ntfs::block_io::BlockIo;
use std::collections::BTreeMap;

/// Whole-sector access to the partition: FSKit's resource, a file descriptor or a test recorder.
pub trait Raw: Send {
    fn read(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String>;
    fn write(&mut self, offset: u64, buf: &[u8]) -> Result<(), String>;
    /// Everything written before this call reaches the disk before anything written after it.
    fn barrier(&mut self) -> Result<(), String>;
    /// Everything written is on the disk when this returns.
    fn flush(&mut self) -> Result<(), String>;
}

/// Waiting sectors are written out, still before the next barrier, when they take this much.
const WAITING_LIMIT: usize = 4 << 20;
/// The longest single write to the disk.
const WRITE_LIMIT: usize = 1 << 20;

pub struct Disk<R> {
    pub raw: R,
    size: u64,
    sector: usize,
    waiting: BTreeMap<u64, Vec<u8>>,
}

impl<R: Raw> Disk<R> {
    pub fn new(raw: R, size: u64, sector: u32) -> Result<Self, String> {
        if !sector.is_power_of_two() || !(512..=65536).contains(&sector) {
            return Err(format!("sector size {sector}"));
        }
        Ok(Disk {
            raw,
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

    /// Hand the waiting sectors to the disk, neighbours in one write.
    fn write_out(&mut self) -> Result<(), String> {
        let mut run: Vec<u8> = Vec::new();
        let mut start = 0;
        for (&at, data) in &self.waiting {
            if !run.is_empty() && (at != start + run.len() as u64 || run.len() >= WRITE_LIMIT) {
                self.raw.write(start, &run)?;
                run.clear();
            }
            if run.is_empty() {
                start = at;
            }
            run.extend_from_slice(data);
        }
        if !run.is_empty() {
            self.raw.write(start, &run)?;
        }
        self.waiting.clear();
        Ok(())
    }

    /// Everything the engine wrote is on the disk when this returns.
    pub fn flush(&mut self) -> Result<(), String> {
        self.write_out()?;
        self.raw.flush()
    }

    /// The sector as the engine left it: waiting here or read from the disk.
    fn sector_at(&mut self, at: u64) -> Result<Vec<u8>, String> {
        if let Some(d) = self.waiting.get(&at) {
            return Ok(d.clone());
        }
        let mut d = vec![0; self.sector];
        self.raw.read(at, &mut d)?;
        Ok(d)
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
        for (&at, data) in self.waiting.range(from..to) {
            let (a, b) = (at.max(offset), (at + s).min(end));
            buf[(a - offset) as usize..(b - offset) as usize]
                .copy_from_slice(&data[(a - at) as usize..(b - at) as usize]);
        }
        Ok(())
    }

    fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
        self.check(offset, buf.len())?;
        let (s, end) = (self.sector as u64, offset + buf.len() as u64);
        let mut at = offset / s * s;
        while at < end {
            let (a, b) = (at.max(offset), (at + s).min(end));
            let part = &buf[(a - offset) as usize..(b - offset) as usize];
            if part.len() == self.sector {
                self.waiting.insert(at, part.to_vec());
            } else {
                let mut d = self.sector_at(at)?;
                d[(a - at) as usize..(b - at) as usize].copy_from_slice(part);
                self.waiting.insert(at, d);
            }
            at += s;
            if self.waiting.len() * self.sector >= WAITING_LIMIT {
                self.write_out()?;
            }
        }
        Ok(())
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn sync(&mut self) -> Result<(), String> {
        if self.waiting.is_empty() {
            return Ok(());
        }
        self.write_out()?;
        self.raw.barrier()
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
            self.1.push(format!("w{}+{}", o / 4096, b.len() / 4096));
            Ok(())
        }
        fn barrier(&mut self) -> Result<(), String> {
            self.1.push("|".into());
            Ok(())
        }
        fn flush(&mut self) -> Result<(), String> {
            self.1.push("||".into());
            Ok(())
        }
    }

    #[test]
    fn bytes_become_whole_sectors_in_order() {
        let mut d = Disk::new(Ram(vec![7; 1 << 20], vec![]), 1 << 20, 4096).unwrap();
        d.write_all_at(4090, &[1; 10]).unwrap();
        d.write_all_at(8192, &[2; 4096]).unwrap();
        let mut b = [0; 14];
        d.read_exact_at(4088, &mut b).unwrap();
        assert_eq!(
            b,
            [7, 7, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 7, 7],
            "a read sees what waits"
        );
        assert!(d.raw.1.is_empty(), "nothing reaches the disk before a sync");
        d.sync().unwrap();
        d.sync().unwrap();
        d.write_all_at(0, &[3]).unwrap();
        d.flush().unwrap();
        assert_eq!(d.raw.1, ["w0+3", "|", "w0+1", "||"]);
        assert_eq!(
            (
                d.raw.0[0],
                d.raw.0[4089],
                d.raw.0[4090],
                d.raw.0[4099],
                d.raw.0[4100]
            ),
            (3, 7, 1, 1, 7)
        );
        assert!(
            d.write_all_at((1 << 20) - 1, &[0; 2]).is_err(),
            "past the end"
        );
    }

    #[test]
    fn many_waiting_sectors_do_not_pile_up() {
        let mut d = Disk::new(Ram(vec![0; 16 << 20], vec![]), 16 << 20, 4096).unwrap();
        d.write_all_at(0, &vec![9; 16 << 20]).unwrap();
        assert!(d.waiting.len() * 4096 < WAITING_LIMIT);
        d.sync().unwrap();
        assert!(d.raw.0.iter().all(|&b| b == 9));
    }
}
