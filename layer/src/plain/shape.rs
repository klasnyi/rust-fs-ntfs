//! Where things lie on an exFAT or FAT volume, as its first sector tells. The engines check the volume; here are only places.

use super::gather::Gather;
use crate::disk::Raw;
use fs_ntfs::error::Error;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    ExFat,
    Fat16,
    Fat32,
}

#[derive(Clone, Debug)]
pub struct Shape {
    pub format: Format,
    /// The table of chains, the length of one copy of it, how many copies there are.
    pub fat: u64,
    pub fat_length: u64,
    pub fats: u64,
    /// The clusters: where the first one, number 2, starts, how long one is, how many there are.
    pub heap: u64,
    pub cluster: u64,
    pub count: u64,
    /// The first cluster of the root folder; FAT16 has it before the clusters, from and to.
    pub root: u64,
    pub root_place: (u64, u64),
    pub serial: u32,
    /// exFAT: where the bits «in use» lie, from and to.
    pub bits: Vec<(u64, u64)>,
}

/// The chain ends here, or the cluster is bad.
pub const LAST: u64 = 0xFFFF_FFF7;

fn number(b: &[u8], at: usize, len: usize) -> u64 {
    b[at..at + len].iter().rev().fold(0, |n, x| n << 8 | u64::from(*x))
}

impl Shape {
    /// `None`: it is another format, or one that is not written to here: FAT12, two tables that are not copies.
    pub fn read(boot: &[u8], size: u64) -> Option<Shape> {
        let n = |at, len| number(boot, at, len);
        let shape = if &boot[3..11] == b"EXFAT   " {
            let (sector, shift) = (1u64.checked_shl(boot[108].into())?, u32::from(boot[109]));
            if !(512..=4096).contains(&sector) || shift > 16 || boot[110] != 1 {
                return None;
            }
            Shape {
                format: Format::ExFat,
                fat: n(80, 4) * sector,
                fat_length: n(84, 4) * sector,
                fats: 1,
                heap: n(88, 4) * sector,
                cluster: sector << shift,
                count: n(92, 4),
                root: n(96, 4),
                root_place: (0, 0),
                serial: n(100, 4) as u32,
                bits: vec![],
            }
        } else {
            let (sector, per, fats) = (n(11, 2), u64::from(boot[13]), u64::from(boot[16]));
            if !(512..=4096).contains(&sector)
                || !sector.is_power_of_two()
                || !per.is_power_of_two()
                || !(1..=2).contains(&fats)
            {
                return None;
            }
            let (all, length) = match (n(19, 2), n(22, 2)) {
                (small, short) => (
                    if small != 0 { small } else { n(32, 4) },
                    if short != 0 { short } else { n(36, 4) },
                ),
            };
            let is_32 = n(22, 2) == 0;
            let root = n(14, 2) + fats * length;
            let first = root + (n(17, 2) * 32).div_ceil(sector);
            let count = all.checked_sub(first)? / per;
            // By the number of clusters alone, as everybody does. Without copies of the table kept alike there is nothing to rely on.
            if count < 4085 || is_32 != (count >= 65525) || is_32 && n(40, 2) & 0x80 != 0 {
                return None;
            }
            Shape {
                format: if is_32 { Format::Fat32 } else { Format::Fat16 },
                fat: n(14, 2) * sector,
                fat_length: length * sector,
                fats,
                heap: first * sector,
                cluster: per * sector,
                count,
                root: if is_32 { n(44, 4) } else { 0 },
                root_place: if is_32 { (0, 0) } else { (root * sector, first * sector) },
                serial: n(if is_32 { 67 } else { 39 }, 4) as u32,
                bits: vec![],
            }
        };
        let fits = shape.heap + shape.count * shape.cluster <= size
            && shape.fat > 0
            && shape.fat + shape.fats * shape.fat_length <= shape.heap
            && shape.fat_length >= (shape.count + 2) * shape.width();
        fits.then_some(shape)
    }

    /// The bytes of one number in the table.
    pub fn width(&self) -> u64 {
        if self.format == Format::Fat16 {
            2
        } else {
            4
        }
    }

    /// Where a cluster lies.
    pub fn place(&self, cluster: u64) -> u64 {
        self.heap + (cluster - 2) * self.cluster
    }

    pub fn is_cluster(&self, n: u64) -> bool {
        (2..self.count + 2).contains(&n)
    }

    /// The cluster a place belongs to; `None` before the first one and after the last.
    pub fn cluster_at(&self, at: u64) -> Option<u64> {
        let n = at.checked_sub(self.heap)? / self.cluster + 2;
        self.is_cluster(n).then_some(n)
    }

    /// A number from the table, `LAST` or more for any end of a chain.
    pub fn link(&self, b: &[u8]) -> u64 {
        let (n, last) = match self.format {
            Format::ExFat => return number(b, 0, 4),
            Format::Fat16 => (number(b, 0, 2), 0xFFF7),
            Format::Fat32 => (number(b, 0, 4) & 0x0FFF_FFFF, 0x0FFF_FFF7),
        };
        if n < last {
            n
        } else {
            n - last + LAST
        }
    }

    /// The marks «not closed»: the byte in the first sector and its bit.
    pub fn mark(&self) -> (usize, u8) {
        match self.format {
            Format::ExFat => (106, 2),
            Format::Fat16 => (37, 1),
            Format::Fat32 => (65, 1),
        }
    }

    /// FAT has another one in the table: the byte of it, and its bit, which is set while the volume is closed.
    pub fn second_mark(&self) -> Option<(u64, u8)> {
        match self.format {
            Format::ExFat => None,
            Format::Fat16 => Some((self.fat + 3, 0x80)),
            Format::Fat32 => Some((self.fat + 7, 0x08)),
        }
    }

    /// The disk itself has told of an error: the bits beside those marks.
    pub fn has_failed(&self, boot: &[u8]) -> bool {
        boot[self.mark().0] & self.mark().1 << 1 != 0
    }
}

impl Shape {
    /// Where the clusters of a chain lie, from and to, joined where they follow one another. `row`: they lie in a row, so many of
    /// them, and the table is not asked.
    pub fn chain<R: Raw>(&self, disk: &mut Gather<R>, first: u64, row: Option<u64>) -> Result<Vec<(u64, u64)>, Error> {
        let wrong = || Error::io("a chain of clusters is damaged");
        if let Some(n) = row {
            let whole = n > 0 && self.is_cluster(first) && self.is_cluster(first + n - 1);
            return whole
                .then(|| vec![(self.place(first), self.place(first) + n * self.cluster)])
                .ok_or_else(wrong);
        }
        let (all, is_whole) = self.reach(disk, first, self.count)?;
        is_whole.then_some(all).ok_or_else(wrong)
    }

    /// As far as a chain leads, but for so many clusters, and whether that is its end. Where the power has gone off the root may lead
    /// to a cluster that is not in the table yet.
    pub fn reach<R: Raw>(&self, disk: &mut Gather<R>, first: u64, most: u64) -> Result<(Vec<(u64, u64)>, bool), Error> {
        let (mut all, mut now): (Vec<(u64, u64)>, _) = (vec![], first);
        for _ in 0..most {
            if !self.is_cluster(now) {
                return Ok((all, false));
            }
            let at = self.place(now);
            match all.last_mut() {
                Some(last) if last.1 == at => last.1 += self.cluster,
                _ => all.push((at, at + self.cluster)),
            }
            let mut b = [0; 4];
            let width = self.width() as usize;
            disk.read(self.fat + now * self.width(), &mut b[..width])
                .map_err(Error::io)?;
            now = self.link(&b[..width]);
            if now > LAST {
                return Ok((all, true));
            }
        }
        Ok((all, false))
    }

    /// Where the root lies, as far as it can be read: the engines take no longer one.
    pub fn root_places<R: Raw>(&self, disk: &mut Gather<R>) -> Result<Vec<(u64, u64)>, Error> {
        match self.root {
            0 => Ok(vec![self.root_place]),
            first => Ok(self.reach(disk, first, (64 << 20) / self.cluster + 1)?.0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_has_all_its_bits() {
        let mut boot = vec![0; 512];
        boot[3..11].copy_from_slice(b"EXFAT   ");
        (boot[80], boot[86], boot[91], boot[92], boot[96], boot[108], boot[110]) = (128, 1, 1, 100, 2, 9, 1);
        let mut s = Shape::read(&boot, 1 << 40).expect("a volume");
        for (format, bytes, is) in [
            (Format::ExFat, 0x1000_0005u32, 0x1000_0005),
            (Format::ExFat, 0xFFFF_FFFF, 0xFFFF_FFFF),
            (Format::Fat32, 0x1000_0005, 5),
            (Format::Fat32, 0x0FFF_FFF8, 0xFFFF_FFF8),
            (Format::Fat16, 0xFFFF, 0xFFFF_FFFF),
            (Format::Fat16, 0xFFF6, 0xFFF6),
        ] {
            s.format = format;
            assert_eq!(s.link(&bytes.to_le_bytes()), is, "{format:?} {bytes:#x}");
        }
    }
}
