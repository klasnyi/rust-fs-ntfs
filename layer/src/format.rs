//! A new, empty NTFS volume, as Windows makes one: file records of 1 KB, blocks of 4 KB and
//! larger ones only where 32 bits do not number them all.

use crate::disk::{Disk, Raw};
use fs_ntfs::block_io::BlockIo;
use fs_ntfs::error::Error;
use fs_ntfs::mkfs;

const RECORD: u32 = 1024;
/// File systems keep their marks this close to both ends of a disk.
const ENDS: usize = 64 << 10;

/// Keeps the first sector back: while it is not there, the disk is nobody's.
struct NoBoot<'a, R: Raw> {
    disk: &'a mut Disk<R>,
    boot: Vec<u8>,
}

impl<R: Raw> BlockIo for NoBoot<'_, R> {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        self.disk.read_exact_at(offset, buf)
    }
    fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
        if offset == 0 {
            self.boot = buf.to_vec();
            return Ok(());
        }
        self.disk.write_all_at(offset, buf)
    }
    fn size(&self) -> u64 {
        self.disk.size()
    }
}

/// Everything on the partition is lost once the first write is made; what can be refused is
/// refused before it.
pub fn format<R: Raw>(raw: R, size: u64, sector: u32, label: &str) -> Result<(), Error> {
    if sector != 512 {
        return Err(Error::refused(format!("a disk with sectors of {sector} bytes")));
    }
    let mut block = 4096;
    while size / u64::from(block) > u64::from(u32::MAX) {
        block *= 2;
    }
    let plan = mkfs::plan_format(size, block, RECORD, Some(label), None)?;
    let mut disk = Disk::new(raw, size, sector)?;
    let zeros = vec![0; ENDS];
    disk.raw.write(0, &zeros)?;
    disk.raw.write(size - ENDS as u64, &zeros)?;
    disk.raw.barrier()?;
    let mut to = NoBoot {
        disk: &mut disk,
        boot: Vec::new(),
    };
    mkfs::format_with_plan(&mut to, &plan)?;
    let boot = to.boot;
    disk.commit()?;
    disk.raw.write(0, &boot)?;
    Ok(disk.raw.barrier()?)
}
