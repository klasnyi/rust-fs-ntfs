//! What lies in a folder, read past every other driver: the one of macOS shows some files wrong
//! and says nothing, so the app compares its list with this one before it erases a disk.

use crate::disk::Raw;
use crate::volume::{Result, Volume};
use fs_ntfs::read;

/// Windows keeps something in place of the content: a link, a file packed as programs are, one
/// that is only in the cloud.
const REPARSE: u32 = 0x400;
const ENCRYPTED: u32 = 0x4000;

pub struct Item {
    /// As it is on the disk.
    pub name: String,
    pub record: u64,
    pub is_dir: bool,
    pub size: u64,
    pub replaced: bool,
    pub encrypted: bool,
}

impl<R: Raw> Volume<R> {
    /// `folder` is a record: nobody changes the disk while it is read. The root is `ROOT`.
    pub fn look(&mut self, folder: u64, mut each: impl FnMut(Item)) -> Result<()> {
        for e in read::read_dir_entries(&mut self.disk, folder)? {
            if read::listed_to_hosts(&e) {
                let s = read::read_stat(&mut self.disk, e.record_number)?;
                each(Item {
                    name: e.name,
                    record: e.record_number,
                    is_dir: s.is_dir,
                    size: s.size,
                    replaced: s.file_attributes & REPARSE != 0,
                    encrypted: s.file_attributes & ENCRYPTED != 0,
                });
            }
        }
        Ok(())
    }
}
