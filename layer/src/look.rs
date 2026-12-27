//! What lies in a folder, read past every other driver: the one of macOS shows some files wrong
//! and says nothing, so the app compares its list with this one before it erases a disk.

use crate::disk::{Disk, Raw};
use crate::folder::is_old;
use crate::names::from_disk;
use crate::volume::{Id, Result, Volume, ROOT};
use fs_ntfs::attr_io::{self, AttrType};
use fs_ntfs::error::Error;
use fs_ntfs::{mft_io, read};
use std::collections::HashSet;

/// Windows keeps something in place of the content: a link, a file packed as programs are, one
/// that is only in the cloud.
const REPARSE: u32 = 0x400;
const ENCRYPTED: u32 = 0x4000;

pub struct Item {
    /// As macOS shows it.
    pub name: String,
    pub id: Id,
    pub is_dir: bool,
    pub size: u64,
    pub replaced: bool,
    pub encrypted: bool,
    /// Named streams, but for the one that tells Windows a file is from the internet, and those a
    /// server keeps for a Mac if there is nothing in them.
    pub streams: usize,
    /// As the disk keeps them.
    pub created: u64,
    pub modified: u64,
}

fn streams<R: Raw>(d: &mut Disk<R>, record: u64) -> Result<usize> {
    let data = AttrType::Data as u32;
    let (_, bytes) = mft_io::read_mft_record_io(d, record)?;
    let mut names: HashSet<String> = if attr_io::find_attribute(&bytes, AttrType::AttributeList, None).is_some() {
        let list = read::read_attribute_value(d, record, AttrType::AttributeList, None)?;
        let all = read::parse_attribute_list(&list)?;
        all.into_iter()
            .filter(|e| e.type_code == data)
            .filter_map(|e| e.name)
            .collect()
    } else {
        let all = attr_io::iter_attributes(&bytes).filter(|a| a.type_code == data && a.name_length > 0);
        all.map(|a| attr_io::decode_attr_name(&bytes, &a)).collect()
    };
    names.remove("Zone.Identifier");
    names.remove("");
    // Finder sets the first one on everything it copies to a server and takes the value away again.
    for (name, from, to) in [("AFP_AfpInfo", 16, 48), ("AFP_Resource", 0, usize::MAX)] {
        if names.contains(name) {
            let value = read::read_attribute_value(d, record, AttrType::Data, Some(name))?;
            if value.iter().take(to).skip(from).all(|&b| b == 0) {
                names.remove(name);
            }
        }
    }
    Ok(names.len())
}

impl<R: Raw> Volume<R> {
    /// Tells of everything it can read; an error after that means that there may be more in the folder.
    pub fn look(&mut self, folder: Id, mut each: impl FnMut(Item)) -> Result<()> {
        let record = self.record(folder)?;
        let mut whole = self.see_whole(folder);
        for e in read::read_dir_entries(&mut self.disk, record)? {
            let item = if read::listed_to_hosts(&e) {
                self.item(record, &e)
            } else if record == ROOT && e.name.starts_with(['$', '.']) {
                continue;
            } else {
                Err(Error::io(
                    "the list of the folder leads from a name to a file of the disk itself",
                ))
            };
            match item {
                Ok(item) => each(item),
                Err(e) => whole = whole.and(Err(e)),
            }
        }
        whole
    }

    fn item(&mut self, folder: u64, e: &read::DirEntry) -> Result<Item> {
        let s = read::read_stat(&mut self.disk, e.record_number)?;
        let (_, bytes) = mft_io::read_mft_record_io(&mut self.disk, e.record_number)?;
        // A name may be left from a file whose record another one has by now: it must not lead there.
        let uses = mft_io::record_sequence(&bytes);
        let old = is_old(&mut self.disk, e.record_number, uses, folder, &e.name).unwrap_or(false);
        let uses = uses.wrapping_sub(old as u16);
        Ok(Item {
            name: from_disk(&e.name),
            id: e.record_number | u64::from(uses) << 48,
            is_dir: s.is_dir,
            size: s.size,
            replaced: s.file_attributes & REPARSE != 0,
            encrypted: s.file_attributes & ENCRYPTED != 0,
            streams: streams(&mut self.disk, e.record_number)?,
            created: s.created_nt,
            modified: s.modified_nt,
        })
    }
}
