//! What lies in a folder, read past every other driver: the one of macOS shows some files wrong
//! and says nothing, so the app compares its list with this one before it erases a disk.

use crate::disk::{Disk, Raw};
use crate::folder::{is_old, knows};
use crate::index::home;
use crate::names::from_disk;
use crate::volume::{Id, Result, Volume, ROOT, SHORT};
use fs_ntfs::attr_io::{self, AttrType};
use fs_ntfs::error::Error;
use fs_ntfs::{data_runs, idx_block, index_io, mft_io, read};
use std::collections::HashSet;

/// Windows keeps something in place of the content: a link, a file packed as programs are, one
/// that is only in the cloud.
const REPARSE: u32 = 0x400;
/// In the tag that tells what it is: it leads to another place.
const LINK: u32 = 0x2000_0000;
/// OneDrive and its like, whatever the four bits of `CLOUD_KIND` are.
const CLOUD: u32 = 0x9000_001A;
const CLOUD_KIND: u32 = 0xF000;
/// The content is not on the disk, or not all of it: OFFLINE, RECALL_ON_DATA_ACCESS.
const AWAY: u32 = 0x40_1000;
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

/// OneDrive marks whatever it keeps in step: a folder is still that very folder, and a file that is all here is read as any other.
fn is_replaced<R: Raw>(d: &mut Disk<R>, record: u64, s: &read::Stat) -> Result<bool> {
    if s.file_attributes & REPARSE == 0 {
        return Ok(false);
    }
    let value = read::read_attribute_value(d, record, AttrType::ReparsePoint, None).unwrap_or_default();
    let Some(tag) = value.first_chunk().map(|b| u32::from_le_bytes(*b)) else {
        return Ok(true);
    };
    if s.is_dir {
        return Ok(tag & LINK != 0);
    }
    Ok(tag & !CLOUD_KIND != CLOUD || s.file_attributes & AWAY != 0 || has_holes(d, record)?)
}

/// The records that tell where the content of a file lies.
pub(crate) fn parts_of<R: Raw>(d: &mut Disk<R>, record: u64) -> Result<Vec<u64>> {
    let (_, r) = mft_io::read_mft_record_io(d, record)?;
    if attr_io::find_attribute(&r, AttrType::AttributeList, None).is_none() {
        return Ok(vec![record]);
    }
    let all = read::read_attribute_value(d, record, AttrType::AttributeList, None)?;
    let mut parts: Vec<_> = read::parse_attribute_list(&all)?
        .into_iter()
        .filter(|e| e.type_code == AttrType::Data as u32 && e.name.is_none())
        .map(|e| e.record_number)
        .collect();
    parts.dedup();
    Ok(parts)
}

/// A part of the file has no place on the disk.
fn has_holes<R: Raw>(d: &mut Disk<R>, record: u64) -> Result<bool> {
    for part in parts_of(d, record)? {
        let (_, r) = mft_io::read_mft_record_io(d, part)?;
        let Some(a) = attr_io::find_attribute(&r, AttrType::Data, None).filter(|a| !a.is_resident) else {
            continue;
        };
        let from = a.attr_offset + usize::from(a.non_resident_mapping_pairs_offset.unwrap_or(0));
        let runs = data_runs::decode_runs(r.get(from..a.attr_offset + a.attr_length).unwrap_or_default())?;
        if runs.iter().any(|r| r.lcn.is_none()) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The names in every block of a damaged list that can still be read. The way through the list may be lost, so blocks nothing leads to
/// any more are among them: a name is told only if its file knows it.
fn left_of<R: Raw>(d: &mut Disk<R>, folder: u64) -> Vec<read::DirEntry> {
    let mut all = Vec::new();
    let root = home(d, folder, AttrType::IndexRoot).and_then(|at| mft_io::read_mft_record_io(d, at));
    if let Ok((_, r)) = root {
        let _ = index_io::collect_index_root_entries(&r, &mut all);
    }
    if let Ok(blocks) = idx_block::load_for_directory_io(d, folder) {
        for vcn in blocks.allocated_block_vcns() {
            if let Ok(block) = idx_block::read_indx_block_io(d, &blocks, vcn) {
                let _ = index_io::collect_indx_block_entries(&block, &mut all);
            }
        }
    }
    let mut seen = HashSet::new();
    all.retain(|e| {
        e.namespace != SHORT
            && seen.insert((e.name.clone(), e.file_record_number))
            && knows(d, e.file_record_number, e.sequence, folder, &e.name).unwrap_or(false)
    });
    let entry = |e: index_io::DirEntryRaw| read::DirEntry {
        name: e.name,
        record_number: e.file_record_number,
        is_dir: e.file_attributes & 0x1000_0000 != 0,
    };
    all.into_iter().map(entry).collect()
}

impl<R: Raw> Volume<R> {
    /// Tells of everything it can read; an error after that means that there may be more in the folder.
    pub fn look(&mut self, folder: Id, mut each: impl FnMut(Item)) -> Result<()> {
        let record = self.record(folder)?;
        let mut whole = self.see_whole(folder);
        let all = read::read_dir_entries(&mut self.disk, record).unwrap_or_else(|e| {
            whole = std::mem::replace(&mut whole, Ok(())).and(Err(e));
            left_of(&mut self.disk, record)
        });
        for e in all {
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
            replaced: is_replaced(&mut self.disk, e.record_number, &s)?,
            encrypted: s.file_attributes & ENCRYPTED != 0,
            streams: streams(&mut self.disk, e.record_number)?,
            created: s.created_nt,
            modified: s.modified_nt,
        })
    }
}
