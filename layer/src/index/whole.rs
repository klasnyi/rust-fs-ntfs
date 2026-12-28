//! Is the list of a folder whole: only then names may change in it.

use super::{file_of, home, name_of, number, part, runs_of, List, Node};
use crate::disk::{Disk, Raw};
use crate::folder::knows;
use crate::volume::{Result, SHORT};
use fs_ntfs::attr_io::AttrType;
use fs_ntfs::error::Error;
use fs_ntfs::{bitmap, mft_io, read};
use std::cell::RefCell;
use std::collections::HashSet;

/// The files by the kinds of their names. A short name is not told to anybody, so its file has to have another one here.
#[derive(Default)]
pub struct Kinds {
    short: HashSet<u64>,
    other: HashSet<u64>,
}

impl Kinds {
    pub fn add(&mut self, (names, _): &Node) {
        for e in names {
            let short = e.0.get(0x51) == Some(&SHORT);
            let files = if short { &mut self.short } else { &mut self.other };
            files.insert(file_of(e));
        }
    }
    pub fn check(&self) -> Result<()> {
        match self.short.is_subset(&self.other) {
            true => Ok(()),
            false => Err(Error::io("the list of the folder has a short name alone")),
        }
    }
}

/// Every name says which folder it is from: a damaged list may lead to that of another one.
pub fn all_from(folder: u64, (names, _): &Node) -> Result<()> {
    match names
        .iter()
        .all(|e| number(&e.0, 16, 6).is_ok_and(|from| from == folder))
    {
        true => Ok(()),
        false => Err(Error::io("the list of the folder has names of another one")),
    }
}

impl List {
    /// The engine reads the list more strictly. Where it sees other blocks the folder is damaged,
    /// and what is written here would hide files.
    pub fn check<R: Raw>(&self, d: &mut Disk<R>) -> Result<()> {
        let strict = self.blocks.tree_block_vcns(d)?;
        let mut mine = Vec::new();
        let kinds = RefCell::new(Kinds::default());
        let strange = |node: &Node, _| {
            kinds.borrow_mut().add(node);
            all_from(self.folder, node).is_err().then_some(0)
        };
        let strange = self.find(d, &mut vec![(None, 0)], &mut mine, &strange)?;
        mine.sort_unstable();
        // A new block is written without being read: it must not be a place the disk itself needs.
        let own = bitmap::locate_bitmap_io(d)?;
        let at = home(d, self.folder, AttrType::Bitmap)?;
        let (_, r) = mft_io::read_mft_record_io(d, at)?;
        let map = runs_of(&r, &part(&r, AttrType::Bitmap)?)?;
        let mut places = self
            .blocks
            .runs
            .iter()
            .chain(&map)
            .filter_map(|r| r.lcn.map(|lcn| (lcn, r.length)));
        // A map that speaks of blocks past the end of the list is not the map of this list.
        let (cluster, block) = (self.blocks.params.cluster_size, self.blocks.block_size);
        let unit = if cluster > block { 512 } else { cluster };
        let last = self
            .blocks
            .allocated_block_vcns()
            .last()
            .map_or(0, |vcn| vcn * unit + block);
        let strange = strange || last > self.blocks.data_length;
        if strange || mine != strict || places.any(|(lcn, n)| own.covers_the_volumes_own(lcn, n)) {
            return Err(Error::io("the list of the folder is damaged"));
        }
        kinds.into_inner().check()
    }

    /// A cut may leave a block in use that nothing leads to, with old copies of names. But a file that knows its name here and is
    /// not in the list is hidden by some damage.
    pub fn nothing_hidden<R: Raw>(&self, d: &mut Disk<R>) -> Result<()> {
        let mut left = self.blocks.allocated_block_vcns();
        let reached = self.blocks.tree_block_vcns(d)?;
        left.retain(|vcn| !reached.contains(vcn));
        if left.is_empty() {
            return Ok(());
        }
        let seen = read::read_dir_entries(d, self.folder)?;
        let seen: HashSet<u64> = seen.iter().map(|e| e.record_number).collect();
        for vcn in left {
            let Ok((node, _)) = self.node(d, Some(vcn)) else {
                continue;
            };
            for e in node.0.iter().filter(|e| !seen.contains(&file_of(e))) {
                if knows(d, file_of(e), number(&e.0, 6, 2)? as u16, self.folder, &name_of(e))? {
                    return Err(Error::io("the list of the folder is damaged"));
                }
            }
        }
        Ok(())
    }
}
