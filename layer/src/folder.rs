//! What a folder keeps of the files in it: names, which have to lead to the right file, and copies of the dates.

use crate::disk::{Disk, Raw};
use crate::volume::{Id, Result, Volume, ROOT};
use fs_ntfs::attr_io::AttrType;
use fs_ntfs::error::Error;
use fs_ntfs::idx_block::{self, IndexAllocation};
use fs_ntfs::index_io::{self, IndexEntryLocation};
use fs_ntfs::{attr_io, attr_resize, bitmap, mft_io, read, write};

const RECORD: u64 = 0xffff_ffff_ffff;

impl<R: Raw> Volume<R> {
    /// Where the item is. The engine takes the first name that differs only in the size of letters,
    /// and Linux makes two such names in one folder: a path has to lead back to the item.
    pub(crate) fn path_of(&mut self, id: Id) -> Result<String> {
        if id == ROOT {
            return Ok("/".into());
        }
        self.record(id)?;
        let (up, name) = self.place(id)?;
        let path = self.path(*up, name)?;
        match self.find_path(&path)? {
            there if there == id => Ok(path),
            _ => Err(twins(&path)),
        }
    }

    /// The item with this name, and its path. The same as there: never the one with other letters
    /// if there is one with these.
    pub(crate) fn at(&mut self, folder: Id, name: &str) -> Result<(String, Id)> {
        self.path_of(folder)?;
        let name = self.name_there(folder, name)?;
        let path = self.path(folder, &name)?;
        let id = self.find_path(&path)?;
        let (folder, record) = (self.record(folder)?, self.record(id)?);
        if !is_named(&mut self.disk, record, folder, &name)? {
            let all = read::read_dir_entries(&mut self.disk, folder)?;
            if all.iter().any(|e| e.name == name && e.record_number != record) {
                return Err(twins(&path));
            }
        }
        Ok((path, id))
    }
}

/// The name at the end of a path.
pub fn last(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or_default()
}

pub fn id_of<R: Raw>(disk: &mut Disk<R>, record: u64) -> Result<Id> {
    if record == ROOT {
        return Ok(ROOT);
    }
    let (_, bytes) = mft_io::read_mft_record_io(disk, record)?;
    if mft_io::record_flags(&bytes) & mft_io::MFT_FLAG_IN_USE == 0 {
        return Err(Error::not_found("the file is gone"));
    }
    Ok(record | u64::from(mft_io::record_sequence(&bytes)) << 48)
}

/// Some disks give every file a second, short name (8.3); it goes with the name it shortens. Without
/// it the folder is in another order, and the path may lead to a name in other letters.
pub fn drop_short_name<R: Raw>(d: &mut Disk<R>, path: &str, record: u64) -> Result<()> {
    write::drop_short_name_io(d, path)?;
    match read::resolve_path(d, path)? {
        there if there == record => Ok(()),
        _ => Err(twins(path)),
    }
}

fn twins(path: &str) -> Error {
    Error::refused(format!(
        "another name differs from '{path}' only in the size of letters"
    ))
}

/// A path is looked up again and again while the folders change under it, and may lead to a name in
/// other letters. So afterwards the file itself has to know: it has lost the name it had in a
/// folder, and has got the one meant for it. An error here undoes the whole change.
pub fn has_moved<R: Raw>(d: &mut Disk<R>, record: u64, from: (Id, &str), to: Option<(Id, &str)>) -> Result<()> {
    let got = match to {
        Some((folder, name)) => is_named(d, record, folder & RECORD, name)?,
        None => true,
    };
    if !got || to != Some(from) && is_named(d, record, from.0 & RECORD, from.1)? {
        return Err(twins(from.1));
    }
    Ok(())
}

/// Whether the file itself knows this name in this folder, to the letter.
fn is_named<R: Raw>(d: &mut Disk<R>, record: u64, folder: u64, name: &str) -> Result<bool> {
    let all = write::read_file_names_by_record_number_io(d, record)?;
    Ok(all
        .iter()
        .any(|n| n.name == name && n.parent_reference & RECORD == folder))
}

/// Whether the name is left from a file whose record, used for the `uses`th time, another one has by now.
pub fn is_old<R: Raw>(d: &mut Disk<R>, record: u64, uses: u16, folder: u64, name: &str) -> Result<bool> {
    // The folder is searched only for a name the file does not know: a folder may be long.
    Ok(!is_named(d, record, folder, name)? && entry(d, folder, record, name)?.is_some_and(|e| e.uses != uses))
}

/// Where the name of a file lies in its folder.
struct Entry {
    /// The block of the folder; without it the entry is in the record of the folder.
    block: Option<(IndexAllocation, u64)>,
    at: usize,
    /// The number of uses of the record it was made for.
    uses: u16,
}

/// The entry with this very name and this very file. The engine takes the first name that is the
/// same in any letters; the others lie right behind it.
fn entry<R: Raw>(d: &mut Disk<R>, folder: u64, record: u64, name: &str) -> Result<Option<Entry>> {
    let name_there: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let number = |node: &[u8], at: usize, n: usize| {
        let bytes = node.get(at..at + n)?;
        Some(bytes.iter().rev().fold(0, |all, b| all << 8 | u64::from(*b)))
    };
    // The file, 8 bytes; the length of the entry; marks at 12, 2 is the last one; the key at 16, in it the length of the
    // name at 0x40 and the name at 0x42.
    let very = |node: &[u8], first: IndexEntryLocation| {
        let mut at = first.record_offset;
        while number(node, at + 12, 2)? & 2 == 0 {
            let letters = number(node, at + 0x50, 1)? as usize * 2;
            if node.get(at + 0x52..at + 0x52 + letters)? == name_there && number(node, at, 6)? == record {
                return Some((at, number(node, at + 6, 2)? as u16));
            }
            at += (number(node, at + 8, 2)? as usize).max(16);
        }
        None
    };
    let (_, root) = mft_io::read_mft_record_io(d, folder)?;
    // Windows may keep this list out of the first record of the folder; the engine changes no copies there either.
    let Some(flags) = index_io::index_root_flags(&root) else {
        return Ok(None);
    };
    if let Some((at, uses)) = index_io::find_index_entry(&root, name, None)?.and_then(|e| very(&root, e)) {
        return Ok(Some(Entry { block: None, at, uses }));
    }
    if flags & index_io::IH_FLAG_HAS_SUBNODES == 0 {
        return Ok(None);
    }
    let all = idx_block::load_for_directory_io(d, folder)?;
    for vcn in all.tree_block_vcns(d)? {
        let block = idx_block::read_indx_block_io(d, &all, vcn)?;
        if let Some((at, uses)) = index_io::find_entry_in_indx_block(&block, name, None)?.and_then(|e| very(&block, e))
        {
            let block = Some((all, vcn));
            return Ok(Some(Entry { block, at, uses }));
        }
    }
    Ok(None)
}

/// A folder whose last file is gone gets the shape of a new one. The engine leaves it a list that
/// is an empty block, and macOS does not open such a folder at all (seen 26.12.2026).
pub fn settle<R: Raw>(d: &mut Disk<R>, folder: Id) -> Result<()> {
    let folder = folder & RECORD;
    let (_, r) = mft_io::read_mft_record_io(d, folder)?;
    let flags = index_io::index_root_flags(&r).unwrap_or(0);
    if flags & index_io::IH_FLAG_HAS_SUBNODES == 0 || index_io::index_root_has_real_entries(&r)? {
        return Ok(());
    }
    if attr_io::find_attribute(&r, AttrType::AttributeList, None).is_some() {
        // shortcut: a list in several records stays as it is, when a folder that large is emptied for real.
        return Ok(());
    }
    let all = idx_block::load_for_directory_io(d, folder)?;
    let mut left = Vec::new();
    for vcn in all.tree_block_vcns(d)? {
        index_io::collect_indx_block_entries(&idx_block::read_indx_block_io(d, &all, vcn)?, &mut left)?;
    }
    if !left.is_empty() {
        return Ok(());
    }
    mft_io::update_mft_record_io(d, folder, |r| {
        for kind in [AttrType::IndexAllocation, AttrType::Bitmap] {
            if let Some(a) = attr_io::find_attribute(r, kind, Some("$I30")) {
                let used = u32::from_le_bytes([r[0x18], r[0x19], r[0x1A], r[0x1B]]) as usize;
                r.copy_within(a.attr_offset + a.attr_length..used, a.attr_offset);
                r[used - a.attr_length..used].fill(0);
                r[0x18..0x1C].copy_from_slice(&((used - a.attr_length) as u32).to_le_bytes());
            }
        }
        let root = attr_io::find_attribute(r, AttrType::IndexRoot, Some("$I30"));
        let root = root.ok_or_else(|| Error::io("the folder has lost its list"))?;
        let at = attr_io::resident_value_start(&root).ok_or_else(|| Error::io("the list of the folder"))?;
        // What the blocks are like stays; then the head, 32 bytes with the only entry: the last one, 16 bytes long.
        let mut empty = [0; 48];
        empty[..16].copy_from_slice(&r[at..at + 16]);
        for (place, value) in [(16, 16), (20, 32), (24, 32), (40, 16), (44, 2)] {
            empty[place] = value;
        }
        attr_resize::set_resident_value(r, root.attr_offset, &empty)
    })?;
    let used = bitmap::locate_bitmap_io(d)?;
    for (start, blocks) in all.runs.iter().filter_map(|r| r.lcn.map(|start| (start, r.length))) {
        bitmap::free_io(d, &used, start, blocks)?;
    }
    Ok(())
}

/// The folders get the dates the file has now. Windows shows a folder by them until somebody opens
/// the file, and the engine writes them only when a name is made.
pub fn show_dates<R: Raw>(d: &mut Disk<R>, record: u64) -> Result<()> {
    let s = read::read_stat(d, record)?;
    let dates = [s.created_nt, s.modified_nt, s.mft_modified_nt, s.accessed_nt];
    let dates = dates.map(u64::to_le_bytes).concat();
    for n in write::read_file_names_by_record_number_io(d, record)? {
        let folder = n.parent_reference & RECORD;
        let Some(Entry { block, at, .. }) = entry(d, folder, record, &n.name)? else {
            continue;
        };
        let put = |b: &mut [u8]| {
            // After the head of the entry and the number of the folder.
            b[at + 0x18..at + 0x38].copy_from_slice(&dates);
            Ok(())
        };
        match block {
            None => mft_io::update_mft_record_io(d, folder, put)?,
            Some((all, vcn)) => idx_block::update_indx_block_io(d, &all, vcn, put)?,
        }
    }
    Ok(())
}
