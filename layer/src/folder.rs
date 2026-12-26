//! What a folder keeps of the files in it: names, which have to lead to the right file, and copies of the dates.

use crate::disk::{Disk, Raw};
use crate::volume::{Id, Result, Volume, ROOT};
use fs_ntfs::error::Error;
use fs_ntfs::idx_block::{self, IndexAllocation};
use fs_ntfs::index_io::{self, IndexEntryLocation};
use fs_ntfs::{mft_io, read, write};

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

fn twins(path: &str) -> Error {
    Error::refused(format!(
        "another name differs from '{path}' only in the size of letters"
    ))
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
    Ok(!is_named(d, record, folder, name)? && entry(d, folder, name)?.is_some_and(|(_, e)| e.sequence != uses))
}

/// Where a name lies, to the letter: in the record of the folder or in one of its blocks.
type Place = (Option<(IndexAllocation, u64)>, IndexEntryLocation);
fn entry<R: Raw>(d: &mut Disk<R>, folder: u64, name: &str) -> Result<Option<Place>> {
    let (_, root) = mft_io::read_mft_record_io(d, folder)?;
    if let Some(e) = index_io::find_index_entry(&root, name, None)? {
        return Ok(Some((None, e)));
    }
    if index_io::index_root_flags(&root).unwrap_or(0) & index_io::IH_FLAG_HAS_SUBNODES == 0 {
        return Ok(None);
    }
    let all = idx_block::load_for_directory_io(d, folder)?;
    for vcn in all.tree_block_vcns(d)? {
        let block = idx_block::read_indx_block_io(d, &all, vcn)?;
        if let Some(e) = index_io::find_entry_in_indx_block(&block, name, None)? {
            return Ok(Some((Some((all, vcn)), e)));
        }
    }
    Ok(None)
}

/// The folders get the dates the file has now. Windows shows a folder by them until somebody opens
/// the file, and the engine writes them only when a name is made.
pub fn show_dates<R: Raw>(d: &mut Disk<R>, record: u64) -> Result<()> {
    let s = read::read_stat(d, record)?;
    let dates = [s.created_nt, s.modified_nt, s.mft_modified_nt, s.accessed_nt];
    let dates = dates.map(u64::to_le_bytes).concat();
    for n in write::read_file_names_by_record_number_io(d, record)? {
        let folder = n.parent_reference & RECORD;
        let Some((block, e)) = entry(d, folder, &n.name)?.filter(|(_, e)| e.file_record_number == record) else {
            continue;
        };
        let put = |b: &mut [u8]| {
            // After the head of the entry and the number of the folder.
            b[e.record_offset + 0x18..e.record_offset + 0x38].copy_from_slice(&dates);
            Ok(())
        };
        match block {
            None => mft_io::update_mft_record_io(d, folder, put)?,
            Some((all, vcn)) => idx_block::update_indx_block_io(d, &all, vcn, put)?,
        }
    }
    Ok(())
}
