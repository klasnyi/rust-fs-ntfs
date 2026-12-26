//! What a folder keeps of the files in it: names, which have to lead to the right file, and copies of the dates.

use crate::disk::{Disk, Raw};
use crate::volume::{Id, Result, Volume, ROOT};
use fs_ntfs::error::Error;
use fs_ntfs::index_io::{self, IndexEntryLocation};
use fs_ntfs::{idx_block, mft_io, read, write};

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
            if all.iter().any(|e| e.name == name) {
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
pub fn is_named<R: Raw>(d: &mut Disk<R>, record: u64, folder: u64, name: &str) -> Result<bool> {
    let all = write::read_file_names_by_record_number_io(d, record)?;
    Ok(all
        .iter()
        .any(|n| n.name == name && n.parent_reference & RECORD == folder))
}

/// The folders get the dates the file has now. Windows shows a folder by them until somebody opens
/// the file, and the engine writes them only when a name is made.
pub fn show_dates<R: Raw>(d: &mut Disk<R>, record: u64) -> Result<()> {
    let s = read::read_stat(d, record)?;
    let dates = [s.created_nt, s.modified_nt, s.mft_modified_nt, s.accessed_nt];
    let dates = dates.map(u64::to_le_bytes).concat();
    // After the head of the entry and the number of the folder.
    let place = |e: &IndexEntryLocation| e.record_offset + 0x18..e.record_offset + 0x38;
    for n in write::read_file_names_by_record_number_io(d, record)? {
        let folder = n.parent_reference & RECORD;
        let (_, root) = mft_io::read_mft_record_io(d, folder)?;
        if let Some(e) = index_io::find_index_entry(&root, &n.name, None)? {
            if e.file_record_number == record && root[place(&e)] != dates {
                mft_io::update_mft_record_io(d, folder, |r| {
                    r[place(&e)].copy_from_slice(&dates);
                    Ok(())
                })?;
            }
            continue;
        }
        if index_io::index_root_flags(&root).unwrap_or(0) & index_io::IH_FLAG_HAS_SUBNODES == 0 {
            continue;
        }
        let ia = idx_block::load_for_directory_io(d, folder)?;
        for vcn in ia.tree_block_vcns(d)? {
            let block = idx_block::read_indx_block_io(d, &ia, vcn)?;
            if let Some(e) = index_io::find_entry_in_indx_block(&block, &n.name, None)? {
                if e.file_record_number == record && block[place(&e)] != dates {
                    idx_block::update_indx_block_io(d, &ia, vcn, |b| {
                        b[place(&e)].copy_from_slice(&dates);
                        Ok(())
                    })?;
                }
                break;
            }
        }
    }
    Ok(())
}
