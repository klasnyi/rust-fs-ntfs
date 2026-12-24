//! One open NTFS volume. Items are known by their record number, as FSKit knows them.

use crate::disk::{Disk, Map, Raw};
use fs_ntfs::attr_io::AttrType;
use fs_ntfs::error::{Error, Kind};
use fs_ntfs::{bitmap, fsck, mft_bitmap, read, write};
use std::collections::HashMap;

pub const ROOT: u64 = read::ROOT_RECORD_NUMBER;

type Result<T> = std::result::Result<T, Error>;

pub struct Info {
    pub total: u64,
    pub free: u64,
    pub block: u32,
    pub label: String,
}

/// Where the "in use" bits are now; the bits of the records move as the volume fills.
fn map<R: Raw>(disk: &mut Disk<R>) -> Result<Map> {
    let clusters = bitmap::locate_bitmap_io(disk)?;
    let records = mft_bitmap::locate_io(disk)?;
    let size = clusters.params.cluster_size;
    let mut runs = clusters.runs;
    if let mft_bitmap::MftBitmapLayout::NonResident { runs: more, .. } = records.layout {
        runs.extend(more);
    }
    let bitmaps = runs
        .iter()
        .filter_map(|r| r.lcn.map(|l| (l * size, (l + r.length) * size)))
        .collect();
    Ok(Map {
        record_size: clusters.params.file_record_size as usize,
        bitmaps,
    })
}

pub struct Volume<R: Raw> {
    pub disk: Disk<R>,
    writable: bool,
    /// The volume is marked "not closed" while this is true.
    marked: bool,
    /// The folder and the name of every item in use; the engine finds items by path.
    items: HashMap<u64, (u64, String)>,
}

impl<R: Raw> Volume<R> {
    /// Refused for writing, with nothing written: a volume not closed properly, by us or by
    /// Windows, and one that a sleeping Windows will come back to.
    pub fn open(mut disk: Disk<R>, writable: bool) -> Result<Self> {
        read::read_volume_info(&mut disk)?;
        if writable {
            fsck::prepare_rw_mount_io(&mut disk)?;
        }
        Ok(Volume {
            disk,
            writable,
            marked: false,
            items: HashMap::new(),
        })
    }

    /// Everything is on the disk and the volume is marked as closed.
    pub fn close(&mut self) -> Result<()> {
        self.disk.commit()?;
        if self.marked {
            fsck::clear_dirty_io(&mut self.disk)?;
            self.disk.commit()?;
            self.marked = false;
        }
        Ok(())
    }

    pub fn info(&mut self) -> Result<Info> {
        let v = read::read_volume_info(&mut self.disk)?;
        let map = bitmap::locate_bitmap_io(&mut self.disk)?;
        let free = bitmap::count_free_io(&mut self.disk, &map)?;
        let block = v.cluster_size;
        Ok(Info {
            total: v.total_clusters * u64::from(block),
            free: free * u64::from(block),
            block,
            label: v.label,
        })
    }

    /// The first change marks the volume "not closed", so that a computer which gets it
    /// after a break knows to check it.
    fn changing(&mut self) -> Result<&mut Disk<R>> {
        if !self.writable {
            return Err(Error::refused("the volume is open for reading only"));
        }
        if !self.marked {
            fsck::set_dirty_io(&mut self.disk)?;
            self.disk.commit()?;
            self.marked = true;
        }
        self.disk.map = map(&mut self.disk)?;
        Ok(&mut self.disk)
    }

    fn path(&self, folder: u64, name: &str) -> Result<String> {
        if name.is_empty() || name.contains('/') {
            return Err(Error::invalid(format!("the name '{name}'")));
        }
        let mut path = format!("/{name}");
        let mut at = folder;
        while at != ROOT {
            let (up, own) = self
                .items
                .get(&at)
                .ok_or_else(|| Error::not_found(format!("item {at} was not looked up")))?;
            path = format!("/{own}{path}");
            at = *up;
        }
        Ok(path)
    }

    fn path_of(&self, id: u64) -> Result<String> {
        let (up, own) = self
            .items
            .get(&id)
            .ok_or_else(|| Error::not_found(format!("item {id} was not looked up")))?;
        self.path(*up, own)
    }

    fn remember(&mut self, folder: u64, name: &str, id: u64) {
        self.items.insert(id, (folder, name.to_string()));
    }

    pub fn find(&mut self, folder: u64, name: &str) -> Result<u64> {
        let path = self.path(folder, name)?;
        let id = read::resolve_path(&mut self.disk, &path)?;
        self.remember(folder, name, id);
        Ok(id)
    }

    /// The caller does not need the item any more.
    pub fn forget(&mut self, id: u64) {
        self.items.remove(&id);
    }

    pub fn stat(&mut self, id: u64) -> Result<read::Stat> {
        read::read_stat(&mut self.disk, id)
    }

    pub fn list(&mut self, folder: u64) -> Result<Vec<read::DirEntry>> {
        let mut all = read::read_dir_entries(&mut self.disk, folder)?;
        all.retain(read::listed_to_hosts);
        Ok(all)
    }

    pub fn read(&mut self, id: u64, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let data = read::read_attribute_range(
            &mut self.disk,
            id,
            AttrType::Data,
            None,
            offset,
            buf.len(),
        )?;
        buf[..data.len()].copy_from_slice(&data);
        Ok(data.len())
    }

    /// Writes past the end make the file longer; a gap reads back as zeros.
    pub fn write(&mut self, id: u64, offset: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let path = self.path_of(id)?;
        match write::write_at_io(self.changing()?, &path, offset, data)? {
            n if n == data.len() as u64 => Ok(()),
            n => Err(Error::io(format!("{n} of {} bytes written", data.len()))),
        }
    }

    pub fn set_size(&mut self, id: u64, size: u64) -> Result<()> {
        write::truncate_by_record_number_io(self.changing()?, id, size).map(|_| ())
    }

    pub fn set_times(&mut self, id: u64, times: write::FileTimes) -> Result<()> {
        write::set_times_by_record_number_io(self.changing()?, id, times)
    }

    pub fn create(&mut self, folder: u64, name: &str, is_folder: bool) -> Result<u64> {
        let path = self.path(folder, name)?;
        let parent = &path[..path.len() - name.len()];
        let disk = self.changing()?;
        let make = if is_folder {
            write::mkdir_io
        } else {
            write::create_file_io
        };
        let id = make(disk, parent, name)?;
        self.remember(folder, name, id);
        Ok(id)
    }

    pub fn remove(&mut self, folder: u64, name: &str) -> Result<()> {
        let path = self.path(folder, name)?;
        let id = read::resolve_path(&mut self.disk, &path)?;
        write::remove_io(self.changing()?, &path)?;
        self.forget(id);
        Ok(())
    }

    /// Rename or move. With `replace`, a file or an empty folder in the way is replaced.
    pub fn rename(
        &mut self,
        folder: u64,
        name: &str,
        to: u64,
        new: &str,
        replace: bool,
    ) -> Result<()> {
        let (from, dest) = (self.path(folder, name)?, self.path(to, new)?);
        let id = read::resolve_path(&mut self.disk, &from)?;
        let disk = self.changing()?;
        if folder == to {
            write::rename_replace_io(disk, &from, new, replace)?;
        } else {
            if replace {
                match write::remove_io(disk, &dest) {
                    Err(e) if e.kind() != Kind::NotFound => return Err(e),
                    _ => {}
                }
            }
            write::move_to_io(disk, &from, &dest[..dest.len() - new.len()], new)?;
        }
        self.remember(to, new, id);
        Ok(())
    }

    pub fn link(&mut self, folder: u64, name: &str, to: u64, new: &str) -> Result<()> {
        let (from, dest) = (self.path(folder, name)?, self.path(to, new)?);
        write::link_io(
            self.changing()?,
            &from,
            &dest[..dest.len() - new.len()],
            new,
        )
    }
}
