//! One open NTFS volume. Items are known by a number, as FSKit knows them.

use crate::disk::{Disk, Map, Raw};
use crate::folder::{drop_short_name, has_moved, id_of, last, show_dates};
use crate::index::settle;
use crate::journal::Journal;
use crate::names::{from_disk, to_disk};
use fs_ntfs::attr_io::{self, AttrType};
use fs_ntfs::block_io::BlockIo;
use fs_ntfs::data_runs::{self, DataRun};
use fs_ntfs::error::{Error, Kind};
use fs_ntfs::{bitmap, fsck, mft_bitmap, mft_io, read, write};
use std::collections::HashMap;

/// An item: its record, and in the upper 16 bits how many times the record was used, so that
/// a number kept after the file is gone never leads to another file.
pub type Id = u64;

pub const ROOT: Id = read::ROOT_RECORD_NUMBER;
/// The kind of a name that Windows made up as the short one of another.
const SHORT: u8 = 2;

pub type Result<T> = std::result::Result<T, Error>;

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
    let cluster = clusters.params.cluster_size;
    let places = |runs: &[DataRun]| -> Vec<_> {
        let used = runs.iter().filter_map(|r| r.lcn.map(|l| (l, l + r.length)));
        used.map(|(a, b)| (a * cluster, b * cluster)).collect()
    };
    let mut bitmaps = places(&clusters.runs);
    if let mft_bitmap::MftBitmapLayout::NonResident { runs, .. } = &records.layout {
        bitmaps.extend(places(runs));
    }
    Ok(Map {
        record_size: clusters.params.file_record_size as usize,
        index_block: clusters.params.index_block_size as usize,
        bitmaps,
        clusters: places(&clusters.runs),
        cluster,
        table: clusters.params.mft_lcn * cluster,
    })
}

/// Our journal inside `$LogFile`, or `None` where the log is not as Windows and we make it.
fn journal<R: Raw>(disk: &mut Disk<R>) -> Result<Option<Journal>> {
    const LOG: u64 = 2;
    let (params, record) = mft_io::read_mft_record_io(disk, LOG)?;
    let Some(data) = attr_io::find_attribute(&record, AttrType::Data, None).filter(|a| !a.is_resident) else {
        return Ok(None);
    };
    let from = data.attr_offset + usize::from(data.non_resident_mapping_pairs_offset.unwrap_or(0));
    let runs = data_runs::decode_runs(&record[from..data.attr_offset + data.attr_length])?;
    let place = |r: &DataRun| r.lcn.map(|l| (l * params.cluster_size, r.length * params.cluster_size));
    let log: Option<Vec<_>> = runs.iter().map(place).collect();
    Ok(log.and_then(|log| Journal::new(log, disk.sector())))
}

fn remove<R: Raw>(d: &mut Disk<R>, path: &str, record: u64) -> Result<()> {
    drop_short_name(d, path, record)?;
    write::remove_io(d, path)
}

pub struct Volume<R: Raw> {
    pub disk: Disk<R>,
    writable: bool,
    /// The volume is marked "not closed" while this is true.
    marked: bool,
    /// The disk failed in the middle of a change: the mark stays for good.
    pub(crate) broken: bool,
    /// Free clusters when the disk was opened, once somebody has asked.
    free: Option<i64>,
    /// The folder and the name of every item in use; the engine finds items by path.
    items: HashMap<Id, (Id, String)>,
}

impl<R: Raw> Volume<R> {
    /// Refused for writing, with nothing written: a volume not closed properly, by us or by
    /// Windows, and one that a sleeping Windows will come back to.
    pub fn open(mut disk: Disk<R>, writable: bool) -> Result<Self> {
        // Nothing else may be needed before the journal is read: the power may have torn it.
        let boot = mft_io::read_boot_params_io(&mut disk)?;
        if writable && (boot.cluster_size as usize) < disk.sector() {
            // Windows makes no such volumes; one sector would hold blocks of several files.
            let why = format!("blocks of {} bytes on larger sectors", boot.cluster_size);
            return Err(Error::refused(why));
        }
        // A log that cannot be read is no reason to keep files from being read.
        let mut journal = journal(&mut disk).unwrap_or(None);
        let size = disk.size();
        let last = match journal.as_mut().map(|j| j.last(&mut disk.raw, size)) {
            Some(Err(_)) => {
                journal = None;
                None
            }
            last => last.transpose()?.flatten(),
        };
        // Without the mark somebody else has closed the disk since then, unless the mark itself was
        // being changed.
        let (mark, sector) = (mft_io::mft_record_offset(&boot, 3), disk.sector() as u64);
        let mark = mark / sector * sector..mark + boot.file_record_size;
        let open = fsck::is_dirty_io(&mut disk).unwrap_or(true);
        let last = last.filter(|all| open || all.iter().any(|c| mark.contains(&c.at)));
        if let Some(changes) = last {
            // Read only, they stay in memory and the disk is left as it is.
            disk.take_up(changes);
            if writable {
                disk.commit()?;
                disk.journal = journal.take();
                disk.map = map(&mut disk)?;
                fsck::clear_dirty_io(&mut disk)?;
                disk.commit()?;
                journal = disk.journal.take();
                journal.iter_mut().try_for_each(|j| j.erase(&mut disk.raw))?;
            }
        }
        disk.journal = journal;
        read::read_volume_info(&mut disk)?;
        if writable {
            fsck::prepare_rw_mount_io(&mut disk)?;
        }
        Ok(Volume {
            disk,
            writable,
            marked: false,
            broken: false,
            free: None,
            items: HashMap::new(),
        })
    }

    /// Everything changed so far is on the disk when this returns.
    pub fn sync(&mut self) -> Result<()> {
        if !self.writable {
            return Ok(());
        }
        self.disk.commit().map_err(|e| {
            self.broken = true;
            Error::io(e)
        })
    }

    /// Everything is on the disk and the volume is marked as closed. After a failure of the disk
    /// it stays marked for a check, and that is an error too.
    pub fn close(&mut self) -> Result<()> {
        self.sync()?;
        if self.broken {
            return Err(Error::io(
                "the disk has failed meanwhile, it stays marked as not closed",
            ));
        }
        if self.marked {
            // Whatever comes next, a new change has to mark the volume again.
            self.marked = false;
            fsck::clear_dirty_io(&mut self.disk)?;
            self.sync()?;
            self.forget_journal()?;
        }
        Ok(())
    }

    fn forget_journal(&mut self) -> Result<()> {
        match &mut self.disk.journal {
            Some(j) => Ok(j.erase(&mut self.disk.raw)?),
            None => Ok(()),
        }
    }

    pub fn info(&mut self) -> Result<Info> {
        let v = read::read_volume_info(&mut self.disk)?;
        let taken = self.disk.taken;
        let free = match self.free {
            Some(free) => free,
            // Tens of megabytes on a large disk: read once, then every change is counted.
            None => {
                let map = bitmap::locate_bitmap_io(&mut self.disk)?;
                bitmap::count_free_io(&mut self.disk, &map)? as i64 + taken
            }
        };
        self.free = Some(free);
        let free = (free - taken) as u64;
        let block = v.cluster_size;
        Ok(Info {
            total: v.total_clusters * u64::from(block),
            free: free * u64::from(block),
            block,
            label: v.label,
        })
    }

    /// One operation: done whole or not at all. The first one marks the volume "not closed",
    /// so that a computer which gets it after a break knows to check it.
    pub(crate) fn change<T>(&mut self, op: impl Fn(&mut Disk<R>) -> Result<T>) -> Result<T> {
        if !self.writable {
            return Err(Error::refused("the volume is open for reading only"));
        }
        if self.broken {
            // The journal may tell of places this change would give to another file.
            self.sync()?;
        }
        if !self.marked {
            // What an earlier program left there must not be taken for ours. With the mark already
            // on the disk the journal is ours: the disk has failed right after that.
            if !fsck::is_dirty_io(&mut self.disk)? {
                self.forget_journal()?;
            }
            self.disk.map = map(&mut self.disk)?;
            fsck::set_dirty_io(&mut self.disk)?;
            self.sync()?;
            self.marked = true;
        }
        let mut done = self.attempt(&op);
        if done.is_err() && self.disk.commit_first {
            self.sync()?;
            done = self.attempt(&op);
        }
        if self.disk.is_full() {
            self.sync()?;
        }
        done
    }

    fn attempt<T>(&mut self, op: impl Fn(&mut Disk<R>) -> Result<T>) -> Result<T> {
        self.disk.map = map(&mut self.disk)?;
        self.disk.begin();
        let done = op(&mut self.disk);
        match done {
            Ok(_) => self.disk.keep(),
            Err(_) => self.disk.undo(),
        }
        done
    }

    /// The record of an item that is still the same item.
    pub(crate) fn record(&mut self, id: Id) -> Result<u64> {
        let record = id & 0xffff_ffff_ffff;
        if id != ROOT && id_of(&mut self.disk, record)? != id {
            return Err(Error::not_found("the file is gone"));
        }
        Ok(record)
    }

    /// Names inside, here and in `items`, are those on the disk.
    pub(crate) fn path(&self, folder: Id, name: &str) -> Result<String> {
        if name.is_empty() || name.contains('/') {
            return Err(Error::invalid(format!("the name '{name}'")));
        }
        let mut path = format!("/{name}");
        let (mut at, mut steps) = (folder, 0);
        while at != ROOT {
            if steps > self.items.len() {
                return Err(Error::io("folders inside each other"));
            }
            steps += 1;
            let (up, own) = self.place(at)?;
            path = format!("/{own}{path}");
            at = *up;
        }
        Ok(path)
    }

    pub(crate) fn place(&self, id: Id) -> Result<&(Id, String)> {
        self.items
            .get(&id)
            .ok_or_else(|| Error::not_found(format!("item {id:#x} was not looked up")))
    }

    /// The name as it lies in the folder: another system may have left characters there that we
    /// write otherwise.
    pub(crate) fn name_there(&mut self, folder: Id, name: &str) -> Result<String> {
        let ours = to_disk(name);
        let other = ours != name && self.find_path(&self.path(folder, name)?).is_ok();
        Ok(if other { name.into() } else { ours })
    }

    /// The name for something new.
    pub(crate) fn new_name(&mut self, folder: Id, name: &str) -> Result<String> {
        self.path_of(folder)?;
        let ours = to_disk(name);
        if self.name_there(folder, name)? != ours {
            return Err(Error::exists(format!("'{name}'")));
        }
        Ok(ours)
    }

    pub(crate) fn find_path(&mut self, path: &str) -> Result<Id> {
        let record = read::resolve_path(&mut self.disk, path)?;
        id_of(&mut self.disk, record)
    }

    pub fn find(&mut self, folder: Id, name: &str) -> Result<Id> {
        let (path, id) = self.at(folder, name)?;
        self.items.insert(id, (folder, last(&path).into()));
        Ok(id)
    }

    /// An item just made.
    pub(crate) fn known(&mut self, record: u64, folder: Id, name: String) -> Result<Id> {
        let id = id_of(&mut self.disk, record)?;
        self.items.insert(id, (folder, name));
        Ok(id)
    }

    /// For a caller that keeps only numbers: the disk itself tells where these items are. Those of
    /// earlier calls do not pile up in memory.
    pub fn recall(&mut self, ids: &[Id]) -> Result<()> {
        const KEPT: usize = 10_000;
        if self.items.len() > KEPT {
            self.forget_all();
        }
        ids.iter().try_for_each(|&id| self.remember(id))
    }

    /// The caller does not need the item any more.
    pub fn forget(&mut self, id: Id) {
        self.items.remove(&id);
    }

    pub fn stat(&mut self, id: Id) -> Result<read::Stat> {
        let record = self.record(id)?;
        read::read_stat(&mut self.disk, record)
    }

    pub fn list(&mut self, folder: Id) -> Result<Vec<read::DirEntry>> {
        let record = self.record(folder)?;
        let mut all = read::read_dir_entries(&mut self.disk, record)?;
        all.retain(read::listed_to_hosts);
        all.iter_mut().for_each(|e| e.name = from_disk(&e.name));
        Ok(all)
    }

    pub fn read(&mut self, id: Id, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let record = self.record(id)?;
        let data = read::read_attribute_range(&mut self.disk, record, AttrType::Data, None, offset, buf.len())?;
        buf[..data.len()].copy_from_slice(&data);
        Ok(data.len())
    }

    /// Writes past the end make the file longer; a gap reads back as zeros.
    pub fn write(&mut self, id: Id, offset: u64, data: &[u8]) -> Result<()> {
        let path = self.path_of(id)?;
        match self.change(|d| write::write_at_io(d, &path, offset, data))? {
            n if n == data.len() as u64 => Ok(()),
            n => Err(Error::io(format!("{n} of {} bytes written", data.len()))),
        }
    }

    pub fn set_size(&mut self, id: Id, size: u64) -> Result<()> {
        let record = self.record(id)?;
        self.change(|d| write::truncate_by_record_number_io(d, record, size))
            .map(|_| ())
    }

    pub fn set_times(&mut self, id: Id, times: write::FileTimes) -> Result<()> {
        let record = self.record(id)?;
        self.change(|d| {
            write::set_times_by_record_number_io(d, record, times)?;
            show_dates(d, record)
        })
    }

    pub fn create(&mut self, folder: Id, name: &str, is_folder: bool) -> Result<Id> {
        let name = self.new_name(folder, name)?;
        let path = self.path(folder, &name)?;
        let parent = &path[..path.len() - name.len()];
        let make = if is_folder {
            write::mkdir_io
        } else {
            write::create_file_io
        };
        let record = self.change(|d| make(d, parent, &name))?;
        self.known(record, folder, name)
    }

    pub fn remove(&mut self, folder: Id, name: &str) -> Result<()> {
        let (path, id) = self.at(folder, name)?;
        let record = self.record(id)?;
        self.change_in(&[folder], &[id], |d| {
            remove(d, &path, record)?;
            if id_of(d, record).is_ok_and(|same| same == id) {
                // It has other names.
                has_moved(d, record, (folder, last(&path)), None)?;
            }
            settle(d, folder)
        })?;
        self.forget(id);
        self.remember(id)
    }

    pub fn forget_all(&mut self) {
        self.items.clear();
    }

    /// A file that lost one of its names is known by another one, if it has any.
    fn remember(&mut self, mut id: Id) -> Result<()> {
        let mut new = Vec::new();
        while id != ROOT && !self.items.contains_key(&id) {
            let record = match self.record(id) {
                Err(e) if e.kind() == Kind::NotFound => return Ok(()),
                record => record?,
            };
            let names = write::read_file_names_by_record_number_io(&mut self.disk, record)?;
            let Some(n) = names.into_iter().find(|n| n.namespace != SHORT) else {
                return Ok(());
            };
            let up = match n.parent_reference & 0xffff_ffff_ffff {
                ROOT => ROOT,
                _ => n.parent_reference,
            };
            self.items.insert(id, (up, n.name));
            new.push(id);
            if new.contains(&up) {
                // Folders inside each other, on a broken disk: no path leads there.
                new.iter().for_each(|id| self.forget(*id));
                return Ok(());
            }
            id = up;
        }
        Ok(())
    }

    /// Rename or move. With `replace`, a file or an empty folder in the way is replaced.
    pub fn rename(&mut self, folder: Id, name: &str, to: Id, new: &str, replace: bool) -> Result<()> {
        let (from, id) = self.at(folder, name)?;
        self.path_of(to)?;
        let (there, gone) = match self.at(to, new) {
            Ok((there, other)) if other != id => (there, Some(other)),
            // Another name of the same file: nothing to do. The same name in other letters is new.
            Ok((there, _)) if from == there || from.to_lowercase() != there.to_lowercase() => return Ok(()),
            Err(e) if e.kind() != Kind::NotFound => return Err(e),
            _ => (String::new(), None),
        };
        let new = &to_disk(new)[..];
        let dest = self.path(to, new)?;
        if gone.is_some() && !replace {
            return Err(Error::exists(format!("'{new}'")));
        }
        let record = self.record(id)?;
        if let Some(there) = gone {
            match (self.stat(id)?.is_dir, self.stat(there)?.is_dir) {
                (true, false) => return Err(Error::not_directory(format!("'{new}' is not a folder"))),
                (false, true) => return Err(Error::is_directory(format!("'{new}' is a folder"))),
                _ => {}
            }
        }
        let parent = &dest[..dest.len() - new.len()];
        let go = |d: &mut Disk<R>, from: &str, new: &str| {
            if folder == to {
                write::rename_io(d, from, new)
            } else {
                write::move_to_io(d, from, parent, new)
            }
        };
        // As long as the name itself: the engine can always change one for the other. The file in
        // the way goes only when the new one is in place, so what it frees is not needed at once.
        let aside = "\u{E0F0}".repeat(new.encode_utf16().count());
        self.change_in(&[folder, to], &[id, gone.unwrap_or(id)], |d| {
            drop_short_name(d, &from, record)?;
            if let Some(old) = gone {
                go(d, &from, &aside)?;
                remove(d, &there, old & 0xffff_ffff_ffff)?;
                write::rename_io(d, &format!("{parent}{aside}"), new)?;
            } else {
                go(d, &from, new)?;
            }
            has_moved(d, record, (folder, last(&from)), Some((to, new)))?;
            settle(d, folder)?;
            if to != folder {
                settle(d, to)?;
            }
            show_dates(d, record)
        })?;
        self.items.insert(id, (to, new.to_string()));
        if let Some(there) = gone {
            self.forget(there);
            self.remember(there)?;
        }
        Ok(())
    }

    pub fn link(&mut self, folder: Id, name: &str, to: Id, new: &str) -> Result<()> {
        let ((from, id), new) = (self.at(folder, name)?, &self.new_name(to, new)?[..]);
        let (dest, record) = (self.path(to, new)?, self.record(id)?);
        self.change(|d| {
            write::link_io(d, &from, &dest[..dest.len() - new.len()], new)?;
            show_dates(d, record)
        })
    }
}
