//! The engines of exFAT and FAT under one face. Paths lead from the root, without a slash in front; the root itself is "".

use super::gather::Gather;
use super::shape::{Format, Shape};
use crate::disk::Raw;
use fs_exfat::timestamp::Timestamp;
use fs_exfat::write::{SetTimes, WriteVolume as ExFat};
use fs_fat32::timestamp::FatTimestamp;
use fs_fat32::write::WriteVolume as Fat;
use fs_ntfs::error::Error;
use std::sync::{Arc, Mutex, MutexGuard};

type Result<T> = std::result::Result<T, Error>;

/// The disk for an engine; the same one is worked with from outside.
pub struct Handle<R>(pub Arc<Mutex<Gather<R>>>);
impl<R> Clone for Handle<R> {
    fn clone(&self) -> Self {
        Handle(self.0.clone())
    }
}
impl<R> Handle<R> {
    pub fn get(&self) -> MutexGuard<'_, Gather<R>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

macro_rules! device {
    ($core:ident) => {
        impl<R: Raw> $core::BlockRead for Handle<R> {
            fn read_at(&self, at: u64, buf: &mut [u8]) -> $core::Result<()> {
                let done = self.get().read(at, buf);
                done.map_err(|e| $core::Error::Io(std::io::Error::other(e)))
            }
            fn size_bytes(&self) -> u64 {
                self.get().size()
            }
        }
        impl<R: Raw> $core::BlockDevice for Handle<R> {
            fn write_at(&self, at: u64, buf: &[u8]) -> $core::Result<()> {
                let done = self.get().write(at, buf);
                done.map_err(|e| $core::Error::Io(std::io::Error::other(e)))
            }
            fn is_writable(&self) -> bool {
                true
            }
        }
    };
}
device!(fs_core);

pub struct Entry {
    pub name: String,
    pub is_folder: bool,
    pub size: u64,
    /// Nanoseconds since 1970.
    pub created: i64,
    pub modified: i64,
    pub first: u64,
    /// The clusters lie in a row, and the table tells nothing of them.
    pub in_a_row: bool,
    /// As long as this there is something on the disk, and zeros after it.
    pub valid: u64,
    pub encrypted: bool,
}

fn exfat_entry(e: &fs_exfat::directory::DirectoryEntry) -> Entry {
    Entry {
        name: e.name().into(),
        is_folder: e.is_directory(),
        size: if e.is_directory() { 0 } else { e.stream().data_length() },
        created: exfat_time(&e.timestamps().created),
        modified: exfat_time(&e.timestamps().modified),
        first: e.stream().first_cluster().into(),
        in_a_row: e.stream().no_fat_chain(),
        valid: e.stream().valid_data_length(),
        encrypted: e.attributes() & ENCRYPTED != 0,
    }
}
fn fat_entry(e: fs_fat32::write::EntryInfo) -> Entry {
    Entry {
        is_folder: e.is_dir,
        size: e.size.into(),
        created: fat_time(e.created),
        modified: fat_time(e.modified),
        first: e.first_cluster.into(),
        in_a_row: false,
        valid: e.size.into(),
        encrypted: false,
        name: e.name,
    }
}

pub enum Engine<R: Raw> {
    ExFat(ExFat<Handle<R>>),
    Fat(Fat<Handle<R>>),
}

fn exfat(e: fs_exfat::Error) -> Error {
    use fs_exfat::Error::*;
    let text = e.to_string();
    match e {
        NotFound => Error::not_found(text),
        NotDirectory => Error::not_directory(text),
        NoSpace => Error::no_space(text),
        Exists => Error::exists(text),
        IsDirectory => Error::is_directory(text),
        NotEmpty => Error::not_empty(text),
        Device(_) => Error::io(text),
        _ => Error::refused(text),
    }
}
fn fat(e: fs_fat32::Error) -> Error {
    use fs_fat32::Error::*;
    let text = e.to_string();
    match e {
        NotFound => Error::not_found(text),
        NotADirectory => Error::not_directory(text),
        VolumeFull => Error::no_space(text),
        // There is room on the disk, but not in this folder.
        RootDirectoryFull | DirectoryFull => Error::range(text),
        Exists => Error::exists(text),
        IsADirectory => Error::is_directory(text),
        NotEmpty => Error::not_empty(text),
        InvalidName(_) => Error::invalid(text),
        Device(_) => Error::io(text),
        _ => Error::refused(text),
    }
}

/// The time of this Mac for a moment, and back: FAT keeps only that.
mod local {
    #[cfg(target_os = "macos")]
    fn shift(seconds: i64) -> i64 {
        unsafe {
            let mut t: libc::tm = std::mem::zeroed();
            libc::localtime_r(&seconds, &mut t);
            t.tm_gmtoff
        }
    }
    #[cfg(not(target_os = "macos"))]
    fn shift(_: i64) -> i64 {
        0
    }
    pub fn from_utc(seconds: i64) -> i64 {
        seconds + shift(seconds)
    }
    pub fn to_utc(local: i64) -> i64 {
        let near = local - shift(local);
        local - shift(near)
    }
}

const SECOND: i64 = 1_000_000_000;
/// From 1980 to 2107: neither format has another year.
fn clamp(ns: i64) -> i64 {
    ns.clamp(315_619_200 * SECOND, 4_354_732_800 * SECOND)
}
fn fat_time(t: FatTimestamp) -> i64 {
    t.to_unix()
        .map_or(0, |(s, ms)| local::to_utc(s) * SECOND + i64::from(ms) * 1_000_000)
}
/// FAT keeps the time of this Mac, as everybody does; the engine would take that of Greenwich.
fn now() -> FatTimestamp {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    FatTimestamp::from_unix(local::from_utc(now.as_secs() as i64), now.subsec_millis())
}
fn exfat_time(t: &Timestamp) -> i64 {
    if let Some(ms) = t.unix_milliseconds() {
        return ms * 1_000_000;
    }
    // Without the place on Earth it is the time of this Mac.
    let here = Timestamp {
        utc_offset_minutes: Some(0),
        ..*t
    };
    here.unix_milliseconds().map_or(0, |ms| {
        (local::to_utc(ms.div_euclid(1000)) * 1000 + ms.rem_euclid(1000)) * 1_000_000
    })
}

pub fn parent(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

const HIDDEN: u8 = 2;
const ENCRYPTED: u16 = 0x4000;

impl<R: Raw> Engine<R> {
    /// The disk always looks closed to the engine, see `Gather::read`.
    pub fn mount(disk: &Handle<R>, format: Format) -> Result<Self> {
        Ok(match format {
            Format::ExFat => Engine::ExFat(ExFat::mount(disk.clone()).map_err(exfat)?),
            _ => {
                let mut v = Fat::mount(disk.clone()).map_err(fat)?;
                v.set_clock(now);
                Engine::Fat(v)
            }
        })
    }

    pub fn list(&self, folder: &str) -> Result<Vec<Entry>> {
        match self {
            Engine::ExFat(v) => {
                let all = if folder.is_empty() {
                    v.reader().root_directory()
                } else {
                    v.reader().read_directory_path(folder)
                };
                Ok(all.map_err(exfat)?.iter().map(exfat_entry).collect())
            }
            Engine::Fat(v) => Ok(v.read_dir(folder).map_err(fat)?.into_iter().map(fat_entry).collect()),
        }
    }

    /// One file or folder; in which letters the last name is written does not matter.
    pub fn stat(&self, path: &str) -> Result<Entry> {
        match self {
            Engine::ExFat(v) => match v.reader().lookup(path).map_err(exfat)?.entry() {
                Some(e) => Ok(exfat_entry(e)),
                None => Err(Error::is_directory("the root")),
            },
            Engine::Fat(v) => v.stat(path).map_err(fat).map(fat_entry),
        }
    }

    /// The name as it is compared with others in this volume.
    pub fn key(&self, name: &str) -> Vec<u16> {
        match self {
            Engine::ExFat(v) => name.encode_utf16().map(|u| v.reader().upcase().map(u)).collect(),
            Engine::Fat(_) => name
                .chars()
                .flat_map(char::to_lowercase)
                .collect::<String>()
                .encode_utf16()
                .collect(),
        }
    }

    pub fn create(&mut self, path: &str, is_folder: bool) -> Result<()> {
        match self {
            Engine::ExFat(v) if is_folder => v.mkdir(path).map_err(exfat),
            Engine::ExFat(v) => v.create(path).map_err(exfat),
            Engine::Fat(v) if is_folder => v.mkdir(path).map_err(fat),
            Engine::Fat(v) => v.create_file(path).map(|_| ()).map_err(fat),
        }
    }

    pub fn write(&mut self, path: &str, at: u64, data: &[u8]) -> Result<()> {
        match self {
            Engine::ExFat(v) => v.pwrite(path, at, data).map_err(exfat),
            Engine::Fat(v) => {
                let f = v.open(path).map_err(fat)?;
                let n = v.write(&f, at, data).map_err(fat)?;
                if n != data.len() {
                    return Err(Error::io("not everything was written"));
                }
                Ok(())
            }
        }
    }

    pub fn set_size(&mut self, path: &str, size: u64) -> Result<()> {
        match self {
            Engine::ExFat(v) => v.truncate(path, size).map_err(exfat),
            Engine::Fat(v) => {
                let f = v.open(path).map_err(fat)?;
                v.truncate(&f, size).map_err(fat)
            }
        }
    }

    pub fn remove(&mut self, path: &str, is_folder: bool) -> Result<()> {
        match self {
            Engine::ExFat(v) if is_folder => v.rmdir(path).map_err(exfat),
            Engine::ExFat(v) => v.unlink(path).map_err(exfat),
            Engine::Fat(v) if is_folder => v.rmdir(path).map_err(fat),
            Engine::Fat(v) => v.unlink(path).map_err(fat),
        }
    }

    /// Nothing may have the new name, but for the same file in other letters.
    pub fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        match self {
            Engine::ExFat(v) => v.rename(from, to).map_err(exfat),
            Engine::Fat(v) => v.rename(from, to).map_err(fat),
        }
    }

    pub fn set_times(
        &mut self,
        disk: &Handle<R>,
        shape: &Shape,
        path: &str,
        created: i64,
        modified: i64,
    ) -> Result<()> {
        let (created, modified) = (clamp(created), clamp(modified));
        match self {
            Engine::ExFat(v) => {
                let time = |ns: i64| Timestamp::from_unix_milliseconds(ns.div_euclid(1_000_000), 0).map(Some);
                let (created, modified) = (time(created).map_err(exfat)?, time(modified).map_err(exfat)?);
                let times = SetTimes {
                    created,
                    accessed: modified,
                    modified,
                };
                v.set_times(path, times).map_err(exfat)
            }
            Engine::Fat(v) => {
                let time = |ns: i64| {
                    FatTimestamp::from_unix(
                        local::from_utc(ns.div_euclid(SECOND)),
                        (ns.rem_euclid(SECOND) / 1_000_000) as u32,
                    )
                };
                let (made, changed) = (time(created), time(modified));
                change_entry(v, disk, shape, path, |e| {
                    e[13] = made.tenths;
                    e[14..16].copy_from_slice(&made.time.to_le_bytes());
                    e[16..18].copy_from_slice(&made.date.to_le_bytes());
                    e[22..24].copy_from_slice(&changed.time.to_le_bytes());
                    e[24..26].copy_from_slice(&changed.date.to_le_bytes());
                })
            }
        }
    }

    /// Neither Windows nor Finder shows it.
    pub fn hide(&mut self, disk: &Handle<R>, shape: &Shape, path: &str) -> Result<()> {
        match self {
            Engine::ExFat(v) => v.set_attributes(path, HIDDEN.into()).map_err(exfat),
            Engine::Fat(v) => change_entry(v, disk, shape, path, |e| e[11] |= HIDDEN),
        }
    }

    /// Clusters that no file may have, but for the root: the map and the table of letters of exFAT; the first one and how many.
    pub fn system(&self, cluster: u64) -> Vec<(u64, u64)> {
        let Engine::ExFat(v) = self else { return vec![] };
        let all = v.reader().metadata();
        let streams = all.bitmaps.iter().flatten().chain([&all.upcase]);
        streams
            .map(|s| (s.first_cluster.into(), s.length.div_ceil(cluster)))
            .collect()
    }

    pub fn free(&self) -> u64 {
        match self {
            Engine::ExFat(v) => v.free_clusters(),
            Engine::Fat(v) => v.free_clusters().into(),
        }
    }

    /// What the engine itself holds goes to our disk.
    pub fn flush(&mut self) -> Result<()> {
        match self {
            Engine::ExFat(v) => v.flush().map_err(exfat),
            Engine::Fat(v) => v.flush().map_err(fat),
        }
    }
}

/// Changes the short entry of a file on FAT, for which the engine has no call.
fn change_entry<R: Raw>(
    v: &Fat<Handle<R>>,
    disk: &Handle<R>,
    shape: &Shape,
    path: &str,
    act: impl FnOnce(&mut [u8; 32]),
) -> Result<()> {
    let (folder, name) = parent(path);
    let first = if folder.is_empty() {
        shape.root
    } else {
        v.stat(folder).map_err(fat)?.first_cluster.into()
    };
    let places = match first {
        0 => vec![shape.root_place],
        _ => shape.chain(&mut disk.get(), first, None)?,
    };
    let mut bytes = vec![];
    for (from, to) in &places {
        let start = bytes.len();
        bytes.resize(start + (to - from) as usize, 0);
        disk.get().read(*from, &mut bytes[start..]).map_err(Error::io)?;
    }
    let all = fs_fat32::directory::scan_directory(&bytes, v.boot().kind).map_err(fat)?;
    let found = all.into_iter().find(|r| !r.entry.deleted && r.entry.name == name);
    let record = found.ok_or_else(|| Error::not_found(path))?;
    let mut raw = record.raw;
    act(&mut raw);
    let mut skip = record.offset as u64;
    for (from, to) in places {
        if skip < to - from {
            return disk.get().write(from + skip, &raw).map_err(Error::io);
        }
        skip -= to - from;
    }
    Err(Error::io("the entry lies past its folder"))
}
