//! exFAT and FAT: partitions locked with BitLocker, which macOS gets only for reading. The work is done by two engines of the same
//! author, over a disk with our journal. A file is known by its path; for Swift every path has a number.

use crate::disk::Raw;
use crate::journal::{pieces, Journal, HEAD};
use crate::names::{from_plain, to_plain};
use crate::open::OnlyRead;
use engines::{parent, Engine, Entry, Handle};
use fs_ntfs::error::{Error, Kind};
use gather::Gather;
use sha2::{Digest, Sha256};
use shape::{Format, Shape};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

pub mod engines;
pub mod gather;
pub mod shape;

type Result<T> = std::result::Result<T, Error>;

/// Our journal is a file in the root as long as files are being changed. Swift does not show names that begin so.
pub const LOG: &str = ".silidisk-files-journal";
const LOG_SIZE: u64 = HEAD as u64 + (2 << 20);
pub struct Plain<R: Raw> {
    disk: Handle<R>,
    engine: Option<Engine<R>>,
    shape: Shape,
    writable: bool,
    /// Which device it is: two sticks may be copies of one another.
    device: u64,
    /// Our journal is on the disk, as a file.
    has_log: bool,
    /// The pieces of the file read last: its path, where they lie, how long it is, how much of it is there.
    last: Option<(String, Vec<(u64, u64)>, u64, u64)>,
    /// The folder listed last: to look for each of its files anew takes long where there are thousands.
    seen: Option<(String, HashMap<String, Entry>)>,
    /// The names of the folder files were put into last, as `Engine::key` gives them.
    known: Option<(String, HashSet<Vec<u16>>)>,
}

/// The numbers of paths, for all volumes: they have to stay after the Mac has slept and the volume was opened anew.
#[derive(Default)]
struct Names {
    numbers: BTreeMap<(u64, String), u64>,
    paths: HashMap<u64, (u64, String)>,
    /// No number is given twice: an old one leads nowhere, and not to another file.
    last: u64,
}
static NAMES: Mutex<Option<Names>> = Mutex::new(None);

fn names<T>(act: impl FnOnce(&mut Names) -> T) -> T {
    let mut all = NAMES.lock().unwrap_or_else(|e| e.into_inner());
    act(all.get_or_insert_with(Names::default))
}

fn join(folder: &str, name: &str) -> String {
    if folder.is_empty() {
        name.into()
    } else {
        format!("{folder}/{name}")
    }
}

impl<R: Raw> Plain<R> {
    /// Whether the first sector is that of a format for this.
    pub fn is(boot: &[u8]) -> bool {
        &boot[3..11] == b"EXFAT   "
            || boot[510..512] == [0x55, 0xAA] && &boot[3..7] != b"NTFS" && boot[16] > 0 && boot[16] < 3
    }

    /// What the power has left half done is finished, and a volume that is not whole is not written to.
    /// `device` tells it from any other one that is open.
    pub fn open(raw: R, size: u64, sector: u32, writable: bool, device: u64) -> Result<(Self, Option<OnlyRead>)> {
        let mut g = Gather::new(raw, size, sector)?;
        let mut boot = vec![0; (sector as usize).max(512)];
        g.read_disk(0, &mut boot)?;
        let shape =
            Shape::read(&boot, size).ok_or_else(|| Error::refused("not an exFAT or FAT volume to work with"))?;
        let mut second = [0xFF];
        if let Some((at, _)) = shape.second_mark() {
            g.read_disk(at, &mut second)?;
        }
        let (byte, mask) = shape.mark();
        let marks = (
            boot[byte] & mask != 0,
            shape.second_mark().map(|m| second[0] & m.1 == 0),
        );
        let open = marks.0 || marks.1 == Some(true);
        let failed = shape.has_failed(&boot) || shape.second_mark().is_some_and(|m| second[0] & m.1 >> 1 == 0);
        // Also where another program has marked it as closed.
        if writable {
            mend_root(&mut g, &shape)?;
        }
        let log = find_log(&mut g, &shape).unwrap_or_default();
        if open && writable && !log.is_empty() {
            finish(&mut g, &log)?;
        }
        g.marked = marks.0 && marks.1 != Some(false);
        g.half_marked = open && !g.marked;
        let disk = Handle(Arc::new(Mutex::new(g)));
        let mut p = Plain {
            disk,
            engine: None,
            shape,
            writable,
            device,
            has_log: !log.is_empty(),
            last: None,
            seen: None,
            known: None,
        };
        p.start()?;
        let mut why = None;
        if failed || !p.keeps_own() {
            why = Some(OnlyRead::Damaged);
        } else if open && !p.is_whole() {
            why = Some(OnlyRead::NotClosed);
        }
        p.writable &= why.is_none();
        if p.writable && p.has_log {
            p.take_log(log)?;
        }
        Ok((p, why))
    }

    /// The engine reads the volume anew.
    fn start(&mut self) -> Result<()> {
        if let Some(old) = self.engine.take() {
            self.disk.get().deaf = true;
            drop(old);
            self.disk.get().deaf = false;
        }
        (self.last, self.seen, self.known) = (None, None, None);
        if self.shape.format == Format::ExFat && self.shape.bits.is_empty() {
            let v = fs_exfat::volume::Volume::open(self.disk.clone()).map_err(|e| Error::io(e.to_string()))?;
            let place = v.metadata().bitmaps[0].ok_or_else(|| Error::io("the volume has no map of its clusters"))?;
            let mut left = self.shape.count.div_ceil(8);
            let places = self
                .shape
                .chain(&mut self.disk.get(), place.first_cluster.into(), None)?;
            for (from, to) in places {
                let n = left.min(to - from);
                if n > 0 {
                    self.shape.bits.push((from, from + n));
                }
                left -= n;
            }
        }
        if !self.disk.get().knows() {
            self.disk.get().learn(self.shape.clone())?;
        }
        self.engine = Some(Engine::mount(&self.disk, self.shape.format)?);
        Ok(())
    }

    fn engine(&mut self) -> Result<&mut Engine<R>> {
        self.engine.as_mut().ok_or_else(|| Error::io("the engine has stopped"))
    }

    /// What BitLocker keeps for itself is in use, or the next file would lie over it.
    fn keeps_own(&self) -> bool {
        let g = self.disk.get();
        let inside = |(a, b): &(u64, u64)| {
            (a / 512..b.div_ceil(512)).all(|s| self.shape.cluster_at(s * 512).is_none_or(|n| g.is_used(n)))
        };
        g.raw.own().iter().all(inside)
    }

    /// Whether every file has all its clusters and none of them belongs to two. Clusters nobody has are no harm.
    fn is_whole(&mut self) -> bool {
        let mut folders = vec![String::new()];
        // A bit for every cluster: on a large disk there are hundreds of millions of them.
        let mut taken = vec![0u64; (self.shape.count as usize + 2).div_ceil(64)];
        let mut take = |disk: &Handle<R>, shape: &Shape, places: Vec<(u64, u64)>| -> Option<u64> {
            let mut count = 0;
            for (from, to) in places {
                let first = shape.cluster_at(from)?;
                for n in first..first + (to - from) / shape.cluster {
                    let (word, bit) = ((n / 64) as usize, 1 << (n % 64));
                    if !disk.get().is_used(n) || taken[word] & bit != 0 {
                        return None;
                    }
                    taken[word] |= bit;
                    count += 1;
                }
            }
            Some(count)
        };
        let mut look = || -> Result<Option<()>> {
            let (disk, shape) = (self.disk.clone(), self.shape.clone());
            let engine = self
                .engine
                .as_ref()
                .ok_or_else(|| Error::io("the engine has stopped"))?;
            for first in engine.system().into_iter().chain([shape.root]).filter(|n| *n != 0) {
                let places = shape.chain(&mut disk.get(), first, None)?;
                if take(&disk, &shape, places).is_none() {
                    return Ok(None);
                }
            }
            while let Some(folder) = folders.pop() {
                for e in engine.list(&folder)? {
                    let need = if e.is_folder { e.valid } else { e.size }.div_ceil(shape.cluster);
                    if e.first == 0 && need == 0 {
                        continue;
                    }
                    let places = shape.chain(&mut disk.get(), e.first, e.in_a_row.then_some(need))?;
                    let Some(count) = take(&disk, &shape, places) else {
                        return Ok(None);
                    };
                    if e.is_folder {
                        folders.push(join(&folder, &e.name));
                    } else if count != need {
                        return Ok(None);
                    }
                }
            }
            Ok(Some(()))
        };
        matches!(look(), Ok(Some(())))
    }

    fn volume(&self) -> u64 {
        (u64::from(self.shape.serial) << 32 ^ self.disk.get().size()).rotate_left(17) ^ self.device
    }

    fn number(&self, path: &str) -> u64 {
        if path.is_empty() {
            return 0;
        }
        let key = (self.volume(), path.to_string());
        names(|n| {
            if let Some(&old) = n.numbers.get(&key) {
                return old;
            }
            n.last += 1;
            let new = n.last;
            n.numbers.insert(key.clone(), new);
            n.paths.insert(new, key);
            new
        })
    }

    fn path(&self, id: u64) -> Result<String> {
        if id == 0 {
            return Ok(String::new());
        }
        let volume = self.volume();
        let found = names(|n| n.paths.get(&id).filter(|p| p.0 == volume).map(|p| p.1.clone()));
        found.ok_or_else(|| Error::not_found("nothing has this number any more"))
    }

    /// The path leads elsewhere now, with everything inside; `to` is `None` if it is gone.
    fn has_moved(&self, from: &str, to: Option<&str>) {
        let volume = self.volume();
        names(|n| {
            // Everything inside lies together: «0» follows «/».
            let inside = (volume, format!("{from}/"))..(volume, format!("{from}0"));
            let mut old: Vec<(u64, String)> = n.numbers.range(inside).map(|(k, _)| k.clone()).collect();
            old.extend(Some((volume, from.to_string())).filter(|k| n.numbers.contains_key(k)));
            for key in old {
                let id = n.numbers.remove(&key).expect("just listed");
                n.paths.remove(&id);
                if let Some(to) = to {
                    let new = (volume, format!("{to}{}", &key.1[from.len()..]));
                    if let Some(gone) = n.numbers.insert(new.clone(), id) {
                        n.paths.remove(&gone);
                    }
                    n.paths.insert(id, new);
                }
            }
        });
    }

    /// One operation: all of it or nothing.
    fn act<T>(&mut self, mut act: impl FnMut(&mut Engine<R>, &Handle<R>, &Shape) -> Result<T>) -> Result<T> {
        if !self.writable {
            return Err(Error::refused("the volume is only read"));
        }
        (self.last, self.seen) = (None, None);
        for again in [false, true] {
            let (disk, shape) = (self.disk.clone(), self.shape.clone());
            disk.get().begin();
            let engine = self.engine()?;
            let done = act(engine, &disk, &shape).and_then(|t| engine.flush().map(|()| t));
            match done {
                Ok(t) => {
                    disk.get().keep();
                    let full = disk.get().is_full();
                    if full {
                        disk.get().commit()?;
                    }
                    return Ok(t);
                }
                Err(e) => {
                    let (first, touched) = {
                        let mut g = disk.get();
                        g.undo();
                        (g.commit_first, g.touched)
                    };
                    if touched {
                        self.start()?;
                    }
                    if !first || again {
                        return Err(e);
                    }
                    disk.get().commit()?;
                }
            }
        }
        unreachable!("the second time it returns")
    }

    /// The journal, before the first change. On a full disk there is no place for it: then only the order of the steps is left.
    fn begin(&mut self) -> Result<()> {
        if self.has_log || !self.writable {
            return Ok(());
        }
        if self.free()? < LOG_SIZE + 2 * self.shape.cluster {
            return Ok(());
        }
        // One of another length is from another version of the app.
        if self.has_name("", LOG)? {
            self.act(|v, _, _| v.remove(LOG, false))?;
        }
        let made = self.act(|v, disk, shape| {
            v.create(LOG, false)?;
            v.set_size(LOG, LOG_SIZE)?;
            v.hide(disk, shape, LOG)
        });
        match made {
            // On the disk or in the root.
            Err(e) if [Kind::NoSpace, Kind::Range].contains(&e.kind()) => return Ok(()),
            done => done?,
        }
        self.disk.get().commit()?;
        self.has_log = true;
        let log = find_log(&mut self.disk.get(), &self.shape)?;
        if log.is_empty() {
            return Err(Error::refused("our journal is not found"));
        }
        self.take_log(log)
    }

    /// The head is new every time: with it nothing old in the same place is valid.
    fn take_log(&mut self, log: Vec<(u64, u64)>) -> Result<()> {
        let mut g = self.disk.get();
        let time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let place = &log as *const _ as usize;
        let head: Vec<u8> = (0..HEAD / 32)
            .flat_map(|i| Sha256::digest(format!("{time} {place} {i}")))
            .collect();
        g.hear(|raw| pieces(&log, 0, HEAD, |at, r| raw.write(at, &head[r])))?;
        g.barrier()?;
        g.forget();
        let sector = g.sector();
        g.journal = Journal::new(log, sector, &head);
        Ok(())
    }

    /// Everything is on the disk, and it is marked as closed until something changes.
    pub fn rest(&mut self) -> Result<()> {
        if !self.writable {
            return Ok(());
        }
        Ok(self.disk.get().close()?)
    }

    /// The same, and nothing of ours is left there.
    pub fn close(&mut self) -> Result<()> {
        if self.writable && self.has_log {
            self.rest()?;
            self.disk.get().journal = None;
            self.act(|v, _, _| v.remove(LOG, false))?;
            self.has_log = false;
        }
        self.rest()
    }

    pub fn sync(&mut self) -> Result<()> {
        Ok(self.disk.get().commit()?)
    }

    pub fn free(&mut self) -> Result<u64> {
        let cluster = self.shape.cluster;
        Ok(self.engine()?.free() * cluster)
    }

    pub fn look(&mut self, folder: u64, mut each: impl FnMut(u64, Entry)) -> Result<()> {
        let folder = self.path(folder)?;
        let all = self.engine()?.list(&folder)?;
        self.seen = Some((
            folder.clone(),
            all.iter().map(|e| (e.name.clone(), e.clone())).collect(),
        ));
        for mut e in all {
            if !(folder.is_empty() && e.name == LOG) {
                // A slash comes only from damage, and the path would lead to another file.
                let id = self.number(&join(&folder, &e.name.replace('/', "\0")));
                e.name = from_plain(&e.name);
                each(id, e);
            }
        }
        Ok(())
    }

    fn entry(&mut self, path: &str) -> Result<Entry> {
        let (folder, name) = parent(path);
        if let Some(e) = self.seen.as_ref().filter(|s| s.0 == folder).and_then(|s| s.1.get(name)) {
            return Ok(e.clone());
        }
        self.exact(path)
    }

    /// As the engine finds it: for it letters large and small are the same, and of two such files it would change the first.
    fn exact(&mut self, path: &str) -> Result<Entry> {
        let e = self.engine()?.stat(path)?;
        let same = e.name == parent(path).1;
        same.then_some(e).ok_or_else(|| Error::not_found(path))
    }

    /// Whether the folder has such a name. It is asked of the disk once, and then remembered.
    fn has_name(&mut self, folder: &str, name: &str) -> Result<bool> {
        if self.known.as_ref().is_none_or(|k| k.0 != folder) {
            let v = self.engine()?;
            let all = v.list(folder)?.iter().map(|e| v.key(&e.name)).collect();
            self.known = Some((folder.into(), all));
        }
        let key = self.engine()?.key(name);
        Ok(self.known.as_ref().is_some_and(|k| k.1.contains(&key)))
    }

    /// A name has come to a folder, or gone from it.
    fn know(&mut self, path: &str, is_there: bool) -> Result<()> {
        let (folder, name) = parent(path);
        let key = self.engine()?.key(name);
        if let Some((_, all)) = self.known.as_mut().filter(|k| k.0 == folder) {
            if is_there {
                all.insert(key);
            } else {
                all.remove(&key);
            }
        }
        Ok(())
    }

    pub fn read(&mut self, file: u64, at: u64, buf: &mut [u8]) -> Result<usize> {
        let path = self.path(file)?;
        if self.last.as_ref().is_none_or(|l| l.0 != path) {
            let e = self.entry(&path)?;
            if e.is_folder {
                return Err(Error::is_directory(path));
            }
            let need = e.size.div_ceil(self.shape.cluster);
            let places = match need {
                0 => vec![],
                _ => self
                    .shape
                    .chain(&mut self.disk.get(), e.first, e.in_a_row.then_some(need))?,
            };
            self.last = Some((path, places, e.size, e.valid));
        }
        let (_, places, size, valid) = self.last.as_ref().expect("just made");
        let n = (buf.len() as u64).min(size.saturating_sub(at)) as usize;
        let there = (n as u64).min(valid.saturating_sub(at)) as usize;
        buf[there..n].fill(0);
        if there > 0 {
            let mut g = self.disk.get();
            let lengths: Vec<(u64, u64)> = places.iter().map(|(a, b)| (*a, b - a)).collect();
            pieces(&lengths, at, there, |place, r| g.read(place, &mut buf[r]))?;
        }
        Ok(n)
    }

    pub fn create(&mut self, folder: u64, name: &str, is_folder: bool) -> Result<u64> {
        check_name(&to_plain(name))?;
        self.begin()?;
        let folder = self.path(folder)?;
        let path = join(&folder, &self.there(&folder, name)?);
        self.act(|v, _, _| v.create(&path, is_folder))?;
        self.know(&path, true)?;
        Ok(self.number(&path))
    }

    pub fn write(&mut self, file: u64, at: u64, data: &[u8]) -> Result<()> {
        self.begin()?;
        let path = self.path(file)?;
        self.act(|v, _, _| v.write(&path, at, data))
    }

    pub fn set_times(&mut self, id: u64, created: i64, modified: i64) -> Result<()> {
        self.begin()?;
        let path = self.path(id)?;
        self.act(|v, disk, shape| v.set_times(disk, shape, &path, created, modified))
    }

    pub fn remove(&mut self, folder: u64, name: &str) -> Result<()> {
        self.begin()?;
        let folder = self.path(folder)?;
        let path = join(&folder, &self.there(&folder, name)?);
        self.remove_path(&path)
    }

    /// The name as it is on the disk: another system may have left a dot or a space at the end.
    fn there(&mut self, folder: &str, name: &str) -> Result<String> {
        if name.contains('/') {
            return Err(Error::invalid("such a name is not possible here"));
        }
        let ours = to_plain(name);
        let theirs = ours != name && self.has_name(folder, name)?;
        if theirs && self.has_name(folder, &ours)? {
            return Err(Error::refused("two files look the same here"));
        }
        Ok(if theirs { name.into() } else { ours })
    }

    fn remove_path(&mut self, path: &str) -> Result<()> {
        let e = self.exact(path)?;
        for size in self.parts(&e)? {
            self.act(|v, _, _| v.set_size(path, size))?;
        }
        self.act(|v, _, _| v.remove(path, e.is_folder))?;
        self.has_moved(path, None);
        self.know(path, false)
    }

    /// The lengths a file goes through before it is deleted: what is given back at once has to fit into the journal.
    fn parts(&mut self, e: &Entry) -> Result<Vec<u64>> {
        let shape = self.shape.clone();
        let need = e.size.div_ceil(shape.cluster);
        if e.is_folder || need == 0 {
            return Ok(vec![]);
        }
        let mut g = self.disk.get();
        let room = g.journal.as_ref().map_or(512, |j| j.room() as u64) / 4;
        let in_sector = g.sector() as u64 / shape.width();
        let (mut all, mut left, mut used) = (vec![], need, 0);
        // Of a damaged chain the engine gives back what it can.
        let places = shape
            .chain(&mut g, e.first, e.in_a_row.then_some(need))
            .unwrap_or_default();
        for (from, to) in places.into_iter().rev() {
            let mut n = (to - from) / shape.cluster;
            while n > 0 {
                // So many sectors of the table, with its copy.
                let fits = (room.saturating_sub(used) / shape.fats).saturating_sub(1) * in_sector;
                if fits == 0 {
                    all.push(left * shape.cluster);
                    used = 0;
                    continue;
                }
                let part = n.min(fits);
                (n, left) = (n - part, left.saturating_sub(part));
                used += (part.div_ceil(in_sector) + 1) * shape.fats;
            }
        }
        Ok(all)
    }

    /// With `replace` a file or an empty folder in the way goes, but only after the new one is in its place.
    pub fn rename(&mut self, folder: u64, name: &str, to: u64, new: &str, replace: bool) -> Result<()> {
        check_name(&to_plain(new))?;
        self.begin()?;
        let at = self.path(folder)?;
        let from = join(&at, &self.there(&at, name)?);
        self.exact(&from)?;
        let at = self.path(to)?;
        let to = join(&at, &self.there(&at, new)?);
        // One of the engines would replace a file without a word.
        let at = parent(&to).0;
        let mut there = None;
        if self.has_name(at, parent(&to).1)? {
            let e = self.engine()?.stat(&to)?;
            there = Some((join(at, &e.name), e.is_folder)).filter(|t| t.0 != from);
        }
        let old = match there {
            Some(_) if !replace => return Err(Error::exists(to)),
            Some((was, is_folder)) => {
                if is_folder && !self.engine()?.list(&was)?.is_empty() {
                    return Err(Error::not_empty(was));
                }
                // What could not be deleted before may still have that name.
                let mut aside = join(parent(&from).0, "0");
                while self.engine()?.stat(&aside).is_ok() {
                    aside.push('0');
                }
                self.act(|v, _, _| {
                    v.rename(&was, &aside)?;
                    v.rename(&from, &to)
                })?;
                self.has_moved(&was, None);
                Some(aside)
            }
            None => self.act(|v, _, _| v.rename(&from, &to)).map(|()| None)?,
        };
        self.has_moved(&from, Some(&to));
        self.know(&from, false)?;
        self.know(&to, true)?;
        if let Some(aside) = old {
            // The new one is in its place, and that was asked for. What could not be deleted goes with the folder it lies in.
            let _ = self.remove_path(&aside);
        }
        Ok(())
    }
}

/// What is left that neither format can keep.
fn check_name(name: &str) -> Result<()> {
    let wrong = |c: char| c < ' ' || "\"*/:<>?\\|".contains(c);
    let whole =
        !name.is_empty() && name.encode_utf16().count() <= 255 && !name.contains(wrong) && !name.ends_with(['.', ' ']);
    whole
        .then_some(())
        .ok_or_else(|| Error::invalid("such a name is not possible here"))
}

/// Where our journal lies, offsets and lengths; nothing if there is none. The root may be half written, so it is searched byte by byte.
fn find_log<R: Raw>(g: &mut Gather<R>, shape: &Shape) -> Result<Vec<(u64, u64)>> {
    let places = shape.root_places(g)?;
    let mut bytes = vec![];
    for (from, to) in places {
        let start = bytes.len();
        bytes.resize(start + (to - from) as usize, 0);
        g.read(from, &mut bytes[start..])?;
    }
    let found = if shape.format == Format::ExFat {
        let limits = fs_exfat::primitives::Limits {
            cluster_count: shape.count as u32,
            cluster_size: shape.cluster,
        };
        let all = fs_exfat::primitives::find_sets(&bytes, bytes.len(), limits);
        let ours = all.into_iter().find(|s| s.checksum_ok && s.in_use && s.name == LOG);
        ours.map(|s| (s.first_cluster.into(), s.no_fat_chain, s.length))
    } else {
        let kind = if shape.format == Format::Fat16 {
            fs_fat32::FatKind::Fat16
        } else {
            fs_fat32::FatKind::Fat32
        };
        let all = fs_fat32::directory::scan_directory(&bytes, kind).unwrap_or_default();
        let ours = all.into_iter().find(|r| !r.entry.deleted && r.entry.name == LOG);
        ours.map(|r| (r.entry.first_cluster.into(), false, r.entry.size.into()))
    };
    let Some((first, in_a_row, size)) = found.filter(|f: &(u64, bool, u64)| f.2 == LOG_SIZE) else {
        return Ok(vec![]);
    };
    let (mut left, mut log) = (size, vec![]);
    for (from, to) in shape.chain(g, first, in_a_row.then_some(size.div_ceil(shape.cluster)))? {
        let n = left.min(to - from);
        log.push((from, n));
        left -= n;
    }
    Ok(log.into_iter().filter(|p| p.1 > 0).collect())
}

/// Our journal is made and deleted without a journal. Its name takes four places in the root, and if they lie in two sectors, the power
/// may have gone off between them; then the engine does not read the root at all. Such a half of ours is taken away. If anything else
/// is wrong there, nothing is touched.
fn mend_root<R: Raw>(g: &mut Gather<R>, shape: &Shape) -> Result<()> {
    if shape.format != Format::ExFat {
        return Ok(());
    }
    let name: Vec<u16> = LOG.encode_utf16().collect();
    let hash = fs_exfat::primitives::name_hash(&name, |u| if (97..123).contains(&u) { u - 32 } else { u });
    let piece = |i: usize| -> Vec<u8> {
        let units = (0..15).map(|k| name.get(i * 15 + k).copied().unwrap_or(0));
        units.flat_map(u16::to_le_bytes).collect()
    };
    let count = name.len().div_ceil(15) + 1;
    let is_ours = |e: &[u8]| match e[0] {
        // No other program makes a file that is hidden and nothing else.
        0x85 => usize::from(e[1]) == count && e[4..6] == [2, 0],
        0xC0 => usize::from(e[3]) == name.len() && e[4..6] == hash.to_le_bytes(),
        _ => (0..count - 1).any(|i| e[2..32] == piece(i)),
    };
    let mut entries = vec![];
    for (from, to) in shape.root_places(g)? {
        let mut b = vec![0; (to - from) as usize];
        g.read_disk(from, &mut b)?;
        entries.extend(
            b.chunks_exact(32)
                .enumerate()
                .map(|(i, e)| (from + i as u64 * 32, e.to_vec())),
        );
    }
    let (mut i, mut halves, mut is_past) = (0, vec![], false);
    while i < entries.len() {
        let e = &entries[i].1;
        // Nobody reads what is behind the end, but with something in use there the engine makes no name.
        is_past |= e[0] == 0;
        let set = entries.get(i..i + 1 + usize::from(e[1]));
        let is_whole = e[0] == 0x85
            && set.is_some_and(|set| {
                let bytes: Vec<u8> = set.iter().flat_map(|e| e.1.clone()).collect();
                set[1..].iter().all(|e| e.1[0] & 0xC0 == 0xC0)
                    && fs_exfat::primitives::entry_set_checksum(&bytes).to_le_bytes() == bytes[2..4]
            });
        match e[0] {
            0x85 if is_whole => i += usize::from(e[1]),
            0x85 | 0xC0 | 0xC1 if is_ours(e) => halves.push(i),
            0x85 | 0xC0 | 0xC1 if !is_past => return Ok(()),
            _ => {}
        }
        i += 1;
    }
    if halves.is_empty() {
        return Ok(());
    }
    for i in halves {
        let (at, e) = &entries[i];
        let sector = g.sector() as u64;
        let mut b = vec![0; sector as usize];
        g.read_disk(at / sector * sector, &mut b)?;
        b[(at % sector) as usize] = e[0] & 0x7F;
        g.raw.write(at / sector * sector, &b)?;
        g.forget();
    }
    g.raw.barrier()?;
    Ok(())
}

/// What the journal tells is made once more.
fn finish<R: Raw>(g: &mut Gather<R>, log: &[(u64, u64)]) -> Result<()> {
    let mut head = vec![0; HEAD];
    pieces(log, 0, HEAD, |at, r| g.raw.read(at, &mut head[r]))?;
    let Some(mut journal) = Journal::new(log.to_vec(), g.sector(), &head) else {
        return Ok(());
    };
    let size = g.size();
    if let Some(changes) = journal.last(&mut g.raw, size)? {
        changes.iter().try_for_each(|c| g.raw.write(c.at, &c.new))?;
        g.raw.barrier()?;
    }
    journal.erase(&mut g.raw)?;
    g.forget();
    Ok(())
}
