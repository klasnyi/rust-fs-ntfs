//! exFAT and FAT: partitions locked with BitLocker, which macOS gets only for reading. The work is done by two engines of the same
//! author, over a disk with our journal. A file is known by its path; for Swift every path has a number.

use crate::disk::Raw;
use crate::journal::{pieces, Journal, HEAD};
use crate::open::OnlyRead;
use engines::{parent, Engine, Entry, Handle};
use fs_ntfs::error::{Error, Kind};
use gather::Gather;
use log::{find_log, finish, mend_root};
use sha2::{Digest, Sha256};
use shape::{Format, Shape};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

pub mod engines;
mod files;
pub mod gather;
mod log;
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
}
