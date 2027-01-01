//! Files and folders by their paths: what Swift asks for.

use super::{join, parent, Entry, Error, Plain, Raw, Result, LOG};
use crate::journal::pieces;
use crate::names::{from_plain, to_plain};

impl<R: Raw> Plain<R> {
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
    pub(super) fn has_name(&mut self, folder: &str, name: &str) -> Result<bool> {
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
