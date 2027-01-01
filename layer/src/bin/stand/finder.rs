//! What Finder would ask for, one operation at a time.

use super::{err, Image, Res};
use fs_ntfs::write::FileTimes;
use ntfs_layer::disk::Disk;
use ntfs_layer::volume::{Volume, ROOT};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::time::Instant;

/// The names looked up so far, as the system keeps them for Finder.
struct Finder {
    v: Volume<Image>,
    seen: HashMap<String, u64>,
    refused: usize,
    every: usize,
    done: usize,
}

impl Finder {
    fn folder(&mut self, path: &str) -> Res<u64> {
        let path = path.trim_end_matches('/');
        if path.is_empty() {
            return Ok(ROOT);
        }
        if let Some(&id) = self.seen.get(path) {
            return Ok(id);
        }
        let (up, name) = self.split(path)?;
        let id = self.v.find(up, name).map_err(|e| format!("{path}: {e}"))?;
        self.seen.insert(path.into(), id);
        Ok(id)
    }

    fn split<'a>(&mut self, path: &'a str) -> Res<(u64, &'a str)> {
        let (up, name) = path.rsplit_once('/').ok_or("a path starts with /")?;
        Ok((self.folder(up)?, name))
    }

    /// A file or a folder, the root as well.
    fn item(&mut self, path: &str) -> Res<u64> {
        if path == "/" {
            return Ok(ROOT);
        }
        let (up, name) = self.split(path)?;
        self.v.find(up, name).map_err(|e| format!("{path}: {e}"))
    }

    fn put(&mut self, local: &str, path: &str) -> Res<()> {
        let mut f = File::open(local).map_err(err(local))?;
        let (up, name) = self.split(path)?;
        let say = |e| format!("{path}: {e}");
        let id = self.v.create(up, name, false).map_err(say)?;
        let (mut buf, mut at) = (vec![0; 1 << 20], 0);
        loop {
            let n = f.read(&mut buf).map_err(err(local))?;
            if n == 0 {
                break;
            }
            self.v.write(id, at, &buf[..n]).map_err(say)?;
            at += n as u64;
        }
        let t = FileTimes {
            modification: Some(133_000_000_000_000_000),
            ..Default::default()
        };
        self.v.set_times(id, t).map_err(say)
    }

    fn tree(&mut self, local: &str, path: &str) -> Res<()> {
        let (up, name) = self.split(path)?;
        let id = self.v.create(up, name, true).map_err(|e| format!("{path}: {e}"))?;
        self.seen.insert(path.into(), id);
        let mut all: Vec<_> = fs::read_dir(local).map_err(err(local))?.flatten().collect();
        all.sort_by_key(|e| e.file_name());
        for e in all {
            let (l, p) = (
                e.path().display().to_string(),
                format!("{path}/{}", e.file_name().to_string_lossy()),
            );
            let r = if e.path().is_dir() {
                self.tree(&l, &p)
            } else {
                self.put(&l, &p)
            };
            if let Err(e) = r {
                self.refuse(&e);
            }
            self.tick();
        }
        Ok(())
    }

    /// One operation is over.
    fn tick(&mut self) {
        self.done += 1;
        if self.done % self.every == 0 {
            self.v.sync().unwrap();
        }
    }

    fn refuse(&mut self, what: &str) {
        self.refused += 1;
        eprintln!("refused: {what}");
    }

    fn one(&mut self, line: &str) -> Res<()> {
        let a: Vec<&str> = line.split('\t').collect();
        let num = |s: &str| s.parse::<u64>().map_err(|e| format!("{s}: {e}"));
        match a[..] {
            ["mkdir", p] => {
                let (up, name) = self.split(p)?;
                let id = self.v.create(up, name, true).map_err(|e| e.to_string())?;
                self.seen.insert(p.into(), id);
            }
            ["put", l, p] => self.put(l, p)?,
            ["tree", l, p] => self.tree(l, p)?,
            ["patch", p, at, l] => {
                let (up, name) = self.split(p)?;
                let id = self.v.find(up, name).map_err(|e| e.to_string())?;
                self.v
                    .write(id, num(at)?, &fs::read(l).map_err(err(l))?)
                    .map_err(|e| e.to_string())?;
            }
            ["cut", p, size] => {
                let (up, name) = self.split(p)?;
                let id = self.v.find(up, name).map_err(|e| e.to_string())?;
                self.v.set_size(id, num(size)?).map_err(|e| e.to_string())?;
            }
            // Reads the file as it is; the pieces do not match those it lies in on the disk.
            ["same", l, p] => {
                let (want, id) = (fs::read(l).map_err(err(l))?, self.item(p)?);
                let (mut buf, mut at) = (vec![0; 300_001], 0);
                loop {
                    let n = self.v.read(id, at as u64, &mut buf).map_err(|e| e.to_string())?;
                    if want.get(at..at + n) != Some(&buf[..n]) || n == 0 && at < want.len() {
                        return Err(format!("{p}: read otherwise than written, from byte {at}"));
                    }
                    if n == 0 {
                        break;
                    }
                    at += n;
                }
            }
            ["rm", p] => {
                let (up, name) = self.split(p)?;
                self.v.remove(up, name).map_err(|e| e.to_string())?;
                self.seen.clear();
            }
            ["mv", x, y] => {
                let ((a, n), (b, m)) = (self.split(x)?, self.split(y)?);
                self.v.rename(a, n, b, m, true).map_err(|e| e.to_string())?;
                self.seen.clear();
            }
            ["link", x, y] => {
                let ((a, n), (b, m)) = (self.split(x)?, self.split(y)?);
                self.v.link(a, n, b, m).map_err(|e| e.to_string())?;
            }
            ["attr", p, name, l] => {
                let (id, value) = (self.item(p)?, fs::read(l).map_err(err(l))?);
                self.v
                    .set_attribute(id, name, Some(&value))
                    .map_err(|e| e.to_string())?;
            }
            ["noattr", p, name] => {
                let id = self.item(p)?;
                self.v.set_attribute(id, name, None).map_err(|e| e.to_string())?;
            }
            ["marks", p, add, remove] => {
                let id = self.item(p)?;
                self.v
                    .set_marks(id, num(add)? as u32, num(remove)? as u32)
                    .map_err(|e| e.to_string())?;
            }
            ["symlink", target, p] => {
                let (up, name) = self.split(p)?;
                self.v.link_to(up, name, target).map_err(|e| e.to_string())?;
            }
            ["label", name] => self.v.set_label(name).map_err(|e| e.to_string())?,
            _ => return Err(format!("what is '{line}'?")),
        }
        Ok(())
    }
}

pub(super) fn run(
    image: &str,
    offset: u64,
    script: &str,
    sync: &str,
    log: Option<&str>,
    every: usize,
    device: Option<u64>,
) -> Res<i32> {
    let (mut raw, size) = Image::open(image, offset, true, device)?;
    raw.sync = sync.into();
    if let Some(l) = log {
        raw.log = Some(BufWriter::new(File::create(l).map_err(err(l))?));
    }
    let sector = raw.sector as u32;
    let v = Volume::open(Disk::new(raw, size, sector)?, true).map_err(|e| format!("not opened: {e}"))?;
    let mut f = Finder {
        v,
        seen: HashMap::new(),
        refused: 0,
        every,
        done: 0,
    };
    let t = Instant::now();
    for line in fs::read_to_string(script)
        .map_err(err(script))?
        .lines()
        .filter(|l| !l.is_empty())
    {
        if let Err(e) = f.one(line) {
            f.refuse(&format!("{line}: {e}"));
        }
        f.tick();
    }
    f.v.close().map_err(|e| format!("not closed: {e}"))?;
    let (refused, r) = (f.refused, &mut f.v.disk.raw);
    if let Some(l) = &mut r.log {
        l.flush().map_err(err("log"))?;
    }
    println!(
        "{:.1} s, {} writes, {} KB, {} barriers, refused {refused}",
        t.elapsed().as_secs_f64(),
        r.writes,
        r.bytes >> 10,
        r.barriers
    );
    Ok((refused > 0) as i32)
}
