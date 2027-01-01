//! The test stand: works on an image through the layer, as Finder will, and remembers every write.
//!
//!   stand run <image> <offset> <script> [--sync none|barrier|full] [--log <file>] [--every N] [--device SIZE]
//!   stand open <image> <offset>      for writing, as after a power cut, and closes
//!   stand look <image> <offset>      everything on it: the kind as in device.rs, the size, the streams, the path
//!   stand format <image> <offset> <size> <label>
//!   stand room <image> <offset> <length of the partition>
//!   stand resize <image> <offset> <length of the partition> <new length> [--power N] [--tear 4096|512]
//!   stand states <image before the run> <offset> <log> <script> [--seed N] [--tear 4096|512] [--save <folder> <how many>]
//!
//! `--every N` sends the changes to the disk after every N operations, as time does in real work.
//! `--device SIZE`: the image is a partition of a real disk, SIZE bytes long; `fd:N` in place of
//! its path is a descriptor the caller has opened, as opening `/dev/fd/N` checks the rights again.
//! A script has one operation per line, fields split by tabs:
//!   mkdir P | put LOCAL P | tree LOCAL P | patch P OFFSET LOCAL | cut P SIZE | rm P | mv A B | link A B
//!   attr P NAME LOCAL | noattr P NAME | marks P ADD REMOVE | symlink TARGET P | label NAME
//! `states` cuts the run at every barrier, keeps a random part of the writes after it, as a power
//! cut does (whole pieces of 4096 bytes, or of 512 on the worst disks), and looks at the disk: which files that the script
//! does not remove or rename are damaged, what is broken. Then it opens the disk as the program on a
//! Mac would, with our journal, and wants a whole disk that takes files again. Of a file that it changes in place, the
//! part before the first change must survive.
//! A partition locked with BitLocker, `STAND_LENGTH` bytes long, is opened with the password or the recovery key in `STAND_SECRET`;
//! the log and the power cut are under the lock, with what really goes to the disk.

mod states;

use fs_ntfs::write::FileTimes;
use ntfs_layer::disk::{Disk, Raw};
use ntfs_layer::lock::Lock;
use ntfs_layer::resize::Resized;
use ntfs_layer::volume::{Volume, ROOT};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::time::Instant;

type Res<T> = Result<T, String>;
/// The smallest a disk may have.
const SECTOR: u64 = 512;

fn err(what: &str) -> impl Fn(std::io::Error) -> String + '_ {
    move |e| format!("{what}: {e}")
}

#[cfg(unix)]
use std::os::unix::fs::FileExt;
#[cfg(windows)]
trait FileExt {
    fn read_exact_at(&self, buf: &mut [u8], at: u64) -> std::io::Result<()>;
    fn write_all_at(&self, buf: &[u8], at: u64) -> std::io::Result<()>;
}
#[cfg(windows)]
impl FileExt for File {
    fn read_exact_at(&self, buf: &mut [u8], at: u64) -> std::io::Result<()> {
        let mut f = self;
        std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(at))?;
        f.read_exact(buf)
    }
    fn write_all_at(&self, buf: &[u8], at: u64) -> std::io::Result<()> {
        let mut f = self;
        std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(at))?;
        f.write_all(buf)
    }
}

/// A partition inside an image file.
struct Image {
    file: File,
    offset: u64,
    /// As the volume there says.
    sector: u64,
    sync: String,
    lock: Option<&'static Lock>,
    log: Option<BufWriter<File>>,
    device: bool,
    writes: u64,
    /// After so many of them the power goes off.
    power: u64,
    tear: u64,
    bytes: u64,
    barriers: u64,
}

impl Image {
    fn open(path: &str, offset: u64, write: bool, device: Option<u64>) -> Res<(Self, u64)> {
        let file = match path.strip_prefix("fd:") {
            #[cfg(unix)]
            Some(n) => {
                let n = n.parse().map_err(|e| format!("{path}: {e}"))?;
                unsafe { std::os::fd::FromRawFd::from_raw_fd(n) }
            }
            _ => OpenOptions::new()
                .read(true)
                .write(write)
                .open(path)
                .map_err(err(path))?,
        };
        let mut boot = [0; 512];
        file.read_exact_at(&mut boot, offset).map_err(err(path))?;
        let sector = u64::from(u16::from_le_bytes([boot[11], boot[12]])).max(SECTOR);
        let length = std::env::var("STAND_LENGTH").ok().map(|s| s.parse().unwrap());
        let size = match device.or(length) {
            Some(size) => size,
            None => (file.metadata().map_err(err(path))?.len() - offset) / sector * sector,
        };
        let lock = match std::env::var("STAND_SECRET") {
            Ok(secret) => {
                let raw = |at, b: &mut [u8]| file.read_exact_at(b, offset + at).map_err(err("read"));
                let lock = Lock::open(size, sector as u32, &secret, raw).map_err(|e| format!("locked: {e:?}"))?;
                Some(&*Box::leak(Box::new(lock)))
            }
            Err(_) => None,
        };
        Ok((
            Image {
                file,
                offset,
                sector,
                sync: "none".into(),
                lock,
                log: None,
                device: device.is_some(),
                writes: 0,
                power: u64::MAX,
                tear: 4096,
                bytes: 0,
                barriers: 0,
            },
            size,
        ))
    }

    fn note(&mut self, kind: u8, offset: u64, data: &[u8]) -> Res<()> {
        if let Some(l) = &mut self.log {
            l.write_all(&[kind]).map_err(err("log"))?;
            if kind == b'W' {
                l.write_all(&offset.to_le_bytes()).map_err(err("log"))?;
                l.write_all(&(data.len() as u64).to_le_bytes()).map_err(err("log"))?;
                l.write_all(data).map_err(err("log"))?;
            }
        }
        Ok(())
    }
}

impl Image {
    fn take(&self, offset: u64, buf: &mut [u8]) -> Res<()> {
        self.file.read_exact_at(buf, self.offset + offset).map_err(err("read"))
    }
    fn send(&mut self, offset: u64, buf: &[u8]) -> Res<()> {
        if offset % self.sector != 0 || buf.len() as u64 % self.sector != 0 {
            return Err(format!("{} bytes at {offset} are not whole sectors", buf.len()));
        }
        if self.writes >= self.power {
            // Of the last write only the first piece gets there, of those a disk writes whole.
            let piece = (self.tear - offset % self.tear).min(buf.len() as u64) as usize;
            self.file
                .write_all_at(&buf[..piece], self.offset + offset)
                .map_err(err("write"))?;
            println!("the power is off after {} writes", self.writes);
            std::process::exit(9);
        }
        self.note(b'W', offset, buf)?;
        self.writes += 1;
        self.bytes += buf.len() as u64;
        self.file.write_all_at(buf, self.offset + offset).map_err(err("write"))
    }
}

impl Raw for Image {
    fn read(&mut self, offset: u64, buf: &mut [u8]) -> Res<()> {
        match self.lock {
            Some(l) => l.read(offset, buf, |at, b| self.take(at, b)),
            None => self.take(offset, buf),
        }
    }
    fn write(&mut self, offset: u64, buf: &[u8]) -> Res<()> {
        match self.lock {
            Some(l) => l.write(offset, buf, |at, b| self.send(at, b)),
            None => self.send(offset, buf),
        }
    }
    fn own(&self) -> &[(u64, u64)] {
        self.lock.map_or(&[], |l| &l.own)
    }
    fn barrier(&mut self) -> Res<()> {
        self.note(b'|', 0, &[])?;
        self.barriers += 1;
        match self.sync.as_str() {
            "none" => Ok(()),
            #[cfg(target_os = "macos")]
            how if self.device => ntfs_layer::device::flush(&self.file, how != "barrier"),
            #[cfg(target_os = "macos")]
            "barrier" => {
                match unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&self.file), libc::F_BARRIERFSYNC) } {
                    -1 => Err(err("barrier")(std::io::Error::last_os_error())),
                    _ => Ok(()),
                }
            }
            _ => self.file.sync_all().map_err(err("barrier")),
        }
    }
}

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

fn run(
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

fn volume_in(image: &str, offset: &str, part: &str, power: u64) -> Res<Volume<Image>> {
    let (mut raw, size) = Image::open(image, offset.parse().unwrap(), true, Some(part.parse().unwrap()))?;
    (raw.device, raw.power) = (false, power);
    let sector = raw.sector as u32;
    Volume::open(Disk::new(raw, size, sector)?, true).map_err(|e| format!("not opened: {e}"))
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    let opt = |name: &str, n: usize| a.iter().position(|x| *x == name).and_then(|i| a.get(i + n)).copied();
    let r = match a[..] {
        ["run", image, offset, script, ..] => run(
            image,
            offset.parse().unwrap(),
            script,
            opt("--sync", 1).unwrap_or("full"),
            opt("--log", 1),
            opt("--every", 1).map_or(usize::MAX, |s| s.parse().unwrap()),
            opt("--device", 1).map(|s| s.parse().unwrap()),
        ),
        ["open", image, offset] => Image::open(image, offset.parse().unwrap(), true, None).and_then(|(raw, size)| {
            let sector = raw.sector as u32;
            let v = Volume::open(Disk::new(raw, size, sector)?, true);
            let done = v.map_err(|e| e.to_string())?.close();
            done.map(|()| 0).map_err(|e| e.to_string())
        }),
        ["look", image, offset] => Image::open(image, offset.parse().unwrap(), false, None).and_then(|(raw, size)| {
            let sector = raw.sector as u32;
            let mut v = Volume::open(Disk::new(raw, size, sector)?, false).map_err(|e| e.to_string())?;
            let mut left = vec![(ROOT, String::new())];
            while let Some((folder, path)) = left.pop() {
                let mut inside = vec![];
                v.look(folder, |i| inside.push(i)).map_err(|e| format!("{path}: {e}"))?;
                for i in inside {
                    let at = format!("{path}/{}", i.name);
                    let kind = i.is_dir as u8 | (i.replaced as u8) << 1 | (i.encrypted as u8) << 2;
                    println!("{kind}\t{}\t{}\t{at}", i.size, i.streams);
                    if i.is_dir && !i.replaced {
                        left.push((i.id, at));
                    }
                }
            }
            Ok(0)
        }),
        ["format", image, offset, size, label] => {
            Image::open(image, offset.parse().unwrap(), true, Some(size.parse().unwrap())).and_then(
                |(mut raw, size)| {
                    // What lies there now says nothing of the new volume.
                    (raw.device, raw.sector) = (false, SECTOR);
                    ntfs_layer::format::format(raw, size, SECTOR as u32, label).map_err(|e| e.to_string())?;
                    Ok(0)
                },
            )
        }
        // `part`: the length of the partition, `size`: the one the volume has to get.
        ["room", image, offset, part] => volume_in(image, offset, part, u64::MAX).and_then(|mut v| {
            let r = v.room(0).map_err(|e| e.to_string())?;
            println!("least {} now {} wall {:?}", r.least, r.now, r.wall);
            v.close().map(|()| 0).map_err(|e| e.to_string())
        }),
        ["resize", image, offset, part, size, ..] => {
            let power = opt("--power", 1).map_or(u64::MAX, |s| s.parse().unwrap());
            let tear = opt("--tear", 1).map_or(4096, |s| s.parse().unwrap());
            volume_in(image, offset, part, power).and_then(|mut v| {
                v.disk.raw.tear = tear;
                let t = Instant::now();
                let done = v.resize(size.parse().unwrap(), &mut |_, _| true);
                v.close().map_err(|e| format!("not closed: {e}"))?;
                let Resized::Done(moved) = done.map_err(|e| e.to_string())? else {
                    return Err("a file cannot be read".into());
                };
                let moved = moved >> 20;
                let (time, writes) = (t.elapsed().as_secs_f64(), v.disk.raw.writes);
                println!("{moved} MB moved, {writes} writes, {time:.1} s");
                Ok(0)
            })
        }
        ["states", image, offset, log, script, ..] => {
            let save = opt("--save", 1).map(|d| (d, opt("--save", 2).unwrap().parse().unwrap()));
            let num = |name, or| opt(name, 1).map_or(or, |s| s.parse().unwrap());
            states::states(
                image,
                offset.parse().unwrap(),
                log,
                script,
                num("--seed", 1),
                num("--tear", 4096),
                save,
            )
        }
        _ => Err("stand run|states …, see the top of stand.rs".into()),
    };
    std::process::exit(r.unwrap_or_else(|e| {
        eprintln!("{e}");
        2
    }));
}
