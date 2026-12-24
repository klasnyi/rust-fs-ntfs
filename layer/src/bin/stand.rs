//! The test stand: works on an image through the layer, as Finder will, and remembers every write.
//!
//!   stand run <image> <offset> <script> [--sync none|barrier|full] [--log <file>] [--every N] [--device SIZE]
//!   stand format <image> <offset> <size> <label>
//!   stand states <image before the run> <offset> <log> <script> [--seed N] [--tear 4096|512] [--save <folder> <how many>]
//!
//! `--every N` sends the changes to the disk after every N operations, as time does in real work.
//! `--device SIZE`: the image is a partition of a real disk, SIZE bytes long; `fd:N` in place of
//! its path is a descriptor the caller has opened, as opening `/dev/fd/N` checks the rights again.
//! A script has one operation per line, fields split by tabs:
//!   mkdir P | put LOCAL P | tree LOCAL P | patch P OFFSET LOCAL | cut P SIZE | rm P | mv A B | link A B
//! `states` cuts the run at every barrier, keeps a random part of the writes after it, as a power
//! cut does (whole pieces of 4096 bytes, or of 512 on the worst disks), and looks at the disk: which files that the script
//! does not remove or rename are damaged, what is broken. Of a file that it changes in place, the
//! part before the first change must survive.

use fs_ntfs::block_io::BlockIo;
use fs_ntfs::fsck::{self, CheckFinding as F};
use fs_ntfs::write::FileTimes;
use ntfs_layer::disk::{Disk, Raw};
use ntfs_layer::volume::{Volume, ROOT};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::time::Instant;

type Res<T> = Result<T, String>;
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
    sync: String,
    log: Option<BufWriter<File>>,
    device: bool,
    writes: u64,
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
        let size = match device {
            Some(size) => size,
            None => (file.metadata().map_err(err(path))?.len() - offset) / SECTOR * SECTOR,
        };
        Ok((
            Image {
                file,
                offset,
                sync: "none".into(),
                log: None,
                device: device.is_some(),
                writes: 0,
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

impl Raw for Image {
    fn read(&mut self, offset: u64, buf: &mut [u8]) -> Res<()> {
        self.file.read_exact_at(buf, self.offset + offset).map_err(err("read"))
    }
    fn write(&mut self, offset: u64, buf: &[u8]) -> Res<()> {
        self.note(b'W', offset, buf)?;
        self.writes += 1;
        self.bytes += buf.len() as u64;
        self.file.write_all_at(buf, self.offset + offset).map_err(err("write"))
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
    let v = Volume::open(Disk::new(raw, size, SECTOR as u32)?, true).map_err(|e| format!("not opened: {e}"))?;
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

/// The image before the run and, over it, the sectors that had reached the disk by the power cut.
struct Cut<'a> {
    file: &'a File,
    offset: u64,
    size: u64,
    kept: &'a HashMap<u64, Vec<u8>>,
    last: HashMap<u64, Vec<u8>>,
}

impl BlockIo for Cut<'_> {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Res<()> {
        self.file
            .read_exact_at(buf, self.offset + offset)
            .map_err(err("read"))?;
        let end = offset + buf.len() as u64;
        let mut at = offset / SECTOR * SECTOR;
        while at < end {
            if let Some(d) = self.last.get(&at).or_else(|| self.kept.get(&at)) {
                let (a, b) = (at.max(offset), (at + SECTOR).min(end));
                buf[(a - offset) as usize..(b - offset) as usize]
                    .copy_from_slice(&d[(a - at) as usize..(b - at) as usize]);
            }
            at += SECTOR;
        }
        Ok(())
    }
    fn write_all_at(&mut self, _: u64, _: &[u8]) -> Res<()> {
        Err("states are only looked at".into())
    }
    fn size(&self) -> u64 {
        self.size
    }
}

type Write1 = (u64, Vec<u8>);

/// The run as parts between barriers.
fn parts(log: &str) -> Res<Vec<Vec<Write1>>> {
    let mut f = BufReader::new(File::open(log).map_err(err(log))?);
    let (mut out, mut k, mut n) = (vec![vec![]], [0; 1], [0; 8]);
    while f.read(&mut k).map_err(err(log))? == 1 {
        if k[0] == b'|' {
            if !out.last().unwrap().is_empty() {
                out.push(vec![]);
            }
            continue;
        }
        f.read_exact(&mut n).map_err(err(log))?;
        let at = u64::from_le_bytes(n);
        f.read_exact(&mut n).map_err(err(log))?;
        let mut d = vec![0; u64::from_le_bytes(n) as usize];
        f.read_exact(&mut d).map_err(err(log))?;
        out.last_mut().unwrap().push((at, d));
    }
    if out.last().unwrap().is_empty() {
        out.pop();
    }
    Ok(out)
}

/// `keep` decides once for every piece of `tear` bytes.
fn put_sectors(to: &mut HashMap<u64, Vec<u8>>, (at, data): &Write1, tear: u64, mut keep: impl FnMut() -> bool) {
    let (mut piece, mut yes) = (u64::MAX, true);
    for (i, s) in data.chunks(SECTOR as usize).enumerate() {
        let at = at + i as u64 * SECTOR;
        if at / tear != piece {
            piece = at / tear;
            yes = keep();
        }
        if yes {
            to.insert(at, s.to_vec());
        }
    }
}

/// Every file with a checksum of its content, read by the engine; of the files in `parts` only so
/// many first bytes.
fn files<T: BlockIo>(
    io: &mut T,
    id: u64,
    path: &str,
    parts: &HashMap<&str, u64>,
    out: &mut BTreeMap<String, u64>,
) -> Res<()> {
    use fs_ntfs::{attr_io::AttrType, read};
    for e in read::read_dir_entries(io, id).map_err(|e| format!("{path}/: {e}"))? {
        if !read::listed_to_hosts(&e) || e.name == "System Volume Information" {
            continue;
        }
        let p = format!("{path}/{}", e.name);
        if e.is_dir {
            files(io, e.record_number, &p, parts, out)?;
            continue;
        }
        let size = read::read_stat(io, e.record_number)
            .map_err(|x| format!("{p}: {x}"))?
            .size
            .min(parts.get(p.as_str()).copied().unwrap_or(u64::MAX));
        let mut h = std::hash::DefaultHasher::new();
        let mut at = 0;
        while at < size {
            let n = (size - at).min(1 << 20) as usize;
            let d = read::read_attribute_range(io, e.record_number, AttrType::Data, None, at, n)
                .map_err(|x| format!("{p}: {x}"))?;
            if d.is_empty() {
                return Err(format!("{p}: shorter than its size"));
            }
            at += d.len() as u64;
            std::hash::Hasher::write(&mut h, &d);
        }
        out.insert(p, std::hash::Hasher::finish(&h));
    }
    Ok(())
}

/// The records that continue a file and that its list does not name: not yet or not any more.
fn unnamed(all: &[F]) -> Vec<u64> {
    let number = |reason: &str| {
        reason
            .strip_prefix("extension record ")?
            .split(' ')
            .next()?
            .parse()
            .ok()
    };
    all.iter()
        .filter_map(|f| match f {
            F::BadAttributeList { reason, .. } if reason.contains("which no $ATTRIBUTE_LIST entry") => number(reason),
            _ => None,
        })
        .collect()
}

fn kind(f: &F, unnamed: &[u64]) -> &'static str {
    match f {
        F::LeakedClusters { .. } => "harmless: clusters lost until chkdsk",
        F::FileNameMissingIndexEntry { .. } => "harmless: a record without a name",
        F::MirrorMismatch { .. } => "mirror differs",
        F::BadRecord { reason, .. } if reason.contains("marks it in use and its header does not") => {
            "harmless: a record taken and not used"
        }
        F::BadRecord { .. } => "BROKEN record",
        // Such a record maps the same clusters as the one it takes the place of.
        F::CrossLinkedClusters { records, .. } if unnamed.contains(&records.0) || unnamed.contains(&records.1) => {
            "harmless: a part nobody uses"
        }
        F::CrossLinkedClusters { .. } => "BROKEN: two owners of clusters",
        F::ClustersInUseMarkedFree { .. } => "BROKEN: used clusters marked free",
        F::IndexEntryMissingFileName { .. } => "BROKEN: a name without a file",
        F::BadRunList { .. } | F::RunOutsideVolume { .. } => "BROKEN run list",
        // The file no longer has a list; its old part is given back at the last step.
        F::BadAttributeList { reason, .. }
            if reason.contains("has no readable base") || reason.contains("which no $ATTRIBUTE_LIST entry") =>
        {
            "harmless: a part nobody uses"
        }
        F::BadAttributeList { .. } => "BROKEN attribute list",
        F::DirectoryIndexUnreadable { .. } => "BROKEN folder",
        F::LinkCountDrift { .. } => "link count differs",
        _ => "other",
    }
}

fn states(
    image: &str,
    offset: u64,
    log: &str,
    script: &str,
    seed: u64,
    tear: u64,
    save: Option<(&str, usize)>,
) -> Res<i32> {
    let (raw, size) = Image::open(image, offset, false, None)?;
    let parts = parts(log)?;
    // Files the script itself removes or renames are not "files that must survive".
    let script = fs::read_to_string(script).map_err(err(script))?;
    let touched: Vec<&str> = script
        .lines()
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .filter(|a| matches!(a[0], "rm" | "mv"))
        .flat_map(|a| a[1..].to_vec())
        .filter(|p| p.starts_with('/'))
        .collect();
    let mut untouched = HashMap::<&str, u64>::new();
    for a in script.lines().map(|l| l.split('\t').collect::<Vec<_>>()) {
        if let ["patch", p, at, _] | ["cut", p, at] = a[..] {
            let at: u64 = at.parse().map_err(|e| format!("{at}: {e}"))?;
            untouched.entry(p).and_modify(|n| *n = at.min(*n)).or_insert(at);
        }
    }
    let empty = HashMap::new();
    let mut before = BTreeMap::new();
    files(
        &mut Cut {
            file: &raw.file,
            offset,
            size,
            kept: &empty,
            last: HashMap::new(),
        },
        ROOT,
        "",
        &untouched,
        &mut before,
    )?;
    before.retain(|k, _| {
        !touched
            .iter()
            .any(|t| k.strip_prefix(t).is_some_and(|r| r.is_empty() || r.starts_with('/')))
    });
    if before.is_empty() || parts.is_empty() {
        return Err("nothing to look at".into());
    }
    println!(
        "{} parts between barriers, {} files must survive",
        parts.len(),
        before.len()
    );

    let mut x = seed | 1;
    let mut coin = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x & 1 == 1
    };
    let (mut kept, mut seen) = (HashMap::new(), BTreeMap::<&str, (usize, String)>::new());
    let (mut lost, mut unmarked, mut clean) = (0, 0, 0);
    let every = parts.len().div_ceil(400);
    let save_every = save.map(|(_, n)| parts.len().div_ceil(n));
    for (i, part) in parts.iter().enumerate() {
        let mut last = HashMap::new();
        part.iter().for_each(|w| put_sectors(&mut last, w, tear, &mut coin));
        let mut cut = Cut {
            file: &raw.file,
            offset,
            size,
            kept: &kept,
            last,
        };
        let report = match fsck::check_io(&mut cut) {
            Ok(r) => Some(r),
            Err(e) => {
                seen.entry("BROKEN: cannot be checked")
                    .or_insert((0, format!("state {i}: {e}")))
                    .0 += 1;
                None
            }
        };
        if let Some(report) = &report {
            let unnamed = unnamed(&report.findings);
            for f in &report.findings {
                let s = seen
                    .entry(kind(f, &unnamed))
                    .or_insert((0, format!("state {i}: {f:?}")));
                s.0 += 1;
            }
            clean += report.findings.is_empty() as usize;
            // The mark itself is two writes; between them only its copy differs.
            let real = report
                .findings
                .iter()
                .any(|f| !matches!(f, F::MirrorMismatch { record: 3 }));
            unmarked += (real && !report.dirty) as usize;
        }
        if i % every == 0 {
            let mut now = BTreeMap::new();
            let r = files(&mut cut, ROOT, "", &untouched, &mut now);
            let bad: Vec<_> = before
                .iter()
                .filter(|(k, v)| now.get(*k) != Some(v))
                .map(|(k, _)| k)
                .collect();
            if !bad.is_empty() {
                lost += 1;
                if lost <= 3 {
                    println!(
                        "  state {i}: {} old files are damaged, first {} {:?}",
                        bad.len(),
                        bad[0],
                        r.err()
                    );
                }
            }
        }
        if let (Some((dir, _)), Some(n)) = (save, save_every) {
            if i % n == 0 {
                let to = format!("{dir}/state-{i:05}.img");
                fs::copy(image, &to).map_err(err(&to))?;
                let out = OpenOptions::new().write(true).open(&to).map_err(err(&to))?;
                for (at, d) in kept.iter().chain(&cut.last) {
                    out.write_all_at(d, offset + at).map_err(err(&to))?;
                }
            }
        }
        part.iter().for_each(|w| put_sectors(&mut kept, w, tear, || true));
    }
    println!(
        "states {}: clean {clean}, broken and not marked {unmarked}, old files damaged in {lost} of {} looked at",
        parts.len(),
        parts.len().div_ceil(every)
    );
    for (k, (n, first)) in &seen {
        println!("  {n:5} {k} — {}", first.chars().take(200).collect::<String>());
    }
    let broken = seen.keys().any(|k| k.starts_with("BROKEN"));
    Ok((lost > 0 || unmarked > 0 || broken) as i32)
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
        ["format", image, offset, size, label] => {
            Image::open(image, offset.parse().unwrap(), true, Some(size.parse().unwrap())).and_then(
                |(mut raw, size)| {
                    raw.device = false;
                    ntfs_layer::format::format(raw, size, SECTOR as u32, label).map_err(|e| e.to_string())?;
                    Ok(0)
                },
            )
        }
        ["states", image, offset, log, script, ..] => {
            let save = opt("--save", 1).map(|d| (d, opt("--save", 2).unwrap().parse().unwrap()));
            let num = |name, or| opt(name, 1).map_or(or, |s| s.parse().unwrap());
            states(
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
