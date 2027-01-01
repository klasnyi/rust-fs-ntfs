//! The disk as a power cut leaves it, after every write there could be one.

use super::{err, FileExt, Image, Res, SECTOR};
use fs_ntfs::block_io::BlockIo;
use fs_ntfs::fsck::{self, CheckFinding as F};
use ntfs_layer::disk::{Disk, Raw};
use ntfs_layer::lock::Lock;
use ntfs_layer::volume::{Volume, ROOT};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read};

/// The image before the run and, over it, the sectors that had reached the disk by the power cut.
struct Cut<'a> {
    file: &'a File,
    offset: u64,
    size: u64,
    sector: u64,
    lock: Option<&'a Lock>,
    kept: &'a HashMap<u64, Vec<u8>>,
    last: HashMap<u64, Vec<u8>>,
}

impl Cut<'_> {
    fn take(&self, offset: u64, buf: &mut [u8]) -> Res<()> {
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
    fn send(&mut self, offset: u64, buf: &[u8]) -> Res<()> {
        for (i, s) in buf.chunks(SECTOR as usize).enumerate() {
            self.last.insert(offset + i as u64 * SECTOR, s.to_vec());
        }
        Ok(())
    }
}

impl BlockIo for Cut<'_> {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Res<()> {
        let Some(lock) = self.lock else {
            return self.take(offset, buf);
        };
        // The engine asks for any bytes, the lock knows whole sectors.
        let (from, end) = (offset / self.sector * self.sector, offset + buf.len() as u64);
        let mut all = vec![0; (end.next_multiple_of(self.sector) - from) as usize];
        lock.read(from, &mut all, |at, b| self.take(at, b))?;
        buf.copy_from_slice(&all[(offset - from) as usize..(end - from) as usize]);
        Ok(())
    }
    fn write_all_at(&mut self, _: u64, _: &[u8]) -> Res<()> {
        Err("states are only looked at".into())
    }
    fn size(&self) -> u64 {
        self.size
    }
}

/// What the program does with such a disk: opens it for writing, with our journal if it has to.
struct Again<'a>(Cut<'a>);

impl Raw for Again<'_> {
    fn read(&mut self, offset: u64, buf: &mut [u8]) -> Res<()> {
        self.0.read_exact_at(offset, buf)
    }
    fn write(&mut self, offset: u64, buf: &[u8]) -> Res<()> {
        match self.0.lock {
            Some(l) => l.write(offset, buf, |at, b| self.0.send(at, b)),
            None => self.0.send(offset, buf),
        }
    }
    fn own(&self) -> &[(u64, u64)] {
        self.0.lock.map_or(&[], |l| &l.own)
    }
    fn barrier(&mut self) -> Res<()> {
        Ok(())
    }
}

/// What is wrong with the disk once the program has opened it for writing and closed it again.
fn reopened(cut: Cut, before: &BTreeMap<String, u64>, untouched: &HashMap<u64, u64>, look: bool) -> Res<()> {
    let (size, sector) = (cut.size, cut.sector as u32);
    let disk = |raw| Disk::new(raw, size, sector);
    let mut v = Volume::open(disk(Again(cut))?, true).map_err(|e| format!("not opened: {e}"))?;
    let name = "после обрыва.txt";
    let id = v.create(ROOT, name, false).map_err(|e| format!("not written: {e}"))?;
    v.write(id, 0, b"ok").map_err(|e| format!("not written: {e}"))?;
    v.close().map_err(|e| format!("not closed: {e}"))?;
    let report = fsck::check_io(&mut v.disk).map_err(|e| format!("not checked: {e}"))?;
    if report.dirty || !report.findings.is_empty() {
        return Err(format!("dirty {}, {:?}", report.dirty, report.findings.first()));
    }
    if look {
        let mut now = BTreeMap::new();
        files(&mut v.disk, ROOT, "", untouched, &mut now)?;
        if let Some(k) = before.iter().find(|(k, v)| now.get(*k) != Some(v)).map(|(k, _)| k) {
            return Err(format!("{k} is damaged"));
        }
    }
    Ok(())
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

/// Every file with a checksum of its content, read by the engine; of the records in `parts` only so
/// many first bytes, under whatever name.
fn files<T: BlockIo>(
    io: &mut T,
    id: u64,
    path: &str,
    parts: &HashMap<u64, u64>,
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
            .min(parts.get(&e.record_number).copied().unwrap_or(u64::MAX));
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
            F::BadAttributeList { reason, .. }
                if reason.contains("which no $ATTRIBUTE_LIST entry") || reason.contains("has no readable base") =>
            {
                number(reason)
            }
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

pub fn states(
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
    let empty = HashMap::new();
    let mut first = Cut {
        file: &raw.file,
        offset,
        size,
        sector: raw.sector,
        lock: raw.lock,
        kept: &empty,
        last: HashMap::new(),
    };
    let mut untouched = HashMap::<u64, u64>::new();
    for a in script.lines().map(|l| l.split('\t').collect::<Vec<_>>()) {
        if let ["patch", p, at, _] | ["cut", p, at] = a[..] {
            let at: u64 = at.parse().map_err(|e| format!("{at}: {e}"))?;
            // A file the script makes itself is not there yet.
            if let Ok(record) = fs_ntfs::read::resolve_path(&mut first, p) {
                untouched.entry(record).and_modify(|n| *n = at.min(*n)).or_insert(at);
            }
        }
    }
    let mut before = BTreeMap::new();
    files(&mut first, ROOT, "", &untouched, &mut before)?;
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
    let (mut lost, mut unmarked, mut clean, mut helpless) = (0, 0, 0, 0);
    let every = parts.len().div_ceil(400);
    let save_every = save.map(|(_, n)| parts.len().div_ceil(n));
    for (i, part) in parts.iter().enumerate() {
        let mut last = HashMap::new();
        part.iter().for_each(|w| put_sectors(&mut last, w, tear, &mut coin));
        let mut cut = Cut {
            file: &raw.file,
            offset,
            size,
            sector: raw.sector,
            lock: raw.lock,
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
        if let Err(e) = reopened(cut, &before, &untouched, i % every == 0) {
            helpless += 1;
            if helpless <= 3 {
                println!(
                    "  state {i} after our journal: {}",
                    e.chars().take(300).collect::<String>()
                );
            }
        }
        part.iter().for_each(|w| put_sectors(&mut kept, w, tear, || true));
    }
    println!(
        "states {}: clean {clean}, broken and not marked {unmarked}, old files damaged in {lost} of {} looked at",
        parts.len(),
        parts.len().div_ceil(every)
    );
    println!(
        "after our journal: not whole or not writable {helpless} of {}",
        parts.len()
    );
    for (k, (n, first)) in &seen {
        println!("  {n:5} {k} — {}", first.chars().take(200).collect::<String>());
    }
    let broken = seen.keys().any(|k| k.starts_with("BROKEN"));
    Ok((lost > 0 || unmarked > 0 || helpless > 0 || broken) as i32)
}
