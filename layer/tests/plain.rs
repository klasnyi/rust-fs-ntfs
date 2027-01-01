//! exFAT and FAT over our journal: what was written is there, and wherever the power goes off, files that were there are whole.

use fs_ntfs::error::{Error, Kind};
use ntfs_layer::disk::Raw;
use ntfs_layer::open::OnlyRead;
use ntfs_layer::plain::{Plain, LOG};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};

type Files = BTreeMap<String, (u64, [u8; 32])>;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Format {
    ExFat(u32),
    Fat16,
    Fat32,
}
const ALL: [Format; 4] = [Format::ExFat(512), Format::ExFat(4096), Format::Fat16, Format::Fat32];
impl Format {
    fn sector(self) -> u32 {
        if let Format::ExFat(n) = self {
            n
        } else {
            512
        }
    }
    fn size(self) -> u64 {
        if self == Format::Fat32 {
            40 << 20
        } else {
            24 << 20
        }
    }
}

#[derive(Default)]
struct Inside {
    data: Vec<u8>,
    /// What was written and where; `None`: a barrier.
    log: Vec<Option<(u64, Vec<u8>)>>,
    writes_left: Option<usize>,
    own: Vec<(u64, u64)>,
    /// The barrier that fails: what was written since the one before is lost, as with a drive that has dropped its cache.
    bad_barrier: Option<usize>,
    kept: Vec<(u64, Vec<u8>)>,
}
#[derive(Clone, Default)]
struct Ram(Arc<Mutex<Inside>>, Vec<(u64, u64)>);
impl Ram {
    fn of(data: Vec<u8>) -> Ram {
        Ram(
            Arc::new(Mutex::new(Inside {
                data,
                ..Default::default()
            })),
            vec![],
        )
    }
    fn data(&self) -> Vec<u8> {
        self.0.lock().unwrap().data.clone()
    }
}
impl Raw for Ram {
    fn read(&mut self, at: u64, b: &mut [u8]) -> Result<(), String> {
        let s = self.0.lock().unwrap();
        b.copy_from_slice(s.data.get(at as usize..at as usize + b.len()).ok_or("past the end")?);
        Ok(())
    }
    fn write(&mut self, at: u64, b: &[u8]) -> Result<(), String> {
        let mut s = self.0.lock().unwrap();
        if let Some(n) = &mut s.writes_left {
            *n = n.checked_sub(1).ok_or("the disk is gone")?;
        }
        assert!(
            !s.own.iter().any(|(a, e)| at < *e && *a < at + b.len() as u64),
            "a write to what is not ours"
        );
        if s.bad_barrier.is_some() {
            let was = s.data[at as usize..at as usize + b.len()].to_vec();
            s.kept.push((at, was));
        }
        s.data[at as usize..at as usize + b.len()].copy_from_slice(b);
        s.log.push(Some((at, b.to_vec())));
        Ok(())
    }
    fn barrier(&mut self) -> Result<(), String> {
        let mut s = self.0.lock().unwrap();
        s.log.push(None);
        let kept = std::mem::take(&mut s.kept);
        if let Some(n) = s.bad_barrier {
            s.bad_barrier = n.checked_sub(1);
            if n == 0 {
                kept.into_iter()
                    .rev()
                    .for_each(|(at, was)| s.data[at as usize..at as usize + was.len()].copy_from_slice(&was));
                return Err("the cache is lost".into());
            }
        }
        Ok(())
    }
    fn own(&self) -> &[(u64, u64)] {
        &self.1
    }
}

/// For the formatters.
macro_rules! device {
    ($core:ident) => {
        impl $core::BlockRead for Ram {
            fn read_at(&self, at: u64, b: &mut [u8]) -> $core::Result<()> {
                Raw::read(&mut self.clone(), at, b).map_err(|e| $core::Error::Io(std::io::Error::other(e)))
            }
            fn size_bytes(&self) -> u64 {
                self.0.lock().unwrap().data.len() as u64
            }
        }
        impl $core::BlockDevice for Ram {
            fn write_at(&self, at: u64, b: &[u8]) -> $core::Result<()> {
                Raw::write(&mut self.clone(), at, b).map_err(|e| $core::Error::Io(std::io::Error::other(e)))
            }
            fn is_writable(&self) -> bool {
                true
            }
        }
    };
}
device!(fs_core);

fn fresh(format: Format) -> Ram {
    fresh_with(format, 4096)
}
fn fresh_with(format: Format, cluster: u32) -> Ram {
    let ram = Ram::of(vec![0; format.size() as usize]);
    match format {
        Format::ExFat(sector) => {
            let options = fs_exfat::mkfs::FormatOptions {
                bytes_per_sector: Some(sector),
                cluster_size: Some(cluster),
                ..Default::default()
            };
            fs_exfat::mkfs::format(&ram, &options).unwrap();
        }
        _ => {
            let kind = if format == Format::Fat16 {
                fs_fat32::FatKind::Fat16
            } else {
                fs_fat32::FatKind::Fat32
            };
            fs_fat32::mkfs::format(
                &ram,
                &fs_fat32::mkfs::FormatOptions {
                    kind: Some(kind),
                    ..Default::default()
                },
            )
            .unwrap();
        }
    }
    Ram::of(ram.data())
}

fn number(ram: &Ram) -> u64 {
    Arc::as_ptr(&ram.0) as u64
}

fn open(ram: &Ram, format: Format) -> Plain<Ram> {
    let (v, why) = Plain::open(ram.clone(), format.size(), format.sector(), true, number(ram)).unwrap();
    assert!(why.is_none(), "{format:?}: {why:?}");
    v
}

fn bytes(seed: u64, n: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let step = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x as u8
    };
    std::iter::repeat_with(step).take(n).collect()
}

fn id(v: &mut Plain<Ram>, path: &str) -> Option<u64> {
    let mut at = 0;
    for name in path.split('/').filter(|p| !p.is_empty()) {
        let mut found = None;
        v.look(at, |id, e| {
            if e.name == name {
                found = Some(id)
            }
        })
        .ok()?;
        at = found?;
    }
    Some(at)
}

fn files(v: &mut Plain<Ram>) -> Result<Files, Error> {
    let (mut all, mut folders) = (Files::new(), vec![(0, String::new())]);
    while let Some((folder, path)) = folders.pop() {
        let mut inside = vec![];
        v.look(folder, |id, e| inside.push((id, e)))?;
        for (id, e) in inside {
            let path = format!("{path}/{}", e.name);
            if e.is_folder {
                folders.push((id, path));
                continue;
            }
            let mut data = vec![0; e.size as usize];
            let mut at = 0;
            while at < data.len() {
                let end = data.len().min(at + 300_001);
                let n = v.read(id, at as u64, &mut data[at..end])?;
                assert!(n > 0, "{path} ends too early");
                at += n;
            }
            all.insert(path, (e.size, Sha256::digest(&data).into()));
        }
    }
    Ok(all)
}

/// As the app does it: aside first, then in its place.
fn put(v: &mut Plain<Ram>, path: &str, data: &[u8]) -> Result<(), Error> {
    let (folder, name) = path.rsplit_once('/').unwrap();
    let aside = match id(v, ".silidisk-files-x") {
        Some(a) => a,
        None => v.create(0, ".silidisk-files-x", true)?,
    };
    let f = v.create(aside, "1", false)?;
    for (i, part) in data.chunks(200_000).enumerate() {
        v.write(f, i as u64 * 200_000, part)?;
    }
    v.set_times(f, 1_000_000_000_000_000_000, 1_100_000_000_000_000_000)?;
    let to = id(v, folder).ok_or_else(|| Error::not_found(folder))?;
    v.rename(aside, "1", to, name, true)
}
fn remove(v: &mut Plain<Ram>, path: &str) -> Result<(), Error> {
    let (folder, name) = path.rsplit_once('/').unwrap();
    let at = id(v, folder).ok_or_else(|| Error::not_found(folder))?;
    v.remove(at, name)
}

/// A volume with files of an earlier time, in pieces here and there.
fn with_files(format: Format) -> (Ram, Files) {
    with_files_in(format, 4096)
}
/// On exFAT the table tells of free clusters what it told when they were in use: other systems do not clear it.
fn leave_old_links(ram: &Ram) {
    let mut g = ram.0.lock().unwrap();
    let d = &mut g.data;
    let s = ntfs_layer::plain::shape::Shape::read(&d[..512], d.len() as u64).unwrap();
    let root = s.place(s.root) as usize;
    let map = (root..).step_by(32).find(|&i| d[i] == 0x81).unwrap();
    let map = s.place(u32::from_le_bytes(d[map + 20..map + 24].try_into().unwrap()).into()) as usize;
    for n in 2..s.count + 2 {
        if d[map + ((n - 2) / 8) as usize] >> ((n - 2) % 8) & 1 == 0 {
            let at = (s.fat + n * 4) as usize;
            d[at..at + 4].copy_from_slice(&(2 + (n as u32 * 7) % s.count as u32).to_le_bytes());
        }
    }
}
fn with_files_in(format: Format, cluster: u32) -> (Ram, Files) {
    let ram = fresh_with(format, cluster);
    let mut v = open(&ram, format);
    let folder = v.create(0, "Фото и й", true).unwrap();
    v.create(folder, "Внутри", true).unwrap();
    for i in 0..30 {
        put(
            &mut v,
            &format!("/Фото и й/снимок {i}.jpg"),
            &bytes(i, 3000 + 977 * i as usize),
        )
        .unwrap();
        put(
            &mut v,
            &format!("/Фото и й/Внутри/длинное имя файла номер {i}.txt"),
            &bytes(100 + i, 10 + i as usize),
        )
        .unwrap();
    }
    for i in (0..30).step_by(3) {
        remove(&mut v, &format!("/Фото и й/снимок {i}.jpg")).unwrap();
    }
    put(&mut v, "/фильм.mov", &bytes(7, 1_500_000)).unwrap();
    put(&mut v, "/пустой", &[]).unwrap();
    remove(&mut v, "/.silidisk-files-x").unwrap();
    v.close().unwrap();
    let all = files(&mut v).unwrap();
    if let Format::ExFat(_) = format {
        leave_old_links(&ram);
    }
    (Ram::of(ram.data()), all)
}

#[test]
fn what_is_written_is_there() {
    for format in ALL {
        let (ram, all) = with_files(format);
        assert_eq!(all.len(), 52, "{format:?}");
        let mut v = open(&ram, format);
        assert_eq!(files(&mut v).unwrap(), all, "{format:?}");
        assert_eq!(
            all["/фильм.mov"].1,
            <[u8; 32]>::from(Sha256::digest(bytes(7, 1_500_000)))
        );
        // Nothing of ours is left, and nothing is written by a look.
        assert!(!all.keys().any(|k| k.contains(LOG)));
        v.close().unwrap();
        assert_eq!(ram.0.lock().unwrap().log.iter().flatten().count(), 0, "{format:?}");
        let (mut made, mut changed) = (0, 0);
        v.look(0, |_, e| {
            if e.name == "фильм.mov" {
                (made, changed) = (e.created, e.modified)
            }
        })
        .unwrap();
        assert_eq!(
            (made, changed),
            (1_000_000_000_000_000_000, 1_100_000_000_000_000_000),
            "{format:?}"
        );
    }
}

#[test]
fn names_and_numbers() {
    for format in ALL {
        let (ram, _) = with_files(format);
        let mut v = open(&ram, format);
        v.create(0, "папка", true).unwrap();
        assert!(id(&mut v, LOG).is_none() && id(&mut v, "папка").is_some());
        let (photos, film) = (id(&mut v, "/Фото и й").unwrap(), id(&mut v, "/фильм.mov").unwrap());
        let inside = id(&mut v, "/Фото и й/Внутри").unwrap();
        let deep = id(&mut v, "/Фото и й/Внутри/длинное имя файла номер 1.txt").unwrap();
        assert_eq!(v.create(0, "ФИЛЬМ.mov", false).unwrap_err().kind(), Kind::Exists);
        assert_eq!(v.remove(0, "Фото и й").unwrap_err().kind(), Kind::NotEmpty);
        assert_eq!(
            v.rename(0, "фильм.mov", photos, "снимок 1.jpg", false)
                .unwrap_err()
                .kind(),
            Kind::Exists
        );
        for name in ["", ".", "a/b", &"ы".repeat(256)] {
            assert_eq!(v.create(0, name, false).unwrap_err().kind(), Kind::Invalid, "{name:?}");
            assert_eq!(
                v.rename(0, "пустой", 0, name, false).unwrap_err().kind(),
                Kind::Invalid,
                "{name:?}"
            );
        }
        // Windows does not take these, and macOS writes others in their place (seen 01.01.2027).
        let odd = [
            "q1:?x",
            "q2*\"<>|\\y",
            "q3 ",
            "q4.",
            "q5\u{7}",
            "q6\u{F8FF}z",
            "q7..",
            "q8. ",
        ];
        for name in odd {
            put(&mut v, &format!("/{name}"), name.as_bytes()).unwrap_or_else(|e| panic!("{format:?} {name:?}: {e:?}"));
            assert_eq!(v.create(0, name, false).unwrap_err().kind(), Kind::Exists, "{name:?}");
        }
        let now = files(&mut v).unwrap();
        assert!(
            odd.iter().all(|n| now[&format!("/{n}")].0 == n.len() as u64),
            "{format:?}"
        );
        v.sync().unwrap();
        let data = ram.data();
        let units = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        for name in [
            "q1\u{F022}\u{F025}",
            "q3\u{F028}",
            "q4\u{F029}",
            "q5\u{F007}",
            "q6\u{F8FF}",
            "q7.\u{F029}",
            "q8.\u{F028}",
        ] {
            place(&data, &units(name));
        }
        v.rename(0, "q3 ", 0, "q3?", false).unwrap();
        v.remove(0, "q3?").unwrap();
        odd.iter()
            .filter(|n| **n != "q3 ")
            .for_each(|n| v.remove(0, n).unwrap());
        assert!(v.rename(0, "Фото и й", inside, "сам в себя", false).is_err());
        // The number leads to the same file in its new place, and so do those inside of a folder.
        v.rename(0, "фильм.mov", photos, "ФИЛЬМ.MOV", false).unwrap();
        v.rename(0, "Фото и й", 0, "Фото", false).unwrap();
        let mut b = [0; 4];
        assert_eq!(v.read(film, 0, &mut b).unwrap(), 4);
        assert_eq!(b[..], bytes(7, 4)[..]);
        assert_eq!(v.read(deep, 0, &mut b).unwrap(), 4);
        // The Mac has slept: the volume is opened anew.
        v.close().unwrap();
        let mut v = open(&ram, format);
        assert_eq!(v.read(film, 0, &mut b).unwrap(), 4);
        v.rename(photos, "ФИЛЬМ.MOV", photos, "фильм.mov", false).unwrap();
        remove(&mut v, "/Фото/фильм.mov").unwrap();
        assert_eq!(v.read(film, 0, &mut b).unwrap_err().kind(), Kind::NotFound);
        v.close().unwrap();
    }
}

#[test]
fn a_full_disk() {
    for format in ALL {
        let (ram, all) = with_files(format);
        let mut v = open(&ram, format);
        let most = v.free().unwrap() as usize;
        let error = put(&mut v, "/много", &vec![1; most + 1]).unwrap_err();
        assert_eq!(error.kind(), Kind::NoSpace, "{format:?}");
        remove(&mut v, "/.silidisk-files-x/1").unwrap();
        remove(&mut v, "/.silidisk-files-x").unwrap();
        v.close().unwrap();
        assert_eq!(files(&mut v).unwrap(), all, "{format:?}");
        // So full that there is no place for the journal: files can be deleted all the same.
        let mut v = open(&ram, format);
        let most = v.free().unwrap() as usize;
        put(&mut v, "/много", &vec![1; most - (3 << 20)]).unwrap();
        remove(&mut v, "/.silidisk-files-x").unwrap();
        v.close().unwrap();
        let mut v = open(&ram, format);
        let left = v.free().unwrap() as usize;
        put(&mut v, "/ещё", &vec![1; left - (2 << 20) - 300_000]).unwrap();
        remove(&mut v, "/.silidisk-files-x").unwrap();
        v.close().unwrap();
        let mut v = open(&ram, format);
        remove(&mut v, "/ещё").unwrap();
        remove(&mut v, "/много").unwrap();
        v.close().unwrap();
        assert_eq!(files(&mut v).unwrap(), all, "{format:?}");
    }
}

/// Everything the app does, one after another. `each`: every step goes to the disk by itself.
fn work(v: &mut Plain<Ram>, each: bool) -> Result<(), Error> {
    let sync = |v: &mut Plain<Ram>| if each { v.sync() } else { Ok(()) };
    put(v, "/Фото и й/новый.bin", &bytes(50, 700_000))?;
    sync(v)?;
    put(v, "/Фото и й/снимок 1.jpg", &bytes(51, 90_000))?;
    sync(v)?;
    remove(v, "/Фото и й/снимок 2.jpg")?;
    sync(v)?;
    let (photos, inside) = (
        id(v, "/Фото и й").ok_or_else(|| Error::not_found("/Фото и й"))?,
        id(v, "/Фото и й/Внутри").ok_or_else(|| Error::not_found("/Фото и й/Внутри"))?,
    );
    v.rename(
        photos,
        "снимок 4.jpg",
        inside,
        "переехал и получил совсем другое длинное имя.jpg",
        false,
    )?;
    sync(v)?;
    v.sync()?;
    let new = v.create(0, "Новая папка", true)?;
    v.rename(photos, "Внутри", new, "Внутри", false)?;
    sync(v)?;
    for i in 0..12 {
        put(v, &format!("/Новая папка/мелкий файл {i}"), &bytes(60 + i, 700))?;
        sync(v)?;
    }
    v.rest()?;
    remove(v, "/фильм.mov")?;
    put(v, "/фильм.mov", &bytes(52, 400_000))?;
    remove(v, "/.silidisk-files-x")?;
    v.close()
}

/// The names `work` gives to a file, one after another.
fn places(k: &str) -> [String; 3] {
    let one = "/Фото и й/снимок 4.jpg";
    let to = "Внутри/переехал и получил совсем другое длинное имя.jpg";
    [
        k.into(),
        k.replace("/Фото и й/Внутри/", "/Новая папка/Внутри/")
            .replace(one, &format!("/Новая папка/{to}")),
        k.replace(one, &format!("/Фото и й/{to}")),
    ]
}
/// What `work` deletes.
const MAY_GO: [&str; 2] = ["/фильм.mov", "/Фото и й/снимок 2.jpg"];

/// For Windows to compare: may it be gone, where a file may be, what may be in it.
fn for_others(to: &std::path::Path, old: &Files, new: &Files) {
    let hex = |f: &(u64, [u8; 32])| f.1.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let line = |(k, is): (&String, &_)| {
        let hashes: Vec<_> = [Some(is), new.get(k)].into_iter().flatten().map(hex).collect();
        let gone = MAY_GO.contains(&k.as_str()) || k == "/в кусках";
        format!("{gone}\t{}\t{}\n", places(k).join("|"), hashes.join("|"))
    };
    std::fs::write(to, old.iter().map(line).collect::<String>()).unwrap();
}

/// What files may be found as: as they were, or as they have become.
fn judge(now: &Files, old: &Files, new: &Files, what: &str) {
    for (k, is) in old {
        let found: Vec<_> = places(k).iter().filter_map(|k| now.get(k)).collect();
        assert!(!found.is_empty() || MAY_GO.contains(&k.as_str()), "{what}: {k} is lost");
        for f in found {
            assert!(*f == *is || new.get(k) == Some(f), "{what}: {k} is not what it was");
        }
    }
    for (k, is) in now.iter().filter(|(k, _)| !k.starts_with("/.silidisk")) {
        let known = new.get(k) == Some(is)
            || old.get(k) == Some(is)
            || old.iter().any(|(o, was)| places(o).contains(k) && was == is);
        assert!(known, "{what}: {k} came from nowhere");
    }
}

/// The disk after every moment the power may go off at. Writes between two barriers may come in any order, and the last one may be torn.
fn states(format: Format, before: &[u8], log: &[Option<(u64, Vec<u8>)>], mut look: impl FnMut(usize, Vec<u8>)) {
    // A sector is written whole or not at all.
    let sector = format.sector() as usize;
    let (mut disk, mut waiting): (Vec<u8>, Vec<&(u64, Vec<u8>)>) = (before.to_vec(), vec![]);
    let make =
        |d: &mut Vec<u8>, w: &(u64, Vec<u8>), n: usize| d[w.0 as usize..w.0 as usize + n].copy_from_slice(&w.1[..n]);
    let mut n = 0;
    for entry in log.iter().chain([&None]) {
        if let Some(w) = entry {
            waiting.push(w);
            continue;
        }
        for i in 0..waiting.len() {
            n += 1;
            // In order, the last one in half; and all but this one.
            let mut d = disk.clone();
            waiting[..i].iter().for_each(|w| make(&mut d, w, w.1.len()));
            make(&mut d, waiting[i], waiting[i].1.len() / 2 / sector * sector);
            look(n, d);
            if waiting.len() > 1 {
                let mut d = disk.clone();
                waiting
                    .iter()
                    .enumerate()
                    .filter(|(k, _)| *k != i)
                    .for_each(|(_, w)| make(&mut d, w, w.1.len()));
                look(n, d);
            }
        }
        // And twice any of them.
        for turn in 0..2 * usize::from(waiting.len() > 2) {
            let dice = bytes((n * 2 + turn) as u64, waiting.len());
            let mut d = disk.clone();
            waiting
                .iter()
                .zip(dice)
                .filter(|(_, x)| x % 2 == 0)
                .for_each(|(w, _)| make(&mut d, w, w.1.len()));
            look(n, d);
        }
        waiting.drain(..).for_each(|w| make(&mut disk, w, w.1.len()));
    }
}

fn cuts(format: Format) {
    [false, true]
        .into_iter()
        .for_each(|each| cuts_in(format, 4096, each, 0));
}
/// `more`: so many names more lie in the root before, and ours comes to another place of a sector.
fn cuts_in(format: Format, cluster: u32, each: bool, more: usize) {
    let (ram, mut old) = with_files_in(format, cluster);
    if more > 0 {
        // Past our own way, and first the holes our names have left: ours has to come to the end of the root.
        let mut other = fs_exfat::write::WriteVolume::mount(ram.clone()).unwrap();
        for i in 0..2 {
            other.create(&format!("имя на две записи {i}")).unwrap();
        }
        for i in 0..more {
            other.create(&format!("x{i}")).unwrap();
        }
        other.unmount().unwrap();
        old = files(&mut open(&ram, format)).unwrap();
        ram.0.lock().unwrap().log.clear();
    }
    let before = ram.data();
    let mut v = open(&ram, format);
    work(&mut v, each).unwrap();
    let new = files(&mut v).unwrap();
    let log = std::mem::take(&mut ram.0.lock().unwrap().log);
    if std::env::var("SHOW").is_ok() {
        log.iter().take(24).for_each(|w| {
            println!(
                "{format:?} {}",
                w.as_ref()
                    .map_or("--".into(), |w| format!("{}..{}", w.0, w.0 + w.1.len() as u64))
            )
        });
    }
    let (mut count, mut refused, mut healed, mut foreign, mut torn) = (0, 0, 0, 0, 0);
    states(format, &before, &log, |n, d| {
        count += 1;
        // For us: it is put right, can be worked with, and nothing is lost.
        let what = format!("{format:?}, write {n}");
        let ram = Ram::of(d.clone());
        match Plain::open(ram.clone(), format.size(), format.sector(), true, number(&ram)) {
            Ok((mut v, None)) => {
                healed += 1;
                judge(&files(&mut v).unwrap(), &old, &new, &what);
                // For macOS and Windows to look at: `DUMP` is a folder. As the disk was left, and as we have put it in order.
                if let Some(to) = std::env::var_os("DUMP").filter(|_| n % 5 == 0) {
                    v.close().unwrap();
                    let kind = format!("{format:?}-{cluster}-{each}-{more}").replace(['(', ')'], "");
                    let to = std::path::Path::new(&to);
                    std::fs::write(to.join(format!("{kind}-{count}.img")), ram.data()).unwrap();
                    std::fs::write(to.join(format!("{kind}-{count}-raw.img")), &d).unwrap();
                    for_others(&to.join(format!("{kind}.txt")), &old, &new);
                }
                if n % 7 == 0 || more > 0 {
                    put(&mut v, "/после", &bytes(9, 50_000)).unwrap_or_else(|e| panic!("{what}: {e:?}"));
                    v.close().unwrap();
                    let after = files(&mut open(&ram, format)).unwrap();
                    assert_eq!(
                        after["/после"].1,
                        <[u8; 32]>::from(Sha256::digest(bytes(9, 50_000))),
                        "{what}"
                    );
                }
            }
            Ok((_, why)) => {
                refused += 1;
                println!("{what}: {why:?}");
            }
            Err(e) => {
                refused += 1;
                println!("{what}: {e:?}");
            }
        }
        // For whoever does not know the journal: files that were there can be read.
        if n % 3 == 0 {
            foreign += 1;
            let other = Ram::of(d);
            // A name in two sectors, one of them written: `chkdsk` is for that, and only the journal knows better.
            match Plain::open(other.clone(), format.size(), format.sector(), false, number(&other))
                .and_then(|(mut v, _)| files(&mut v))
            {
                Ok(now) => judge(&now, &old, &new, &format!("{what}, without the journal")),
                Err(_) => torn += 1,
            }
        }
    });
    println!("{format:?} {each} {more}: states {count}, put right {healed}, refused {refused}; without the journal {foreign}, torn names {torn}");
    assert!(count > 40 && torn * 5 < foreign, "{count} {torn} {foreign}");
    assert_eq!(refused, 0, "{format:?}");
}
/// The name of our journal in every place of a sector: only it is made and deleted without a journal.
#[test]
fn power_cuts_and_the_place_of_our_name() {
    std::thread::scope(|s| {
        (1..7).for_each(|more| drop(s.spawn(move || cuts_in(Format::ExFat(512), 4096, false, more))));
    });
}
/// On FAT a half of our name would be a file called SILIDI~1.
#[test]
fn power_cuts_and_half_of_our_name_on_fat() {
    // On FAT32 here every sector of the root is a cluster, and the two halves are two writes.
    std::thread::scope(|s| {
        for format in [Format::Fat16, Format::Fat32] {
            (0..32).for_each(|more| drop(s.spawn(move || half_of_our_name_on_fat(format, more))));
        }
    });
}
fn half_of_our_name_on_fat(format: Format, more: usize) {
    let (ram, _) = with_files(format);
    (0..4 + more / 2).for_each(|i| elsewhere(&ram, format, &format!("X{i}"), &[1; 600], &[]));
    // At the end of the root, and where another long name has been.
    if more % 2 == 0 {
        let hole = "дырка ровно под наше имя".to_string();
        elsewhere(&ram, format, &hole, &[], &[]);
        elsewhere(&ram, format, "Y0", &[], &[]);
        elsewhere(&ram, format, "Y1", &[], &[hole]);
    }
    let before = ram.data();
    ram.0.lock().unwrap().log.clear();
    let mut v = open(&ram, format);
    v.remove(0, "X0").unwrap();
    v.close().unwrap();
    let log = std::mem::take(&mut ram.0.lock().unwrap().log);
    states(format, &before, &log, |n, d| {
        let mut shown = vec![];
        open(&Ram::of(d), format).look(0, |_, e| shown.push(e.name)).unwrap();
        assert!(
            !shown.iter().any(|n| n.starts_with("SILIDI")),
            "{more}, write {n}: {shown:?}"
        );
    });
}
/// So small that the root itself grows: half way its chain leads to nothing, and our journal is in it.
#[test]
fn power_cuts_when_the_root_grows() {
    std::thread::scope(|s| {
        (0..7).for_each(|more| drop(s.spawn(move || cuts_in(Format::ExFat(512), 512, false, more))));
    });
}
#[test]
fn power_cuts_exfat() {
    cuts(Format::ExFat(512));
}
#[test]
fn power_cuts_exfat_4096() {
    cuts(Format::ExFat(4096));
}
#[test]
fn power_cuts_fat16() {
    cuts(Format::Fat16);
}
#[test]
fn power_cuts_fat32() {
    cuts(Format::Fat32);
}

fn mark_open(d: &mut [u8], format: Format) {
    let (byte, mask) = match format {
        Format::ExFat(_) => (106, 2),
        Format::Fat16 => (37, 1),
        Format::Fat32 => (65, 1),
    };
    d[byte] |= mask;
}
fn place(d: &[u8], what: &[u8]) -> usize {
    d.windows(what.len()).position(|w| w == what).expect("it is there")
}
fn why_only_read(ram: &Ram, format: Format) -> Option<OnlyRead> {
    Plain::open(ram.clone(), format.size(), format.sector(), true, number(ram))
        .unwrap()
        .1
}

/// Somebody has pulled the disk out: if all of it is whole, it is written to, and the mark goes. If a cluster has two files, or is
/// told to be free, it is only read, and nothing is written.
#[test]
fn a_volume_that_was_not_closed() {
    for format in ALL {
        let (ram, all) = with_files(format);
        let mut whole = ram.data();
        mark_open(&mut whole, format);
        let other = Ram::of(whole.clone());
        let mut v = open(&other, format);
        v.rest().unwrap();
        assert_eq!(files(&mut v).unwrap(), all, "{format:?}");
        drop(v);
        assert_eq!(other.data(), ram.data(), "{format:?}: only the mark is taken off");
        // «снимок 1.jpg» begins where the film does.
        let name: Vec<u8> = "фильм.mov".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let small: Vec<u8> = "пустой".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut two = whole.clone();
        if let Format::ExFat(_) = format {
            let (film, empty) = (place(&two, &name) - 2 - 32, place(&two, &small) - 2 - 32);
            two.copy_within(film + 20..film + 24, empty + 20);
            (two[empty + 1], two[empty + 8], two[empty + 24]) = (3, 1, 1);
            let set = empty - 32;
            let sum = (0..96)
                .filter(|i| ![2, 3].contains(i))
                .fold(0u16, |s, i| s.rotate_right(1).wrapping_add(two[set + i].into()));
            two[set + 2..set + 4].copy_from_slice(&sum.to_le_bytes());
        } else {
            // The short entry follows the long name; only the first letters of it lie together.
            let (film, empty) = (place(&two, &name[..10]) - 1 + 32, place(&two, &small[..10]) - 1 + 32);
            two.copy_within(film + 26..film + 28, empty + 26);
            two[empty + 28] = 1;
        }
        let other = Ram::of(two);
        assert!(
            matches!(why_only_read(&other, format), Some(OnlyRead::NotClosed)),
            "{format:?}: a cluster of two files"
        );
        let (mut v, _) = Plain::open(other.clone(), format.size(), format.sector(), true, number(&other)).unwrap();
        assert_eq!(v.create(0, "нельзя", false).unwrap_err().kind(), Kind::Refused);
        assert_eq!(v.remove(0, "пустой").unwrap_err().kind(), Kind::Refused);
        v.close().unwrap();
        assert_eq!(other.0.lock().unwrap().log.iter().flatten().count(), 0, "{format:?}");
    }
}

/// The volume was closed, and another computer has worked with it and was cut off: what we have written down before is not made again.
#[test]
fn what_others_have_written_stays() {
    for format in ALL {
        let (ram, _) = with_files(format);
        let mut v = open(&ram, format);
        put(&mut v, "/первый", &bytes(70, 90_000)).unwrap();
        v.rest().unwrap();
        remove(&mut v, "/первый").unwrap();
        v.rest().unwrap();
        drop(v);
        let (path, data) = ("Фото и й/чужой", bytes(71, 90_000));
        if let Format::ExFat(_) = format {
            let mut other = fs_exfat::write::WriteVolume::mount(ram.clone()).unwrap();
            other.write_file(path, &data).unwrap();
            other.flush().unwrap();
            std::mem::forget(other);
        } else {
            let mut other = fs_fat32::write::WriteVolume::mount(ram.clone()).unwrap();
            let f = other.create_file(path).unwrap();
            other.write(&f, 0, &data).unwrap();
            other.flush().unwrap();
            std::mem::forget(other);
        }
        let mut v = open(&ram, format);
        put(&mut v, "/ещё", &bytes(72, 3_000_000)).unwrap();
        v.close().unwrap();
        let now = files(&mut open(&ram, format)).unwrap();
        assert_eq!(
            now["/Фото и й/чужой"].1,
            <[u8; 32]>::from(Sha256::digest(&data)),
            "{format:?}"
        );
    }
}

/// A part of a file is written over: with the journal it is all there or not at all.
#[test]
fn power_cuts_in_a_file_changed_in_place() {
    std::thread::scope(|s| {
        ALL.iter()
            .for_each(|f| drop(s.spawn(|| power_cuts_in_a_file_changed_in_place_in(*f, 4096))));
        // One cluster is as long as what goes past the queue.
        s.spawn(|| power_cuts_in_a_file_changed_in_place_in(Format::ExFat(512), 128 << 10));
    });
}
fn power_cuts_in_a_file_changed_in_place_in(format: Format, cluster: u32) {
    {
        let (ram, old) = with_files_in(format, cluster);
        let mut v = open(&ram, format);
        v.create(0, "начало", false).unwrap();
        v.sync().unwrap();
        let before = ram.data();
        ram.0.lock().unwrap().log.clear();
        let film = id(&mut v, "/фильм.mov").unwrap();
        v.write(film, 0, &bytes(74, 200_000)).unwrap();
        v.sync().unwrap();
        let new = files(&mut v).unwrap();
        let log = std::mem::take(&mut ram.0.lock().unwrap().log);
        let mut seen = HashSet::new();
        states(format, &before, &log, |n, d| {
            let ram = Ram::of(d);
            let now = files(&mut open(&ram, format)).unwrap()["/фильм.mov"];
            assert!(
                now == old["/фильм.mov"] || now == new["/фильм.mov"],
                "{format:?}, write {n}"
            );
            seen.insert(now);
        });
        assert_eq!(seen.len(), 2, "{format:?}");
    }
}

/// The engine itself writes a file, after it has deleted others.
fn elsewhere(ram: &Ram, format: Format, name: &str, data: &[u8], gone: &[String]) {
    if let Format::ExFat(_) = format {
        let mut other = fs_exfat::write::WriteVolume::mount(ram.clone()).unwrap();
        gone.iter().for_each(|n| other.unlink(n).unwrap());
        other.write_file(name, data).unwrap();
        other.unmount().unwrap();
    } else {
        let mut other = fs_fat32::write::WriteVolume::mount(ram.clone()).unwrap();
        gone.iter().for_each(|n| other.unlink(n).unwrap());
        let f = other.create_file(name).unwrap();
        other.write(&f, 0, data).unwrap();
        other.unmount().unwrap();
    }
}

/// No room for the journal: only the order of the steps is left, and a file in many pieces is deleted.
#[test]
fn power_cuts_on_a_full_disk() {
    std::thread::scope(|s| {
        ALL.iter()
            .for_each(|f| drop(s.spawn(|| power_cuts_on_a_full_disk_in(*f, 4096, false))));
        // So many clusters that the film is given back in parts.
        s.spawn(|| power_cuts_on_a_full_disk_in(Format::ExFat(512), 512, false));
        // And with room enough, but only in pieces: the journal itself lies so.
        ALL.iter()
            .for_each(|f| drop(s.spawn(|| power_cuts_on_a_full_disk_in(*f, 4096, true))));
    });
}
fn power_cuts_on_a_full_disk_in(format: Format, cluster: u32, has_room: bool) {
    {
        let (ram, _) = with_files_in(format, cluster);
        let mut v = open(&ram, format);
        // A film in many pieces: every other small file goes, and it takes their places.
        let most = v.free().unwrap() as usize - (3 << 20);
        let count = most / 2 / 65536;
        let folder = v.create(0, "мелкие", true).unwrap();
        for i in 0..count {
            let f = v.create(folder, &i.to_string(), false).unwrap();
            v.write(f, 0, &bytes(i as u64, 65536)).unwrap();
        }
        v.close().unwrap();
        let long = if has_room { 1 << 20 } else { count / 2 * 65536 };
        // Past our own way: with it there is a journal, and when it goes, there is room for it again.
        let rest = open(&ram, format).free().unwrap() as usize - if has_room { 0 } else { 1 << 20 };
        elsewhere(&ram, format, "большой", &vec![5; rest], &[]);
        let gone: Vec<_> = (0..count).step_by(2).map(|i| format!("мелкие/{i}")).collect();
        elsewhere(&ram, format, "в кусках", &vec![6; long], &gone);
        if let Format::ExFat(_) = format {
            leave_old_links(&ram);
        }
        let mut v = open(&ram, format);
        let (before, old, left) = (ram.data(), files(&mut v).unwrap(), v.free().unwrap());
        assert!(
            if has_room { left > 3 << 20 } else { left < 2 << 20 },
            "{format:?}: {left}"
        );
        drop(v);
        ram.0.lock().unwrap().log.clear();
        let mut v = open(&ram, format);
        remove(&mut v, "/в кусках").unwrap();
        // Now there is room for the journal, and for this file only where that one was.
        let new_long = if has_room { long } else { long - (2 << 20) };
        put(&mut v, "/новый", &vec![7; new_long]).unwrap();
        remove(&mut v, "/.silidisk-files-x").unwrap();
        v.close().unwrap();
        let mut new = files(&mut v).unwrap();
        let last = new.remove("/новый").unwrap();
        let log = std::mem::take(&mut ram.0.lock().unwrap().log);
        let mut count = 0;
        states(format, &before, &log, |n, d| {
            count += 1;
            // To take a protection out of the code, every third one is enough.
            if std::env::var("QUICK").is_ok() && n % 3 != 0 {
                return;
            }
            let ram = Ram::of(d.clone());
            let now = files(&mut open(&ram, format)).unwrap_or_else(|e| panic!("{format:?}, write {n}: {e:?}"));
            if let Some(to) = std::env::var_os("DUMP").filter(|_| n % 7 == 0) {
                let kind = format!("{format:?}-full{cluster}-{has_room}").replace(['(', ')'], "");
                let to = std::path::Path::new(&to);
                std::fs::write(to.join(format!("{kind}-{count}.img")), ram.data()).unwrap();
                std::fs::write(to.join(format!("{kind}-{count}-raw.img")), &d).unwrap();
                for_others(&to.join(format!("{kind}.txt")), &old, &new);
            }
            for (k, is) in &new {
                assert!(now.get(k) == Some(is), "{format:?}, write {n}: {k}");
            }
            let known =
                |k: &String, is| old.get(k) == Some(is) || k.starts_with("/.silidisk") || k == "/новый" && *is == last;
            for (k, is) in &now {
                assert!(known(k, is), "{format:?}, write {n}: {k}");
            }
        });
        assert!(count > 5, "{format:?}: {count}");
    }
}

#[test]
fn a_folder_has_no_place_for_more() {
    let (ram, _) = with_files(Format::Fat16);
    let mut v = open(&ram, Format::Fat16);
    let refused = (0..300).find_map(|i| {
        v.create(
            0,
            &format!("очень длинное имя файла, который не поместится, {i}"),
            false,
        )
        .err()
    });
    assert_eq!(refused.map(|e| e.kind()), Some(Kind::Range));
    // And the work goes on in another one.
    let photos = id(&mut v, "/Фото и й").unwrap();
    v.create(photos, "новый", false).unwrap();
    v.close().unwrap();
}

/// No room for the journal, and the only place for a new file is that of the one deleted right before it.
#[test]
fn power_cuts_in_the_place_of_a_deleted_file() {
    std::thread::scope(|s| {
        ALL.iter()
            .for_each(|f| drop(s.spawn(|| power_cuts_in_the_place_of_a_deleted_file_in(*f))))
    });
}
fn power_cuts_in_the_place_of_a_deleted_file_in(format: Format) {
    let (ram, _) = with_files(format);
    let mut v = open(&ram, format);
    put(&mut v, "/старый", &bytes(8, 600_000)).unwrap();
    remove(&mut v, "/.silidisk-files-x").unwrap();
    v.close().unwrap();
    // Past our own way: with it the journal would be there already.
    let rest = vec![5; open(&ram, format).free().unwrap() as usize - 300_000];
    elsewhere(&ram, format, "большой", &rest, &[]);
    let mut v = open(&ram, format);
    let (before, old) = (ram.data(), files(&mut v).unwrap());
    ram.0.lock().unwrap().log.clear();
    remove(&mut v, "/старый").unwrap();
    let new = v.create(0, "новый", false).unwrap();
    v.write(new, 0, &bytes(9, 600_000)).unwrap();
    v.close().unwrap();
    assert_eq!(files(&mut v).unwrap()["/новый"].0, 600_000);
    let log = std::mem::take(&mut ram.0.lock().unwrap().log);
    states(format, &before, &log, |n, d| {
        let now = files(&mut open(&Ram::of(d), format)).unwrap_or_else(|e| panic!("{format:?}, write {n}: {e:?}"));
        for (k, is) in &old {
            let gone = k == "/старый" && !now.contains_key(k);
            assert!(gone || now.get(k) == Some(is), "{format:?}, write {n}: {k}");
        }
    });
}

/// What was replaced cannot be deleted: a part of it is free by the map. Nobody hears of it, and the next ones are replaced too.
#[test]
fn the_replaced_one_stays() {
    let format = Format::ExFat(512);
    let (ram, _) = with_files(format);
    let mut d = ram.data();
    let s = ntfs_layer::plain::shape::Shape::read(&d[..512], format.size()).unwrap();
    let root = s.place(s.root) as usize;
    let number = |d: &[u8], at: usize| u32::from_le_bytes(d[at + 20..at + 24].try_into().unwrap());
    let map = (root..).step_by(32).find(|&i| d[i] == 0x81).unwrap();
    let name: Vec<u8> = "фильм.mov".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let film = number(&d, place(&d, &name) - 2 - 32) + 1;
    let byte = s.place(number(&d, map).into()) as usize + (film as usize - 2) / 8;
    d[byte] &= !(1 << ((film - 2) % 8));
    let mut v = open(&Ram::of(d), format);
    for name in ["/фильм.mov", "/пустой", "/Фото и й/снимок 1.jpg"] {
        put(&mut v, name, b"new").unwrap_or_else(|e| panic!("{name}: {e:?}"));
    }
    let now = files(&mut v).unwrap();
    assert!(["/фильм.mov", "/пустой", "/Фото и й/снимок 1.jpg"]
        .iter()
        .all(|n| now[*n].0 == 3));
    assert!(
        now.keys().any(|k| k.starts_with("/.silidisk-files-x/0")),
        "the damaged one was deleted after all"
    );
    v.close().unwrap();
}

/// No place for another name in the root, and our journal is one: files are deleted all the same.
#[test]
fn a_full_root() {
    let (ram, _) = with_files(Format::Fat16);
    let mut other = fs_fat32::write::WriteVolume::mount(ram.clone()).unwrap();
    while other
        .create_file(&format!("X{}", other.read_dir("").unwrap().len()))
        .is_ok()
    {}
    other.unmount().unwrap();
    let mut v = open(&ram, Format::Fat16);
    v.remove(0, "пустой").unwrap();
    v.close().unwrap();
}

/// Linux leaves a space at the end of a name on exFAT. Such a file is renamed and removed like any other.
#[test]
fn names_another_system_left() {
    let format = Format::ExFat(512);
    let (ram, _) = with_files(format);
    let mut v = open(&ram, format);
    v.create(0, "один ", false).unwrap();
    v.create(0, "два ", false).unwrap();
    v.close().unwrap();
    drop(v);
    let mut other = fs_exfat::write::WriteVolume::mount(ram.clone()).unwrap();
    for name in ["один", "два"] {
        other.rename(&format!("{name}\u{F028}"), &format!("{name} ")).unwrap();
    }
    other.unmount().unwrap();
    let mut v = open(&ram, format);
    v.rename(0, "один ", 0, "раз", false).unwrap();
    v.remove(0, "два ").unwrap();
    let now = files(&mut v).unwrap();
    assert!(now.contains_key("/раз") && !now.keys().any(|k| k.ends_with(' ')));
    v.close().unwrap();
    drop(v);
    // Replaced, it is one file and not two by one name.
    elsewhere(&ram, format, "три ", b"old", &[]);
    let mut v = open(&ram, format);
    assert_eq!(v.create(0, "три ", false).unwrap_err().kind(), Kind::Exists);
    put(&mut v, "/три ", b"new one").unwrap();
    let mut all = vec![];
    v.look(0, |_, e| all.push((e.name, e.size))).unwrap();
    assert_eq!(
        all.iter().filter(|a| a.0.starts_with("три")).collect::<Vec<_>>(),
        [&("три ".into(), 7)]
    );
    v.close().unwrap();
}

/// Linux makes two names in different letters on FAT. What is asked for the second does not happen to the first.
#[test]
fn two_names_in_different_letters() {
    let (ram, _) = with_files(Format::Fat16);
    elsewhere(&ram, Format::Fat16, "Файл.txt", b"first", &[]);
    elsewhere(&ram, Format::Fat16, "фхйл.txt", b"second", &[]);
    let mut d = ram.data();
    let units = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
    let at = place(&d, &units("фхйл."));
    d[at + 2..at + 4].copy_from_slice(&units("а"));
    let ram = Ram::of(d);
    let mut v = open(&ram, Format::Fat16);
    v.create(0, "x", false).unwrap();
    let before = files(&mut v).unwrap();
    assert!(before.contains_key("/Файл.txt") && before.contains_key("/файл.txt"));
    v.look(0, |_, _| ()).unwrap();
    assert!(v.remove(0, "файл.txt").is_err());
    v.look(0, |_, _| ()).unwrap();
    assert!(v.rename(0, "файл.txt", 0, "y", false).is_err());
    assert!(files(&mut v).unwrap() == before);
    v.close().unwrap();
}

/// A name with a slash in it, which only damage makes: it does not lead to a file of the same name in a folder.
#[test]
fn a_name_with_a_slash() {
    for format in [Format::Fat16, Format::ExFat(512)] {
        let (ram, _) = with_files(format);
        let mut v = open(&ram, format);
        let folder = v.create(0, "ab", true).unwrap();
        v.create(folder, "cd", false).unwrap();
        let inside = v.create(folder, "cd2 й", false).unwrap();
        v.write(inside, 0, b"precious").unwrap();
        v.create(0, "ab.cd2 й", false).unwrap();
        v.close().unwrap();
        drop(v);
        let mut d = ram.data();
        let units = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        let at = place(&d, &units("ab.c"));
        d[at + 4] = b'/';
        if let Format::ExFat(_) = format {
            // The set of entries with its sum.
            let set = at - 2 - 64;
            let sum = fs_exfat::primitives::entry_set_checksum(&d[set..set + 96]).to_le_bytes();
            d[set + 2..set + 4].copy_from_slice(&sum);
        }
        let (mut v, _) = match Plain::open(Ram::of(d), format.size(), format.sector(), true, 1) {
            Ok(v) => v,
            Err(_) if format != Format::Fat16 => continue,
            Err(e) => panic!("{e:?}"),
        };
        let mut odd = None;
        let _ = v.look(0, |id, e| odd = odd.or((e.name == "ab/cd2 й").then_some(id)));
        let mut b = [0; 8];
        assert!(
            odd.is_none_or(|id| v.read(id, 0, &mut b).is_err()),
            "{format:?}: another file is read"
        );
        assert!(
            v.remove(0, "ab/cd2 й").is_err() && v.rename(0, "ab/cd2 й", 0, "x", false).is_err(),
            "{format:?}"
        );
        let inside = id(&mut v, "/ab/cd2 й").unwrap();
        assert_eq!(v.read(inside, 0, &mut b).unwrap(), 8, "{format:?}");
    }
}

/// A half of our name behind the end of the root, and another program has marked the volume as closed.
#[test]
fn half_of_our_name_on_a_closed_volume() {
    let format = Format::ExFat(512);
    let (ram, _) = with_files(format);
    // The holes in the root are taken: a new name has to come to its end.
    (0..3).for_each(|i| elsewhere(&ram, format, &format!("имя на две записи {i}"), &[], &[]));
    let mut d = ram.data();
    let s = ntfs_layer::plain::shape::Shape::read(&d[..512], format.size()).unwrap();
    let root = s.place(s.root) as usize;
    let end = (root..).step_by(32).find(|&i| d[i] == 0).unwrap();
    let at = (end / 512 + 1) * 512;
    d[at] = 0xC1;
    let name: Vec<u8> = ".silidisk-files-journal"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    d[at + 2..at + 32].copy_from_slice(&name[..30]);
    let mut v = open(&Ram::of(d), format);
    let photos = id(&mut v, "/Фото и й").unwrap();
    v.remove(photos, "снимок 1.jpg").unwrap();
    v.close().unwrap();
}

/// A file whose chain leads past the end of the disk can be deleted, and so can those after it be replaced.
#[test]
fn a_file_with_a_damaged_chain() {
    for format in [Format::Fat16, Format::Fat32] {
        let (ram, _) = with_files(format);
        let data = ram.data();
        let boot = ntfs_layer::plain::shape::Shape::read(&data[..512], format.size()).unwrap();
        let first = |name: &[u8]| {
            let film = place(
                &data,
                &"фильм.mov"
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes)
                    .collect::<Vec<u8>>()[..10],
            ) - 1
                + 32;
            let _ = name;
            u64::from(u16::from_le_bytes([data[film + 26], data[film + 27]]))
        };
        let at = (boot.fat + (first(b"") + 1) * boot.width()) as usize;
        let mut d = data.clone();
        for copy in 0..boot.fats {
            let at = at + (copy * boot.fat_length) as usize;
            d[at..at + 2].copy_from_slice(&0xFFF0u16.to_le_bytes());
            if format == Format::Fat32 {
                d[at + 2..at + 4].copy_from_slice(&0x0FFFu16.to_le_bytes());
            }
        }
        let ram = Ram::of(d);
        let mut v = open(&ram, format);
        put(&mut v, "/фильм.mov", b"new").unwrap();
        put(&mut v, "/пустой", b"new too").unwrap();
        v.close().unwrap();
        let now = files(&mut v).unwrap();
        assert_eq!((now["/фильм.mov"].0, now["/пустой"].0), (3, 7), "{format:?}");
    }
}

/// The map of an exFAT volume lies in two pieces, and the volume was not closed.
#[test]
fn a_map_in_two_pieces() {
    let format = Format::ExFat(512);
    let ram = fresh_with(format, 512);
    let mut d = ram.data();
    let s = ntfs_layer::plain::shape::Shape::read(&d[..512], format.size()).unwrap();
    let root = s.place(s.root) as usize;
    let entry = (root..).step_by(32).find(|&i| d[i] == 0x81).unwrap();
    let first = u32::from_le_bytes(d[entry + 20..entry + 24].try_into().unwrap());
    let link = |n: u32| s.fat as usize + n as usize * 4;
    let second = u32::from_le_bytes(d[link(first)..link(first) + 4].try_into().unwrap());
    // The second cluster of it moves to a free place far away.
    let (far, next) = (2000u32, d[link(second)..link(second) + 4].to_vec());
    let (from, to) = (s.place(second.into()) as usize, s.place(far.into()) as usize);
    d.copy_within(from..from + 512, to);
    d[link(first)..link(first) + 4].copy_from_slice(&far.to_le_bytes());
    d[link(far)..link(far) + 4].copy_from_slice(&next);
    let bit = |d: &mut Vec<u8>, n: u32, on: bool| {
        let at = s.place(first.into()) as usize + ((n - 2) / 8) as usize;
        d[at] = if on {
            d[at] | 1 << ((n - 2) % 8)
        } else {
            d[at] & !(1 << ((n - 2) % 8))
        };
    };
    bit(&mut d, far, true);
    bit(&mut d, second, false);
    mark_open(&mut d, format);
    let ram = Ram::of(d);
    assert!(why_only_read(&ram, format).is_none());
    let mut v = open(&ram, format);
    put(&mut v, "/первый", &bytes(1, 3_000_000)).unwrap();
    v.close().unwrap();
    assert_eq!(files(&mut open(&ram, format)).unwrap()["/первый"].0, 3_000_000);
}

#[test]
fn small_things() {
    for format in ALL {
        let (ram, _) = with_files(format);
        let mut v = open(&ram, format);
        // An old number leads nowhere.
        let f = v.create(0, "один", false).unwrap();
        v.remove(0, "один").unwrap();
        let other = v.create(0, "другой", false).unwrap();
        v.write(other, 0, b"12345").unwrap();
        assert_ne!(f, other);
        assert_eq!(v.read(f, 0, &mut [0; 4]).unwrap_err().kind(), Kind::NotFound);
        // The first half of it is done, and the second one cannot be: nothing of it stays.
        let folder = v.create(0, "А", true).unwrap();
        let inside = v.create(folder, "x", false).unwrap();
        v.write(inside, 0, b"12").unwrap();
        assert!(v.rename(0, "А", folder, "x", true).is_err());
        assert_eq!(files(&mut v).unwrap()["/А/x"].0, 2, "{format:?}");
        v.create(folder, "y", false).unwrap();
        v.sync().unwrap();
        // What is known of a folder that has been listed is not of the time before a change.
        v.look(0, |_, _| ()).unwrap();
        let y = v.create(0, "длина", false).unwrap();
        v.look(0, |_, _| ()).unwrap();
        v.write(y, 0, b"12345").unwrap();
        let mut b = [0; 9];
        assert_eq!(
            (v.read(y, 0, &mut b).unwrap(), &b[..5]),
            (5, &b"12345"[..]),
            "{format:?}"
        );
        // Names that only some programs take for one.
        for name in ["Strasse.txt", "Straße.txt", "Οδός", "ΟΔΌΣ 2"] {
            put(&mut v, &format!("/{name}"), name.as_bytes()).unwrap_or_else(|e| panic!("{format:?} {name}: {e:?}"));
        }
        let now = files(&mut v).unwrap();
        assert!(
            now.contains_key("/Straße.txt") && now.contains_key("/Strasse.txt"),
            "{format:?}"
        );
        // A new folder is of this very minute.
        v.create(0, "папка", true).unwrap();
        let (mut made, time) = (
            0,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64,
        );
        v.look(0, |_, e| {
            made = if e.name == "папка" {
                e.created / 1_000_000_000
            } else {
                made
            }
        })
        .unwrap();
        assert!((time - made).abs() < 60, "{format:?}: {made} {time}");
        v.close().unwrap();
        drop(v);
        // A journal of another length, from another version of the app.
        if let Format::ExFat(_) = format {
            let mut other = fs_exfat::write::WriteVolume::mount(ram.clone()).unwrap();
            other.write_file(LOG, &[1; 1000]).unwrap();
            other.unmount().unwrap();
        } else {
            let mut other = fs_fat32::write::WriteVolume::mount(ram.clone()).unwrap();
            let f = other.create_file(LOG).unwrap();
            other.write(&f, 0, &[1; 1000]).unwrap();
            other.unmount().unwrap();
        }
        let mut v = open(&ram, format);
        put(&mut v, "/после", b"1").unwrap_or_else(|e| panic!("{format:?}: {e:?}"));
        v.close().unwrap();
        // The disk has told of its own errors.
        let mut d = ram.data();
        let (byte, mask) = if let Format::ExFat(_) = format {
            (106, 4)
        } else {
            (if format == Format::Fat16 { 37 } else { 65 }, 2)
        };
        d[byte] |= mask;
        assert!(
            matches!(why_only_read(&Ram::of(d), format), Some(OnlyRead::Damaged)),
            "{format:?}"
        );
    }
}

/// The drive has failed once and lost what it had not written yet. After that nothing may be called done.
#[test]
fn a_barrier_fails() {
    std::thread::scope(|s| ALL.iter().for_each(|f| drop(s.spawn(|| a_barrier_fails_in(*f)))));
}
fn a_barrier_fails_in(format: Format) {
    {
        for bad in 0..9 {
            let (ram, old) = with_files(format);
            let mut v = open(&ram, format);
            put(&mut v, "/начало", b"1").unwrap();
            v.sync().unwrap();
            ram.0.lock().unwrap().bad_barrier = Some(bad);
            let new = bytes(73, 3_000_000);
            let done = put(&mut v, "/фильм.mov", &new).and_then(|()| v.sync());
            let rest = v.rest();
            drop(v);
            ram.0.lock().unwrap().bad_barrier = None;
            let what = format!("{format:?}, barrier {bad}: {done:?} {rest:?}");
            let now = files(&mut open(&ram, format)).unwrap_or_else(|e| panic!("{what}: {e:?}"));
            let sums = [old["/фильм.mov"].1, Sha256::digest(&new).into()];
            assert!(
                sums.contains(&now["/фильм.mov"].1),
                "{what}: the film is neither the old one nor the new one"
            );
            assert!(
                done.is_err() || rest.is_err() || now["/фильм.mov"].1 == sums[1],
                "{what}: it was called done"
            );
        }
    }
}

/// What BitLocker keeps for itself is in use in every volume locked by Windows. If it is not, the next file would lie over it.
#[test]
fn what_belongs_to_bitlocker() {
    for format in ALL {
        let (ram, _) = with_files(format);
        let free = (format.size() - (3 << 20)) / 4096 * 4096;
        let other = Ram(ram.0.clone(), vec![(free, free + 65536)]);
        assert!(
            matches!(why_only_read(&other, format), Some(OnlyRead::Damaged)),
            "{format:?}"
        );
        // The film is in use: with its place for that of BitLocker everything goes on, and nothing is written there.
        let film = place(&ram.data(), &bytes(7, 106_496)[102_400..]) as u64;
        let other = Ram(ram.0.clone(), vec![(film, film + 65536)]);
        ram.0.lock().unwrap().own = vec![(film, film + 65536)];
        let mut v = open(&other, format);
        put(&mut v, "/ещё один", &bytes(3, 2_000_000)).unwrap();
        v.close().unwrap();
    }
}

/// Damaged volumes: nothing stops the program, nothing hangs, and what is told to be whole can be worked with. `SEEDS`: how many.
#[test]
fn damaged_volumes() {
    let seeds: u64 = std::env::var("SEEDS").ok().and_then(|n| n.parse().ok()).unwrap_or(60);
    let formats: Vec<(Format, Vec<u8>, Files)> = ALL
        .iter()
        .map(|&f| {
            let (ram, all) = with_files(f);
            (f, ram.data(), all)
        })
        .collect();
    let next = std::sync::atomic::AtomicU64::new(0);
    let counts = Mutex::new((0, 0, 0, 0));
    std::thread::scope(|s| {
        for _ in 0..6 {
            s.spawn(|| loop {
                let seed = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if seed >= seeds {
                    return;
                }
                let (format, data, old) = &formats[(seed % 4) as usize];
                let (mut d, mut random) = (data.clone(), bytes(seed + 1000, 4096).into_iter());
                let mut any =
                    |below: usize| (0..4).fold(0usize, |n, _| n << 8 | random.next().unwrap() as usize) % below;
                // Most of what matters lies at the beginning: the first sector, the table, the root.
                for _ in 0..1 + any(6) {
                    let at = if any(3) == 0 { any(d.len()) } else { any(900 << 10) };
                    match any(4) {
                        0 => d[at] ^= 1 << any(8),
                        1 => d[at..at + 4].fill(0xFF),
                        2 => d[at / 512 * 512..at / 512 * 512 + 512].fill(0),
                        _ => d[at..at + 2].copy_from_slice(&(any(65536) as u16).to_le_bytes()),
                    }
                }
                // Marked as not closed every other time: then it is looked at as a whole first.
                if seed % 8 >= 4 {
                    mark_open(&mut d, *format);
                }
                let ram = Ram::of(d);
                let begun = std::time::Instant::now();
                let mut done = (0, 0, 0, 0);
                match Plain::open(ram.clone(), format.size(), format.sector(), true, number(&ram)) {
                    Err(_) => done.0 = 1,
                    Ok((mut v, Some(_))) => {
                        done.1 = 1;
                        // What was left half done may have been finished; after that not a byte is written.
                        let written = || ram.0.lock().unwrap().log.iter().flatten().count();
                        let before = written();
                        let _ = files(&mut v);
                        let tried = [
                            put(&mut v, "/новое", b"1").is_err(),
                            remove(&mut v, "/фильм.mov").is_err(),
                        ];
                        let _ = v.close();
                        assert!(
                            tried == [true; 2] && written() == before,
                            "{format:?} {seed}: {tried:?}"
                        );
                    }
                    Ok((mut v, None)) => {
                        let before = files(&mut v);
                        let worked = work(&mut v, seed % 2 == 0).is_ok();
                        let _ = v.close();
                        done.2 = 1;
                        // What could be read before and was not touched is the same after all that.
                        if let (Ok(before), true) = (before, worked) {
                            done.3 = 1;
                            let now = files(&mut v).unwrap_or_else(|e| panic!("{format:?} {seed}: {e:?}"));
                            for k in old.keys().filter(|k| {
                                k.starts_with("/Фото и й/снимок")
                                    && !["1", "2", "4"].iter().any(|n| k.ends_with(&format!(" {n}.jpg")))
                            }) {
                                assert!(before.get(k) == now.get(k), "{format:?} {seed}: {k} has changed");
                            }
                        }
                    }
                }
                assert!(begun.elapsed().as_secs() < 20, "{format:?} {seed}: it takes too long");
                let mut all = counts.lock().unwrap();
                *all = (all.0 + done.0, all.1 + done.1, all.2 + done.2, all.3 + done.3);
            });
        }
    });
    println!(
        "damaged: not opened, only read, opened, worked to the end: {:?}",
        counts.lock().unwrap()
    );
}
