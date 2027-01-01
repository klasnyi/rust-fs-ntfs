//! exFAT and FAT over our journal: what was written is there, and wherever the power goes off, files that were there are whole.

use fs_ntfs::error::{Error, Kind};
use ntfs_layer::disk::Raw;
use ntfs_layer::plain::{Plain, LOG};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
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
        s.data[at as usize..at as usize + b.len()].copy_from_slice(b);
        s.log.push(Some((at, b.to_vec())));
        Ok(())
    }
    fn barrier(&mut self) -> Result<(), String> {
        self.0.lock().unwrap().log.push(None);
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
    let ram = Ram::of(vec![0; format.size() as usize]);
    match format {
        Format::ExFat(sector) => {
            let options = fs_exfat::mkfs::FormatOptions {
                bytes_per_sector: Some(sector),
                cluster_size: Some(4096),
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
    let ram = fresh(format);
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
        for name in [
            "нельзя: так",
            "",
            "вопрос?",
            "точка.",
            "пробел ",
            "a\u{1}",
            &"ы".repeat(256),
        ] {
            assert_eq!(v.create(0, name, false).unwrap_err().kind(), Kind::Invalid, "{name:?}");
            assert_eq!(
                v.rename(0, "пустой", 0, name, false).unwrap_err().kind(),
                Kind::Invalid,
                "{name:?}"
            );
        }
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

/// What files may be found as: as they were, or as they have become.
fn judge(now: &Files, old: &Files, new: &Files, what: &str) {
    let moved = |k: &str| {
        k.replace("/Фото и й/Внутри/", "/Новая папка/Внутри/").replace(
            "/Фото и й/снимок 4.jpg",
            "/Новая папка/Внутри/переехал и получил совсем другое длинное имя.jpg",
        )
    };
    let between = |k: &str| {
        k.replace(
            "/Фото и й/снимок 4.jpg",
            "/Фото и й/Внутри/переехал и получил совсем другое длинное имя.jpg",
        )
    };
    let may_go = ["/фильм.mov", "/Фото и й/снимок 2.jpg"];
    for (k, is) in old {
        let found: Vec<_> = [k.clone(), moved(k), between(k)]
            .into_iter()
            .filter_map(|k| now.get(&k))
            .collect();
        assert!(!found.is_empty() || may_go.contains(&k.as_str()), "{what}: {k} is lost");
        for f in found {
            assert!(*f == *is || new.get(k) == Some(f), "{what}: {k} is not what it was");
        }
    }
    for (k, is) in now.iter().filter(|(k, _)| !k.starts_with("/.silidisk")) {
        let known = new.get(k) == Some(is)
            || old.get(k) == Some(is)
            || old
                .iter()
                .any(|(o, was)| (moved(o) == *k || between(o) == *k) && was == is);
        assert!(known, "{what}: {k} came from nowhere");
    }
}

/// The disk after every moment the power may go off at. Writes between two barriers may come in any order, and the last one may be torn.
fn states(before: &[u8], log: &[Option<(u64, Vec<u8>)>], mut look: impl FnMut(usize, Vec<u8>)) {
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
            make(&mut d, waiting[i], waiting[i].1.len() / 1024 * 512);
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
        waiting.drain(..).for_each(|w| make(&mut disk, w, w.1.len()));
    }
}

fn cuts(format: Format) {
    [false, true].into_iter().for_each(|each| cuts_in(format, each));
}
fn cuts_in(format: Format, each: bool) {
    let (ram, old) = with_files(format);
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
    states(&before, &log, |n, d| {
        count += 1;
        // For us: it is put right, can be worked with, and nothing is lost.
        let what = format!("{format:?}, write {n}");
        let ram = Ram::of(d.clone());
        match Plain::open(ram.clone(), format.size(), format.sector(), true, number(&ram)) {
            Ok((mut v, None)) => {
                healed += 1;
                judge(&files(&mut v).unwrap(), &old, &new, &what);
                if n % 7 == 0 {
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
    println!("{format:?} {each}: states {count}, put right {healed}, refused {refused}; without the journal {foreign}, torn names {torn}");
    assert!(count > 40 && torn * 5 < foreign, "{count} {torn} {foreign}");
    assert_eq!(refused, 0, "{format:?}");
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
                    let (byte, mask) = match format {
                        Format::ExFat(_) => (106, 2),
                        Format::Fat16 => (37, 1),
                        Format::Fat32 => (65, 1),
                    };
                    d[byte] |= mask;
                }
                let ram = Ram::of(d);
                let begun = std::time::Instant::now();
                let mut done = (0, 0, 0, 0);
                match Plain::open(ram.clone(), format.size(), format.sector(), true, number(&ram)) {
                    Err(_) => done.0 = 1,
                    Ok((mut v, Some(_))) => {
                        done.1 = 1;
                        let _ = files(&mut v);
                        let _ = v.close();
                        assert!(
                            ram.0.lock().unwrap().log.iter().flatten().count() == 0 || v.close().is_ok(),
                            "{format:?} {seed}"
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
