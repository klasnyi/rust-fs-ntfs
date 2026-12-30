//! A volume gets another size with everything that is on it: every file is the same, the disk is whole, wherever the power goes off.

use fs_ntfs::attr_io::{self, AttrType};
use fs_ntfs::block_io::BlockIo;
use fs_ntfs::{attr_resize, bitmap, data_runs, mft_inventory, mft_io};
use ntfs_layer::disk::{Disk, Raw};
use ntfs_layer::format::format;
use ntfs_layer::resize::{Resized, Wall};
use ntfs_layer::volume::{Volume, ROOT};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

const MB: u64 = 1 << 20;
const SIZE: u64 = 32 * MB;

struct State {
    data: Vec<u8>,
    /// Every write, and an empty one for a barrier.
    log: Vec<(u64, Vec<u8>)>,
    /// The disk says it has written this and has not: the last byte is another one.
    spoils: Option<std::ops::Range<u64>>,
    unreadable: Option<u64>,
    /// The next write to this place fails.
    refuses: Option<u64>,
}

#[derive(Clone)]
struct Ram(Arc<Mutex<State>>);

impl Raw for Ram {
    fn read(&mut self, o: u64, b: &mut [u8]) -> Result<(), String> {
        let s = self.0.lock().unwrap();
        if s.unreadable.is_some_and(|at| (o..o + b.len() as u64).contains(&at)) {
            return Err("a bad sector".into());
        }
        b.copy_from_slice(&s.data[o as usize..o as usize + b.len()]);
        Ok(())
    }
    fn write(&mut self, o: u64, b: &[u8]) -> Result<(), String> {
        let mut s = self.0.lock().unwrap();
        if s.refuses == Some(o) {
            s.refuses = None;
            return Err("not written".into());
        }
        s.log.push((o, b.to_vec()));
        s.data[o as usize..o as usize + b.len()].copy_from_slice(b);
        if s.spoils.as_ref().is_some_and(|r| r.contains(&o)) {
            s.data[o as usize + b.len() - 1] ^= 0xFF;
        }
        Ok(())
    }
    fn barrier(&mut self) -> Result<(), String> {
        self.0.lock().unwrap().log.push((0, Vec::new()));
        Ok(())
    }
}

impl Ram {
    fn new(data: Vec<u8>) -> Self {
        let (log, spoils, unreadable, refuses) = (Vec::new(), None, None, None);
        Ram(Arc::new(Mutex::new(State {
            data,
            log,
            spoils,
            unreadable,
            refuses,
        })))
    }
    fn data(&self) -> Vec<u8> {
        self.0.lock().unwrap().data.clone()
    }
    fn log(&self) -> Vec<(u64, Vec<u8>)> {
        std::mem::take(&mut self.0.lock().unwrap().log)
    }
    fn disk(&self) -> Disk<Ram> {
        Disk::new(self.clone(), self.0.lock().unwrap().data.len() as u64, 512).unwrap()
    }
    fn open(&self, writable: bool) -> Result<Volume<Ram>, String> {
        Volume::open(self.disk(), writable).map_err(|e| e.to_string())
    }
    /// Opens it, gives it the size and closes it.
    fn resize(&self, size: u64) -> Result<(), String> {
        let mut v = self.open(true)?;
        let done = v.resize(size, &mut |_, _| true).map_err(|e| e.to_string());
        v.close().map_err(|e| e.to_string())?;
        match done? {
            Resized::Done(_) => Ok(()),
            other => Err(format!("{other:?}")),
        }
    }
}

fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// Files of every kind up to the very end of the disk, and free places all over it.
fn used(size: u64) -> Vec<u8> {
    let r = Ram::new(vec![0; size as usize]);
    format(r.clone(), size, 512, "Том").unwrap();
    let mut v = r.open(true).unwrap();
    let folder = v.create(ROOT, "папка", true).unwrap();
    let mut count = 0;
    loop {
        let id = v.create(folder, &format!("файл {count:04}"), false).unwrap();
        let len = if count % 3 == 0 { 9_000 } else { 90_000 };
        if v.write(id, 0, &noise(count, len)).is_err() {
            v.remove(folder, &format!("файл {count:04}")).unwrap();
            break;
        }
        count += 1;
    }
    for i in (0..count).filter(|i| i % 3 == 0 || i % 4 == 1 || *i < count / 2) {
        v.remove(folder, &format!("файл {i:04}")).unwrap();
    }
    // One of many pieces: it takes the small places first.
    let id = v.create(ROOT, "куски", false).unwrap();
    for i in 0..60 {
        v.write(id, i * 40_000, &noise(7_000 + i, 40_000)).unwrap();
        let other = v.create(folder, &format!("между {i:03}"), false).unwrap();
        v.write(other, 0, &noise(9_000 + i, 5_000)).unwrap();
    }
    let long = v.create(ROOT, "длинный список", true).unwrap();
    for i in 0..400 {
        v.create(long, &format!("имя, которому нужно место в папке, номер {i:04}"), false)
            .unwrap();
    }
    v.set_attribute(id, "com.apple.test", Some(&noise(5, 70_000))).unwrap();
    v.close().unwrap();
    r.data()
}

/// Every file with its content, by its path.
fn files(r: &Ram) -> BTreeMap<String, Vec<u8>> {
    let mut v = r.open(false).unwrap();
    let mut out = BTreeMap::new();
    let mut folders = vec![(ROOT, String::new())];
    while let Some((at, path)) = folders.pop() {
        for e in v.list(at).unwrap() {
            if at == ROOT && (e.name.starts_with('$') || e.name == ".") {
                continue;
            }
            let id = v.find(at, &e.name).unwrap();
            let full = format!("{path}/{}", e.name);
            if v.stat(id).unwrap().is_dir {
                out.insert(full.clone() + "/", Vec::new());
                folders.push((id, full));
                continue;
            }
            let mut b = vec![0; v.stat(id).unwrap().size as usize];
            let mut n = 0;
            while n < b.len() {
                n += v.read(id, n as u64, &mut b[n..]).unwrap();
            }
            for name in v.attributes(id).unwrap() {
                b.extend(v.attribute(id, &name).unwrap());
            }
            out.insert(full, b);
        }
    }
    out
}

struct Part {
    record: u64,
    nth: usize,
    kind: u32,
    runs: Vec<(Option<u64>, u64)>,
    size: u64,
}

fn parts(d: &mut Disk<Ram>) -> Vec<Part> {
    let (_, slots) = mft_inventory::mft_slot_count_io(d).unwrap();
    let mut out = Vec::new();
    for record in 0..slots {
        let Ok((_, r)) = mft_io::read_mft_record_io(d, record) else {
            continue;
        };
        if mft_io::record_flags(&r) & 1 == 0 {
            continue;
        }
        for (nth, a) in attr_io::iter_attributes(&r).enumerate().filter(|(_, a)| !a.is_resident) {
            let from = a.attr_offset + usize::from(a.non_resident_mapping_pairs_offset.unwrap());
            let runs = data_runs::decode_runs(&r[from..a.attr_offset + a.attr_length]).unwrap();
            let blocks: u64 = runs.iter().map(|r| r.length).sum();
            let last = u64::from_le_bytes(r[a.attr_offset + 0x18..a.attr_offset + 0x20].try_into().unwrap());
            let first = u64::from_le_bytes(r[a.attr_offset + 0x10..a.attr_offset + 0x18].try_into().unwrap());
            assert_eq!(
                last.wrapping_add(1) - first,
                blocks,
                "record {record} tells of another length"
            );
            let runs = runs.iter().map(|r| (r.lcn, r.length)).collect();
            out.push(Part {
                record,
                nth,
                kind: a.type_code,
                runs,
                size: a.non_resident_value_length.unwrap(),
            });
        }
    }
    out
}

/// Another list of places in the attribute.
fn set_runs(d: &mut Disk<Ram>, record: u64, nth: usize, runs: &[data_runs::DataRun]) {
    mft_io::update_mft_record_io(d, record, |r| {
        let a = attr_io::iter_attributes(r).nth(nth).unwrap();
        let head = usize::from(a.non_resident_mapping_pairs_offset.unwrap());
        let mut new = r[a.attr_offset..a.attr_offset + head].to_vec();
        new.extend(data_runs::encode_runs(runs).unwrap());
        new.resize(new.len().next_multiple_of(8), 0);
        let n = new.len() as u32;
        new[4..8].copy_from_slice(&n.to_le_bytes());
        attr_resize::replace_attribute(r, a.attr_offset, &new)
    })
    .unwrap();
}

/// Everything the part tells of goes to one free place, the first or the last one after `from`. Gives the place.
fn relocate(r: &Ram, p: &Part, from: u64, last: bool) -> u64 {
    let mut d = r.disk();
    let map = bitmap::locate_bitmap_io(&mut d).unwrap();
    let bits = bitmap::read_range_io(&mut d, &map, 0, map.total_bits).unwrap();
    let len: u64 = p.runs.iter().map(|r| r.1).sum();
    let mut free =
        (from..SIZE / 4096 - 1 - len).filter(|&at| (at..at + len).all(|c| bits[c as usize / 8] >> (c % 8) & 1 == 0));
    let to = if last { free.last() } else { free.next() }.expect("a free place");
    bitmap::allocate_io(&mut d, &map, to, len).unwrap();
    let mut at = to;
    for (from, n) in p.runs.iter().map(|r| (r.0.unwrap(), r.1)) {
        let mut b = vec![0; (n * 4096) as usize];
        d.read_exact_at(from * 4096, &mut b).unwrap();
        d.write_all_at(at * 4096, &b).unwrap();
        at += n;
    }
    let run = data_runs::DataRun {
        starting_vcn: 0,
        length: len,
        lcn: Some(to),
    };
    set_runs(&mut d, p.record, p.nth, &[run]);
    for (from, n) in p.runs.iter().map(|r| (r.0.unwrap(), r.1)) {
        bitmap::free_io(&mut d, &map, from, n).unwrap();
    }
    d.commit().unwrap();
    to
}

fn whole(r: &Ram, size: u64) {
    assert_eq!(nobodys(r, size), 0, "a place is marked as used, and nobody has it");
}

/// What `chkdsk` would look at. `size`: that of the partition the volume has to fill. Gives the number of places marked as used that
/// belong to nobody.
fn nobodys(r: &Ram, size: u64) -> usize {
    let mut d = r.disk();
    let boot = mft_io::read_boot_params_io(&mut d).unwrap();
    assert_eq!(boot.total_sectors, size / 512 - 1, "the size in the first sector");
    let data = r.data();
    assert_eq!(
        data[..512],
        data[size as usize - 512..size as usize],
        "the copy of the first sector"
    );
    let total = boot.total_sectors / boot.sectors_per_cluster;
    let map = bitmap::locate_bitmap_io(&mut d).unwrap();
    assert_eq!(
        map.total_bits.div_ceil(64),
        total.div_ceil(64),
        "the map of used places is as long as the volume"
    );
    let mut owner = vec![None; total as usize];
    for p in parts(&mut d) {
        let blocks: u64 = p.runs.iter().map(|r| r.1).sum();
        if p.record == 8 && p.kind == AttrType::Data as u32 {
            assert_eq!(
                (blocks, p.size),
                (total, total * boot.cluster_size),
                "$BadClus is as long as the volume"
            );
        }
        for (at, len) in p.runs {
            for c in at.into_iter().flat_map(|a| a..a + len) {
                assert!(c < total, "record {} lies past the end: {c} of {total}", p.record);
                assert_eq!(owner[c as usize].replace(p.record), None, "two have the place {c}");
            }
        }
    }
    let bits = bitmap::read_range_io(&mut d, &map, 0, map.total_bits).unwrap();
    let is_used = |c: usize| bits[c / 8] >> (c % 8) & 1 == 1;
    for (c, o) in owner.iter().enumerate().filter(|(_, o)| o.is_some()) {
        assert!(is_used(c), "place {c} of record {o:?} is marked as free");
    }
    let count = (0..owner.len()).filter(|&c| is_used(c) && owner[c].is_none()).count();
    assert!(
        (total as usize..bits.len() * 8).all(is_used),
        "what is past the end is marked as used"
    );
    // The copy of the table is where the first sector says, and the same.
    let (_, record) = mft_io::read_mft_record_io(&mut d, 1).unwrap();
    let a = attr_io::find_attribute(&record, AttrType::Data, None).unwrap();
    let from = a.attr_offset + usize::from(a.non_resident_mapping_pairs_offset.unwrap());
    let runs = data_runs::decode_runs(&record[from..a.attr_offset + a.attr_length]).unwrap();
    assert_eq!(
        runs[0].lcn,
        Some(boot.mft_mirror_lcn),
        "the place of the copy of the table"
    );
    let (table, copy) = (
        boot.mft_lcn * boot.cluster_size,
        boot.mft_mirror_lcn * boot.cluster_size,
    );
    let len = 4 * boot.file_record_size;
    let part = |at: u64| &data[at as usize..(at + len) as usize];
    assert!(part(table) == part(copy), "the copy of the table");
    assert!(!fs_ntfs::fsck::is_dirty_io(&mut d).unwrap(), "marked as not closed");
    count
}

/// The same bytes on a longer disk.
fn longer(mut data: Vec<u8>, size: u64) -> Ram {
    data.resize(size as usize, 0);
    Ram::new(data)
}

#[test]
fn smaller_and_larger_again() {
    let r = Ram::new(used(SIZE));
    let was = files(&r);
    assert!(was.len() > 400);
    whole(&r, SIZE);
    let least = r.open(true).unwrap().room(0).unwrap().least;
    assert!(least < SIZE * 3 / 4, "least {least}");
    for size in [SIZE - MB, 28 * MB, least, SIZE, least + MB, SIZE - 3 * MB] {
        r.resize(size).unwrap();
        whole(&r, size);
        assert!(files(&r) == was, "{} MB", size / MB);
    }
    let r = longer(r.data(), 5 * SIZE);
    r.resize(5 * SIZE).unwrap();
    whole(&r, 5 * SIZE);
    assert!(files(&r) == was);
    // And it is used as any other.
    let mut v = r.open(true).unwrap();
    let id = v.create(ROOT, "новый", false).unwrap();
    v.write(id, 0, &noise(1, 60 << 20)).unwrap();
    v.close().unwrap();
    whole(&r, 5 * SIZE);
}

#[test]
fn a_disk_without_a_free_place_grows() {
    let r = Ram::new(used(SIZE));
    let mut v = r.open(true).unwrap();
    let id = v.create(ROOT, "до отказа", false).unwrap();
    let (mut at, mut len) = (0, 1 << 20);
    while len >= 512 {
        match v.write(id, at, &noise(at, len)) {
            Ok(()) => at += len as u64,
            Err(_) => len /= 2,
        }
    }
    v.close().unwrap();
    assert_eq!(r.open(false).unwrap().info().unwrap().free, 0);
    let was = files(&r);
    let r = longer(r.data(), 40 * SIZE);
    r.resize(40 * SIZE).unwrap();
    whole(&r, 40 * SIZE);
    assert!(files(&r) == was);
}

/// The power goes at every barrier and at some of the writes, also in the middle of one. Then the work is done again, and in it the
/// power goes once more.
fn cut(start: &[u8], size: u64, was: &BTreeMap<String, Vec<u8>>, old: u64) {
    let r = Ram::new(start.to_vec());
    r.resize(size).unwrap();
    let log = r.log();
    let step = (log.len() / 60).max(1);
    let some: Vec<usize> = (0..log.len()).filter(|n| n % step == 0 || n + 60 > log.len()).collect();
    assert!(some.len() > 30, "{}", some.len());
    // Each thread writes the log once more for itself.
    std::thread::scope(|s| {
        for part in some.chunks(some.len().div_ceil(8)) {
            let log = &log;
            s.spawn(move || {
                let (mut disk, mut done) = (start.to_vec(), 0);
                for &n in part {
                    for (at, bytes) in &log[done..n] {
                        disk[*at as usize..*at as usize + bytes.len()].copy_from_slice(bytes);
                    }
                    done = n;
                    // Only the first sector of the last write is there.
                    let (at, bytes) = (log[n].0 as usize, &log[n].1);
                    let torn = bytes.len().min(512);
                    let mut cut = disk.clone();
                    cut[at..at + torn].copy_from_slice(&bytes[..torn]);
                    after_a_cut(cut, n, size, was, old);
                    // Between two barriers a disk writes in any order: some of the last ones are there, some before them are not.
                    if let Some(b) = log[..n].iter().rposition(|w| w.1.is_empty()).filter(|&b| b + 2 < n) {
                        let mut some = start.to_vec();
                        let dice = noise(n as u64, n - b);
                        for (i, (at, bytes)) in log[..n].iter().enumerate() {
                            if i < b || dice[i - b] & 1 == 0 {
                                some[*at as usize..*at as usize + bytes.len()].copy_from_slice(bytes);
                            }
                        }
                        after_a_cut(some, n, size, was, old);
                    }
                }
            });
        }
    });
}

fn after_a_cut(disk: Vec<u8>, n: usize, size: u64, was: &BTreeMap<String, Vec<u8>>, old: u64) {
    let again = Ram::new(disk);
    let mut v = again.open(true).unwrap_or_else(|e| panic!("cut at {n}: {e}"));
    v.close().unwrap();
    let total = mft_io::read_boot_params_io(&mut again.disk()).unwrap().total_sectors;
    let now = (total + 1) * 512;
    assert!(now == size || now == old, "cut at {n}: the size is {now}");
    // The old copy of the table may stay behind: one block, past the new end.
    assert!(nobodys(&again, now) <= 1, "cut at {n}");
    assert!(files(&again) == *was, "cut at {n}");
    again.log();
    let mended = again.data();
    again
        .resize(size)
        .unwrap_or_else(|e| panic!("done again after a cut at {n}: {e}"));
    whole(&again, size);
    assert!(files(&again) == *was, "done again after a cut at {n}");
    let second = again.log();
    if second.len() > 2 {
        let mut twice = mended;
        for (at, bytes) in &second[..second.len() / 2] {
            twice[*at as usize..*at as usize + bytes.len()].copy_from_slice(bytes);
        }
        let twice = Ram::new(twice);
        twice
            .resize(size)
            .unwrap_or_else(|e| panic!("cut at {n} and once more: {e}"));
        whole(&twice, size);
        assert!(files(&twice) == *was, "cut at {n} and once more");
    }
}

#[test]
fn smaller_wherever_the_power_goes() {
    let start = used(SIZE);
    let was = files(&Ram::new(start.clone()));
    cut(&start, 19 * MB, &was, SIZE);
}

#[test]
fn larger_wherever_the_power_goes() {
    let start = used(SIZE);
    let was = files(&Ram::new(start.clone()));
    let start = longer(start, 6 * SIZE).data();
    cut(&start, 6 * SIZE, &was, SIZE);
}

/// The copy of the table lies in the middle of a disk made here, and few files leave it past the new end.
#[test]
fn the_copy_of_the_table_moves_wherever_the_power_goes() {
    let r = Ram::new(vec![0; SIZE as usize]);
    format(r.clone(), SIZE, 512, "").unwrap();
    let mut v = r.open(true).unwrap();
    for i in 0..40 {
        let id = v.create(ROOT, &format!("{i}"), false).unwrap();
        v.write(id, 0, &noise(i, 50_000)).unwrap();
    }
    v.close().unwrap();
    let was = files(&r);
    let start = r.data();
    let size = r.open(true).unwrap().room(0).unwrap().least;
    assert!(size < SIZE / 2, "{size}");
    cut(&start, size, &was, SIZE);
}

/// A block of 64 KB is written at once, past the queue, wherever nobody has thought of it.
#[test]
fn large_blocks_wherever_the_power_goes() {
    const LONG: u64 = 72 * MB;
    let r = Ram::new(vec![0; LONG as usize]);
    let mut d = r.disk();
    fs_ntfs::mkfs::format_filesystem(&mut d, LONG, 65_536, 1024, None, Some(1)).unwrap();
    d.commit().unwrap();
    let mut v = r.open(true).unwrap();
    for i in 0..60 {
        let id = v.create(ROOT, &format!("{i}"), false).unwrap();
        v.write(id, 0, &noise(i, 150_000)).unwrap();
    }
    (0..40).for_each(|i| v.remove(ROOT, &format!("{i}")).unwrap());
    v.close().unwrap();
    let was = files(&r);
    let start = r.data();
    let size = r.open(true).unwrap().room(0).unwrap().least;
    assert!(size < LONG / 2, "{size}");
    cut(&start, size, &was, LONG);
    cut(&longer(start, 2 * LONG).data(), 2 * LONG, &was, LONG);
}

#[test]
fn a_size_that_does_not_fit_changes_nothing() {
    let r = Ram::new(used(SIZE));
    let least = r.open(true).unwrap().room(0).unwrap().least;
    r.log();
    assert!(least > 16 * MB);
    for size in [12 * MB, MB, 0] {
        assert!(r.resize(size).is_err());
    }
    assert!(r.resize(SIZE + MB).is_err(), "longer than the partition");
    assert!(r.log().iter().all(|w| w.1.is_empty()), "something was written");
}

#[test]
fn a_file_whose_place_is_marked_free_stops_it_before_anything_is_written() {
    let r = Ram::new(used(SIZE));
    let mut d = r.disk();
    let p = parts(&mut d)
        .into_iter()
        .find(|p| p.record > 24 && p.kind == AttrType::Data as u32 && p.runs[0].1 > 3)
        .unwrap();
    let map = bitmap::locate_bitmap_io(&mut d).unwrap();
    bitmap::free_io(&mut d, &map, p.runs[0].0.unwrap(), 1).unwrap();
    d.commit().unwrap();
    let was = files(&r);
    r.log();
    assert!(r.resize(24 * MB).is_err());
    assert!(r.log().iter().all(|w| w.1.is_empty()), "something was written");
    assert!(files(&r) == was);
}

#[test]
fn a_disk_that_does_not_keep_what_it_is_given_loses_no_file() {
    let r = Ram::new(used(SIZE));
    let was = files(&r);
    // Every large content that comes to the lower half is spoiled.
    let log = {
        let other = Ram::new(r.data());
        other.resize(19 * MB).unwrap();
        other.log()
    };
    let target = log.iter().find(|w| w.1.len() >= 65_536).unwrap().0;
    r.0.lock().unwrap().spoils = Some(target..target + 1);
    let mut v = r.open(true).unwrap();
    assert_eq!(v.resize(19 * MB, &mut |_, _| true).unwrap(), Resized::Spoiled);
    assert!(v.close().is_err(), "it is not closed as if all were well");
    r.0.lock().unwrap().spoils = None;
    assert!(files(&r) == was);
}

#[test]
fn a_place_that_cannot_be_read_stops_it_and_the_file_is_named() {
    let r = Ram::new(used(SIZE));
    let was = files(&r);
    let mut d = r.disk();
    let far = parts(&mut d)
        .into_iter()
        .filter(|p| p.record > 24 && p.kind == AttrType::Data as u32);
    let p = far.max_by_key(|p| p.runs[0].0).unwrap();
    r.0.lock().unwrap().unreadable = Some(p.runs[0].0.unwrap() * 4096 + 100);
    let mut v = r.open(true).unwrap();
    let Resized::Unread(path) = v.resize(19 * MB, &mut |_, _| true).unwrap() else {
        panic!("nobody has seen that a file cannot be read");
    };
    v.close().unwrap();
    r.0.lock().unwrap().unreadable = None;
    let mut id = ROOT;
    let mut v = r.open(false).unwrap();
    for name in path[1..].split('/') {
        v.list(id).unwrap();
        id = v.find(id, name).unwrap();
    }
    assert_eq!(id & 0xffff_ffff_ffff, p.record, "{path}");
    whole(&r, SIZE);
    assert!(files(&r) == was);
}

#[test]
fn stopped_by_the_person_it_keeps_the_size_and_the_files() {
    let r = Ram::new(used(SIZE));
    let was = files(&r);
    let mut v = r.open(true).unwrap();
    let mut told = Vec::new();
    let stopped = v.resize(19 * MB, &mut |done, all| {
        told.push((done, all));
        done < all / 2
    });
    assert_eq!(stopped.unwrap(), Resized::Stopped);
    let &(done, all) = told.last().unwrap();
    assert!(
        done >= all / 2 && done < all,
        "it goes on for long after that: {done} of {all}"
    );
    // Also when there is nothing to move, or everything has moved.
    let last = v.resize(SIZE - MB, &mut |done, all| done < all).unwrap();
    assert_eq!(last, Resized::Stopped);
    v.close().unwrap();
    assert!(
        told.windows(2).all(|w| w[0].0 <= w[1].0 && w[0].1 == w[1].1),
        "{told:?}"
    );
    whole(&r, SIZE);
    assert!(files(&r) == was);
    r.resize(19 * MB).unwrap();
    whole(&r, 19 * MB);
    assert!(files(&r) == was);
}

/// Windows keeps earlier states of files in such a file, and knows its place by itself.
#[test]
fn what_windows_keeps_of_earlier_states_stays_in_its_place() {
    let r = Ram::new(used(SIZE));
    let mut v = r.open(true).unwrap();
    let folder = v.create(ROOT, "System Volume Information", true).unwrap();
    let id = v
        .create(
            folder,
            "{9917ff07-9336-428c-81fa-78df1712b054}{3808876B-c176-4e48-b7ae-04046e6cc752}",
            false,
        )
        .unwrap();
    v.write(id, 0, &noise(3, 60_000)).unwrap();
    v.close().unwrap();
    let record = id & 0xffff_ffff_ffff;
    let place = |r: &Ram| {
        parts(&mut r.disk())
            .into_iter()
            .find(|p| p.record == record)
            .unwrap()
            .runs
    };
    // It is moved to the far end first, as Windows may put it there.
    let p = parts(&mut r.disk()).into_iter().find(|p| p.record == record).unwrap();
    let (to, len) = (relocate(&r, &p, 0, true), p.runs[0].1);
    whole(&r, SIZE);
    let room = r.open(true).unwrap().room(0).unwrap();
    assert_eq!(room.wall, Wall::Snapshots);
    assert!(
        room.least > (to + len) * 4096 && room.least <= (to + len) * 4096 + 2 * MB,
        "{} {to}",
        room.least
    );
    let was = (files(&r), place(&r));
    r.resize(room.least).unwrap();
    whole(&r, room.least);
    assert!((files(&r), place(&r)) == was);
}

/// A file in very many pieces has several records, and its name may be told after its places.
#[test]
fn earlier_states_are_known_by_a_name_in_another_record() {
    let r = Ram::new(used(SIZE));
    let mut v = r.open(true).unwrap();
    let [file, name] =
        ["содержимое", "{1}{3808876b-c176-4e48-b7ae-04046e6cc752}"].map(|n| v.create(ROOT, n, false).unwrap());
    v.write(file, 0, &noise(3, 60_000)).unwrap();
    v.close().unwrap();
    let [record, more] = [file, name].map(|id| id & 0xffff_ffff_ffff);
    let p = parts(&mut r.disk()).into_iter().find(|p| p.record == record).unwrap();
    let end = relocate(&r, &p, 0, true) + p.runs[0].1;
    let mut d = r.disk();
    mft_io::update_mft_record_io(&mut d, more, |r| {
        r[0x20..0x28].copy_from_slice(&file.to_le_bytes());
        Ok(())
    })
    .unwrap();
    d.commit().unwrap();
    let room = r.open(true).unwrap().room(0).unwrap();
    assert!(room.wall == Wall::Snapshots && room.least > end * 4096, "{room:?}");
}

#[test]
fn the_table_of_files_is_read_to_the_end() {
    // More files than one read takes, and one of the last lies at the far end.
    let r = Ram::new(vec![0; SIZE as usize]);
    format(r.clone(), SIZE, 512, "").unwrap();
    let mut v = r.open(true).unwrap();
    for i in 0..3000 {
        v.create(ROOT, &format!("{i}"), false).unwrap();
    }
    let id = v.create(ROOT, "последний", false).unwrap();
    v.write(id, 0, &noise(1, 12 << 20)).unwrap();
    v.write(id, 0, b"x").unwrap();
    v.close().unwrap();
    let was = files(&r);
    let room = r.open(true).unwrap().room(0).unwrap();
    assert!(room.least > 19 * MB && room.least < 28 * MB, "{}", room.least);
    r.resize(room.least).unwrap();
    whole(&r, room.least);
    assert!(files(&r) == was);
}

#[test]
fn a_disk_with_bad_places_or_without_a_journal_is_left_alone() {
    let r = Ram::new(used(SIZE));
    let mut v = r.open(true).unwrap();
    v.disk.journal = None;
    assert!(v.room(0).is_err(), "it has to be known before the table is changed");
    assert!(
        v.resize(24 * MB, &mut |_, _| true).is_err(),
        "nothing would finish the work after a power cut"
    );
    drop(v);
    let mut d = r.disk();
    let map = bitmap::locate_bitmap_io(&mut d).unwrap();
    let place = bitmap::find_free_run_io(&mut d, &map, 1, 3000).unwrap().unwrap();
    let done = fs_ntfs::bad_clusters::retire_clusters_io(&mut d, &[place]).unwrap();
    d.commit().unwrap();
    assert_eq!(done.retired, [place]);
    let was = files(&r);
    r.log();
    assert!(r.resize(24 * MB).is_err());
    assert!(r.log().iter().all(|w| w.1.is_empty()), "something was written");
    assert!(files(&r) == was);
}

#[test]
fn a_record_that_cannot_be_read_stops_it() {
    let r = Ram::new(used(SIZE));
    let mut d = r.disk();
    let far = parts(&mut d)
        .into_iter()
        .filter(|p| p.record > 24 && p.kind == AttrType::Data as u32);
    let record = far.max_by_key(|p| p.runs[0].0).unwrap().record;
    let boot = mft_io::read_boot_params_io(&mut d).unwrap();
    let at = mft_io::mft_record_offset_io(&mut d, &boot, record).unwrap() as usize;
    r.0.lock().unwrap().data[at..at + 4].copy_from_slice(b"BAAD");
    assert!(r.open(true).unwrap().room(0).is_err());
    r.log();
    assert!(r.resize(24 * MB).is_err(), "nobody knows where that file lies");
    assert!(r.log().iter().all(|w| w.1.is_empty()), "something was written");
}

/// Windows puts the table a third of the way in, and the first sector tells of it.
#[test]
fn the_beginning_of_the_table_does_not_move() {
    let r = Ram::new(vec![0; SIZE as usize]);
    format(r.clone(), SIZE, 512, "").unwrap();
    let mut d = r.disk();
    let boot = mft_io::read_boot_params_io(&mut d).unwrap();
    let (from, to) = (boot.mft_lcn, 6000u64);
    let runs = parts(&mut d)
        .into_iter()
        .find(|p| p.record == 0 && p.kind == AttrType::Data as u32)
        .unwrap()
        .runs;
    let len = runs[0].1;
    assert_eq!(runs, [(Some(from), len)]);
    let map = bitmap::locate_bitmap_io(&mut d).unwrap();
    bitmap::allocate_io(&mut d, &map, to, len).unwrap();
    // The engine looks for the other records in the new place at once.
    let (a, b, n) = (from as usize * 4096, to as usize * 4096, len as usize * 4096);
    r.0.lock().unwrap().data.copy_within(a..a + n, b);
    mft_io::update_mft_record_io(&mut d, 0, |r| {
        let a = attr_io::find_attribute(r, AttrType::Data, None).unwrap();
        let head = usize::from(a.non_resident_mapping_pairs_offset.unwrap());
        let mut new = r[a.attr_offset..a.attr_offset + head].to_vec();
        let run = data_runs::DataRun {
            starting_vcn: 0,
            length: len,
            lcn: Some(to),
        };
        new.extend(data_runs::encode_runs(&[run]).unwrap());
        new.resize(new.len().next_multiple_of(8), 0);
        let n = new.len() as u32;
        new[4..8].copy_from_slice(&n.to_le_bytes());
        attr_resize::replace_attribute(r, a.attr_offset, &new)
    })
    .unwrap();
    d.commit().unwrap();
    {
        let mut s = r.0.lock().unwrap();
        s.data.copy_within(a..a + 1024, b);
        for first in [0, SIZE as usize - 512] {
            s.data[first + 0x30..first + 0x38].copy_from_slice(&to.to_le_bytes());
        }
    }
    let mut d = r.disk();
    let map = bitmap::locate_bitmap_io(&mut d).unwrap();
    bitmap::free_io(&mut d, &map, from, len).unwrap();
    d.commit().unwrap();
    whole(&r, SIZE);
    let room = r.open(true).unwrap().room(0).unwrap();
    let end = (to + len) * 4096;
    assert!(
        room.wall == Wall::System && room.least > end && room.least <= end + 2 * MB,
        "{room:?}"
    );
    r.log();
    assert!(r.resize(20 * MB).is_err());
    assert!(r.log().iter().all(|w| w.1.is_empty()), "something was written");
    r.resize(room.least).unwrap();
    whole(&r, room.least);
}

/// The largest file at the far end: its record, where its list of places is in the disk, and what the list tells.
fn far_file(r: &Ram) -> (u64, usize, Vec<(Option<u64>, u64)>) {
    let mut d = r.disk();
    let some = parts(&mut d).into_iter();
    let p = some
        .filter(|p| p.record > 24 && p.kind == AttrType::Data as u32)
        .max_by_key(|p| p.runs[0].0)
        .unwrap();
    let (boot, record) = mft_io::read_mft_record_io(&mut d, p.record).unwrap();
    let a = attr_io::find_attribute(&record, AttrType::Data, None).unwrap();
    let at = mft_io::mft_record_offset_io(&mut d, &boot, p.record).unwrap() as usize;
    (p.record, at + a.attr_offset, p.runs)
}

fn refused_untouched(r: &Ram, size: u64, why: &str) {
    r.log();
    assert!(r.resize(size).is_err(), "{why}");
    assert!(r.log().iter().all(|w| w.1.is_empty()), "something was written: {why}");
}

#[test]
fn a_record_that_does_not_tell_everything_stops_it() {
    // The attribute before the content is broken, and nobody sees the ones after it.
    let r = Ram::new(used(SIZE));
    let (record, content, _) = far_file(&r);
    let mut d = r.disk();
    let (boot, bytes) = mft_io::read_mft_record_io(&mut d, record).unwrap();
    let name = attr_io::find_attribute(&bytes, AttrType::FileName, None).unwrap();
    let at = mft_io::mft_record_offset_io(&mut d, &boot, record).unwrap() as usize;
    r.0.lock().unwrap().data[at + name.attr_offset + 4] = 3;
    refused_untouched(&r, 24 * MB, "an attribute of 3 bytes");

    // The list of places ends too early.
    let r = Ram::new(used(SIZE));
    let head = {
        let s = r.0.lock().unwrap();
        usize::from(u16::from_le_bytes([s.data[content + 0x20], s.data[content + 0x21]]))
    };
    r.0.lock().unwrap().data[content + head] = 0;
    refused_untouched(&r, 24 * MB, "a list without an end");
}

#[test]
fn a_place_of_two_files_stops_it() {
    let r = Ram::new(used(SIZE));
    let mut d = r.disk();
    let some: Vec<Part> = parts(&mut d)
        .into_iter()
        .filter(|p| p.record > 24 && p.kind == AttrType::Data as u32 && p.runs.len() == 1 && p.runs[0].1 == 22)
        .collect();
    let (one, other) = (&some[0], some.last().unwrap());
    let to = data_runs::DataRun {
        starting_vcn: 0,
        length: 22,
        lcn: other.runs[0].0,
    };
    mft_io::update_mft_record_io(&mut d, one.record, |r| {
        let a = attr_io::find_attribute(r, AttrType::Data, None).unwrap();
        let from = a.attr_offset + usize::from(a.non_resident_mapping_pairs_offset.unwrap());
        let list = data_runs::encode_runs(&[to]).unwrap();
        r[from..from + list.len()].copy_from_slice(&list);
        Ok(())
    })
    .unwrap();
    d.commit().unwrap();
    refused_untouched(&r, 19 * MB, "two files have the same place");
    refused_untouched(&r, SIZE - MB, "two files have the same place");
}

#[test]
fn a_damaged_disk_does_not_grow_over_a_file() {
    let r = Ram::new(used(SIZE));
    let mut d = r.disk();
    let (_, _, runs) = far_file(&r);
    let map = bitmap::locate_bitmap_io(&mut d).unwrap();
    bitmap::free_io(&mut d, &map, runs[0].0.unwrap(), 1).unwrap();
    d.commit().unwrap();
    // The map needs one more block for this, and would take the smallest free place.
    let r = longer(r.data(), 6 * SIZE);
    refused_untouched(&r, 6 * SIZE, "a place of a file is marked as free");
}

#[test]
fn a_volume_does_not_get_more_blocks_than_windows_takes() {
    let r = Ram::new(used(SIZE));
    let most = r.open(true).unwrap().room(0).unwrap().most;
    assert_eq!(most, (4096 << 32) - 4096 + 512);
    let mut long = Volume::open(Disk::new(r.clone(), 2 * most - 1024, 512).unwrap(), true).unwrap();
    r.log();
    assert!(long.resize(most + 4096, &mut |_, _| true).is_err());
    assert!(r.log().iter().all(|w| w.1.is_empty()), "something was written");
}

/// Marks as used every free place but these.
fn take_all_but(r: &Ram, keep: impl Fn(u64) -> bool) {
    let mut d = r.disk();
    let map = bitmap::locate_bitmap_io(&mut d).unwrap();
    let bits = bitmap::read_range_io(&mut d, &map, 0, map.total_bits).unwrap();
    for c in (0..map.total_bits).filter(|&c| bits[c as usize / 8] >> (c % 8) & 1 == 0 && !keep(c)) {
        bitmap::allocate_io(&mut d, &map, c, 1).unwrap();
    }
    d.commit().unwrap();
}

#[test]
fn a_disk_with_only_small_free_places_grows() {
    let r = Ram::new(used(SIZE));
    let was = files(&r);
    take_all_but(&r, |c| c % 3 == 0);
    // The map takes 400 blocks more, and its record cannot tell of so many places.
    let long = Long(r.clone(), Arc::default());
    let mut v = Volume::open(Disk::new(long, 400 * 128 * MB, 512).unwrap(), true).unwrap();
    for size in [400 * 128 * MB, SIZE] {
        assert_eq!(v.resize(size, &mut |_, _| true).unwrap(), Resized::Done(0));
        assert_eq!(v.info().unwrap().total, size - 4096);
    }
    v.close().unwrap();
    nobodys(&r, SIZE);
    assert!(files(&r) == was);
}

/// A disk that goes on far behind its first part: only what is written there takes memory.
#[derive(Clone)]
struct Long(Ram, Arc<Mutex<BTreeMap<u64, u8>>>);

impl Raw for Long {
    fn read(&mut self, o: u64, b: &mut [u8]) -> Result<(), String> {
        if o + b.len() as u64 <= SIZE {
            return self.0.read(o, b);
        }
        let more = self.1.lock().unwrap();
        b.fill(0);
        more.range(o..o + b.len() as u64)
            .for_each(|(at, v)| b[(at - o) as usize] = *v);
        Ok(())
    }
    fn write(&mut self, o: u64, b: &[u8]) -> Result<(), String> {
        if o + b.len() as u64 <= SIZE {
            return self.0.write(o, b);
        }
        self.1.lock().unwrap().extend((o..).zip(b.iter().copied()));
        Ok(())
    }
    fn barrier(&mut self) -> Result<(), String> {
        self.0.barrier()
    }
}

#[test]
fn both_lists_of_one_file_find_room_in_its_record_or_nothing_moves() {
    let r = Ram::new(vec![0; SIZE as usize]);
    format(r.clone(), SIZE, 512, "").unwrap();
    let mut v = r.open(true).unwrap();
    let id = v.create(ROOT, "два списка", false).unwrap();
    v.write(id, 0, &noise(1, 400_000)).unwrap();
    v.set_attribute(id, "com.apple.test", Some(&noise(2, 400_000))).unwrap();
    v.close().unwrap();
    let was = files(&r);
    // Near the end there is one large place, and before it only small ones.
    let far = SIZE / 4096 - 1200;
    let start = r.data();
    let mut moved = 0;
    // So many free places in a row out of so many.
    for (some, gap) in [(1, 2), (1, 3), (2, 5), (8, 16)] {
        let r = Ram::new(start.clone());
        for p in parts(&mut r.disk())
            .into_iter()
            .filter(|p| p.record == id & 0xffff_ffff_ffff)
        {
            relocate(&r, &p, far, false);
        }
        take_all_but(&r, |c| c > far || c % gap < some);
        r.log();
        match r.resize(far * 4096) {
            Ok(_) => moved += 1,
            Err(_) => assert!(
                r.log().iter().all(|w| w.1.is_empty()),
                "every {gap}: files have moved, and all in vain"
            ),
        }
        assert!(files(&r) == was);
    }
    assert!(
        (1..4).contains(&moved),
        "{moved} of 4 fit, one of the two ways is not tried"
    );
}

#[test]
fn a_first_sector_that_is_damaged_does_not_cut_the_map() {
    let r = Ram::new(used(SIZE));
    let was = parts(&mut r.disk()).into_iter().find(|p| p.record == 6).unwrap();
    r.0.lock().unwrap().data[0x28..0x30].copy_from_slice(&(SIZE / 512 - 2048).to_le_bytes());
    r.open(true).unwrap().close().unwrap();
    let copy = SIZE as usize - 512;
    r.0.lock().unwrap().data.copy_within(copy..copy + 512, 0);
    let now = parts(&mut r.disk()).into_iter().find(|p| p.record == 6).unwrap();
    assert_eq!((now.runs, now.size), (was.runs, was.size));
    whole(&r, SIZE);
}

#[test]
fn after_a_failure_at_the_first_sector_the_disk_stays_marked() {
    let r = Ram::new(used(SIZE));
    let was = files(&r);
    let mut v = r.open(true).unwrap();
    r.0.lock().unwrap().refuses = Some(0);
    assert!(v.resize(SIZE - MB, &mut |_, _| true).is_err());
    assert!(v.close().is_err());
    assert!(fs_ntfs::fsck::is_dirty_io(&mut r.disk()).unwrap());
    r.resize(SIZE - MB).unwrap();
    whole(&r, SIZE - MB);
    assert!(files(&r) == was);
}

/// On a full disk the map grows with the volume, piece by piece, and the volume is of some size between for a while.
#[test]
fn a_full_disk_grows_wherever_the_power_goes() {
    let r = Ram::new(vec![0; SIZE as usize]);
    let mut d = r.disk();
    fs_ntfs::mkfs::format_filesystem(&mut d, SIZE, 1024, 1024, None, Some(1)).unwrap();
    d.commit().unwrap();
    let mut v = r.open(true).unwrap();
    for i in 0..60 {
        let id = v.create(ROOT, &format!("{i}"), false).unwrap();
        v.write(id, 0, &noise(i, 50_000)).unwrap();
    }
    v.close().unwrap();
    let was = files(&r);
    // Files nobody sees take everything but one block: the places are the same as on a full disk.
    let mut d = r.disk();
    let map = bitmap::locate_bitmap_io(&mut d).unwrap();
    let one = bitmap::find_free_run_io(&mut d, &map, 1, 9_000).unwrap().unwrap();
    take_all_but(&r, |c| c == one);
    let start = longer(r.data(), 3 * SIZE).data();
    let log = {
        let r = Ram::new(start.clone());
        r.resize(3 * SIZE).unwrap();
        r.log()
    };
    let mut sizes = std::collections::BTreeSet::new();
    let some = (0..log.len()).step_by((log.len() / 60).max(1));
    let mut disk = start.clone();
    let mut done = 0;
    for n in some {
        for (at, bytes) in &log[done..n] {
            disk[*at as usize..*at as usize + bytes.len()].copy_from_slice(bytes);
        }
        done = n;
        let r = Ram::new(disk.clone());
        r.open(true).unwrap().close().unwrap();
        let now = (mft_io::read_boot_params_io(&mut r.disk()).unwrap().total_sectors + 1) * 512;
        sizes.insert(now);
        nobodys(&r, now);
        assert!(files(&r) == was, "cut at {n}");
        r.resize(3 * SIZE).unwrap();
        nobodys(&r, 3 * SIZE);
        assert!(files(&r) == was, "done again after a cut at {n}");
    }
    assert!(sizes.len() > 2, "{sizes:?}");
}

/// Programs that move partitions leave another number of the disk in the copy of the first sector.
#[test]
fn a_map_too_long_is_cut_also_where_the_copy_of_the_first_sector_differs() {
    let r = Ram::new(used(SIZE));
    r.0.lock().unwrap().data[0x48] ^= 0xFF;
    let start = longer(r.data(), 6 * SIZE).data();
    let r = Ram::new(start.clone());
    let was = parts(&mut r.disk()).into_iter().find(|p| p.record == 6).unwrap();
    r.resize(6 * SIZE).unwrap();
    let mut disk = start;
    for (at, bytes) in r.log().iter().take_while(|w| w.0 < 6 * SIZE - 512) {
        disk[*at as usize..*at as usize + bytes.len()].copy_from_slice(bytes);
    }
    let r = Ram::new(disk);
    let map = |r: &Ram| parts(&mut r.disk()).into_iter().find(|p| p.record == 6).unwrap();
    assert!(map(&r).size > was.size, "the power went too early");
    r.open(true).unwrap().close().unwrap();
    assert_eq!(map(&r).size, was.size);
}

/// Windows keeps a stream of its own beside the map, and on a large disk it may lie outside the record.
#[test]
fn another_stream_of_the_map_is_not_taken_for_it() {
    // One of them lies at the end, and what lies there does not move.
    let (r, to) = with_stream(true);
    let room = r.open(true).unwrap().room(0).unwrap();
    assert!(room.wall == Wall::System && room.least > to * 4096, "{room:?}");
    let r = longer(r.data(), 6 * SIZE);
    r.resize(6 * SIZE).unwrap();
    whole(&r, 6 * SIZE);

    let (r, _) = with_stream(false);
    let mut d = r.disk();
    let map = bitmap::locate_bitmap_io(&mut d).unwrap();
    let mut places = (0..SIZE / 4096 - 1).rev();
    let last = places
        .find(|&at| bitmap::allocate_io(&mut d, &map, at, 1).is_ok())
        .unwrap();
    let p = parts(&mut d).into_iter().find(|p| p.record == 6).unwrap();
    let mut b = vec![0; 4096];
    d.read_exact_at(p.runs[0].0.unwrap() * 4096, &mut b).unwrap();
    d.write_all_at(last * 4096, &b).unwrap();
    mft_io::update_mft_record_io(&mut d, 6, |r| {
        let a = attr_io::iter_attributes(r).nth(p.nth).unwrap();
        let from = a.attr_offset + usize::from(a.non_resident_mapping_pairs_offset.unwrap());
        let run = data_runs::DataRun {
            starting_vcn: 0,
            length: 1,
            lcn: Some(last),
        };
        let list = data_runs::encode_runs(&[run]).unwrap();
        r[from..from + list.len()].copy_from_slice(&list);
        Ok(())
    })
    .unwrap();
    d.commit().unwrap();
    let room = r.open(true).unwrap().room(0).unwrap();
    assert!(room.least > last * 4096, "{room:?} {last}");
}

/// The second piece of the map lies far: a small volume does not need it, a larger one does.
#[test]
fn not_every_size_above_the_smallest_can_be_made() {
    let r = longer(used(SIZE), 12 * SIZE);
    r.resize(12 * SIZE).unwrap();
    let mut d = r.disk();
    let p = parts(&mut d).into_iter().find(|p| p.record == 6).unwrap();
    let last = p.runs.last().unwrap().0.unwrap() + p.runs.last().unwrap().1 - 1;
    // The last block of the map goes to the end of the disk.
    let map = bitmap::locate_bitmap_io(&mut d).unwrap();
    let to = 12 * SIZE / 4096 - 300;
    bitmap::allocate_io(&mut d, &map, to, 1).unwrap();
    let mut b = vec![0; 4096];
    d.read_exact_at(last * 4096, &mut b).unwrap();
    d.write_all_at(to * 4096, &b).unwrap();
    let mut runs: Vec<data_runs::DataRun> = Vec::new();
    for (lcn, length) in p.runs {
        let starting_vcn = runs.last().map_or(0, |r| r.starting_vcn + r.length);
        runs.push(data_runs::DataRun {
            starting_vcn,
            length,
            lcn,
        });
    }
    let l = runs.last_mut().unwrap();
    l.length -= 1;
    let vcn = l.starting_vcn + l.length;
    runs.retain(|r| r.length > 0);
    runs.push(data_runs::DataRun {
        starting_vcn: vcn,
        length: 1,
        lcn: Some(to),
    });
    set_runs(&mut d, 6, p.nth, &runs);
    let map = bitmap::locate_bitmap_io(&mut d).unwrap();
    bitmap::free_io(&mut d, &map, last, 1).unwrap();
    d.commit().unwrap();
    whole(&r, 12 * SIZE);
    let least = r.open(true).unwrap().room(0).unwrap().least;
    assert!(least < 2 * SIZE);
    let wanted = 11 * SIZE;
    let room = r.open(true).unwrap().room(wanted).unwrap();
    assert!(room.least > to * 4096 && room.wall == Wall::System, "{room:?}");
    refused_untouched(&r, wanted, "the map would lie past the end");
    for size in [room.least, least] {
        assert_eq!(r.open(true).unwrap().room(size).unwrap().least, size);
        r.resize(size).unwrap();
        whole(&r, size);
    }
}

/// `last`: the stream lies at the end of the disk, otherwise at the beginning. Gives its place.
fn with_stream(last: bool) -> (Ram, u64) {
    let r = Ram::new(used(SIZE));
    let mut v = r.open(true).unwrap();
    let id = v.create(ROOT, "временный", false).unwrap();
    v.set_attribute(id, "com.apple.test", Some(&noise(5, 9_000))).unwrap();
    v.close().unwrap();
    let mut d = r.disk();
    let record = id & 0xffff_ffff_ffff;
    let p = parts(&mut d).into_iter().find(|p| p.record == record).unwrap();
    let to = relocate(&r, &p, 0, last);
    let (_, bytes) = mft_io::read_mft_record_io(&mut r.disk(), record).unwrap();
    let a = attr_io::iter_attributes(&bytes).nth(p.nth).unwrap();
    let stream = bytes[a.attr_offset..a.attr_offset + a.attr_length].to_vec();
    let mut v = r.open(true).unwrap();
    let id = v.find(ROOT, "временный").unwrap();
    v.set_attribute(id, "com.apple.test", None).unwrap();
    v.close().unwrap();
    let mut d = r.disk();
    let map = bitmap::locate_bitmap_io(&mut d).unwrap();
    bitmap::allocate_io(&mut d, &map, to, p.runs[0].1).unwrap();
    mft_io::update_mft_record_io(&mut d, 6, |r| attr_resize::insert_attribute_sorted(r, &stream)).unwrap();
    d.commit().unwrap();
    whole(&r, SIZE);
    (r, to)
}

/// The first sector is damaged and leads to a file instead of the copy of the table: that place is not given back.
#[test]
fn a_wrong_way_to_the_copy_of_the_table_frees_nothing() {
    let r = Ram::new(used(SIZE));
    let (_, _, runs) = far_file(&r);
    let place = runs[0].0.unwrap();
    for sector in [0, SIZE as usize - 512] {
        r.0.lock().unwrap().data[sector + 0x38..sector + 0x40].copy_from_slice(&place.to_le_bytes());
    }
    let mut v = r.open(true).unwrap();
    assert!(v.room(0).is_err(), "it has to be known before the first change");
    v.close().unwrap();
    let mut d = r.disk();
    let map = bitmap::locate_bitmap_io(&mut d).unwrap();
    let bits = bitmap::read_range_io(&mut d, &map, place, 1).unwrap();
    assert_eq!(bits[0] >> (place % 8) & 1, 1, "the place of a file is free");
}

#[test]
fn a_map_told_of_in_two_records_stops_it() {
    let r = Ram::new(used(SIZE));
    let (record, _, _) = far_file(&r);
    let mut d = r.disk();
    mft_io::update_mft_record_io(&mut d, record, |r| {
        r[0x20..0x28].copy_from_slice(&(6u64 << 48 | 6).to_le_bytes());
        Ok(())
    })
    .unwrap();
    d.commit().unwrap();
    let r = longer(r.data(), 6 * SIZE);
    refused_untouched(&r, 6 * SIZE, "nobody knows how long the map is");
}
