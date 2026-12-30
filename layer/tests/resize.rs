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
        let (log, spoils, unreadable) = (Vec::new(), None, None);
        Ram(Arc::new(Mutex::new(State {
            data,
            log,
            spoils,
            unreadable,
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
    fn resize(&self, size: u64) -> Result<Resized, String> {
        let mut v = self.open(true)?;
        let done = v.resize(size, &mut |_, _| true).map_err(|e| e.to_string());
        v.close().map_err(|e| e.to_string())?;
        done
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
        for a in attr_io::iter_attributes(&r).filter(|a| !a.is_resident) {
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
                kind: a.type_code,
                runs,
                size: a.non_resident_value_length.unwrap(),
            });
        }
    }
    out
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
    let least = r.open(true).unwrap().room().unwrap().least;
    assert!(least < SIZE * 3 / 4, "least {least}");
    for size in [SIZE - MB, 28 * MB, least, SIZE, least + MB, SIZE - 3 * MB] {
        let done = r.resize(size).unwrap();
        whole(&r, size);
        assert!(files(&r) == was, "{} MB", size / MB);
        assert_eq!(done.size, size);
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
    let size = r.open(true).unwrap().room().unwrap().least;
    assert!(size < SIZE / 2, "{size}");
    cut(&start, size, &was, SIZE);
}

#[test]
fn a_size_that_does_not_fit_changes_nothing() {
    let r = Ram::new(used(SIZE));
    let least = r.open(true).unwrap().room().unwrap().least;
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
    let e = r.resize(19 * MB).unwrap_err();
    r.0.lock().unwrap().spoils = None;
    assert!(files(&r) == was, "{e}");
}

#[test]
fn a_place_that_cannot_be_read_stops_it_and_every_other_file_is_whole() {
    let r = Ram::new(used(SIZE));
    let was = files(&r);
    let mut d = r.disk();
    let far = parts(&mut d)
        .into_iter()
        .filter(|p| p.record > 24 && p.kind == AttrType::Data as u32);
    let at = far.filter_map(|p| p.runs[0].0).max().unwrap() * 4096 + 100;
    r.0.lock().unwrap().unreadable = Some(at);
    assert!(r.resize(19 * MB).is_err());
    r.0.lock().unwrap().unreadable = None;
    let mut v = r.open(true).unwrap();
    v.close().unwrap();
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
    assert!(stopped.is_err());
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
    let mut d = r.disk();
    let (from, len) = place(&r)[0];
    let map = bitmap::locate_bitmap_io(&mut d).unwrap();
    let to = (0..SIZE / 4096 - 1 - len)
        .rev()
        .find(|&at| bitmap::allocate_io(&mut d, &map, at, len).is_ok())
        .unwrap();
    let mut b = vec![0; (len * 4096) as usize];
    d.read_exact_at(from.unwrap() * 4096, &mut b).unwrap();
    d.write_all_at(to * 4096, &b).unwrap();
    mft_io::update_mft_record_io(&mut d, record, |r| {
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
    bitmap::free_io(&mut d, &map, from.unwrap(), len).unwrap();
    d.commit().unwrap();
    whole(&r, SIZE);
    let room = r.open(true).unwrap().room().unwrap();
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
    let room = r.open(true).unwrap().room().unwrap();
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
