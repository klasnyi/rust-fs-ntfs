//! The power goes off in the middle of the work, and the disk comes back to us.

use fs_ntfs::attr_io::{self, AttrType};
use fs_ntfs::block_io::BlockIo;
use fs_ntfs::logfile::{CleanBecause, LogfileState};
use fs_ntfs::{attr_resize, data_runs, fsck, mft_io};
use ntfs_layer::disk::{Disk, Raw};
use ntfs_layer::format::format;
use ntfs_layer::volume::{OnlyRead, Volume, ROOT};
use std::sync::{Arc, Mutex};

const SIZE: u64 = 16 << 20;
/// The first pages of `$LogFile`, by which Windows knows its log.
const HEAD: usize = 16 << 10;

/// A disk that stops taking writes after so many of them.
#[derive(Clone)]
struct Ram(Arc<Mutex<(Vec<u8>, usize)>>);

impl Raw for Ram {
    fn read(&mut self, o: u64, b: &mut [u8]) -> Result<(), String> {
        b.copy_from_slice(&self.0.lock().unwrap().0[o as usize..o as usize + b.len()]);
        Ok(())
    }
    fn write(&mut self, o: u64, b: &[u8]) -> Result<(), String> {
        let mut s = self.0.lock().unwrap();
        s.1 = s.1.checked_sub(1).ok_or("the power is off")?;
        s.0[o as usize..o as usize + b.len()].copy_from_slice(b);
        Ok(())
    }
    fn barrier(&mut self) -> Result<(), String> {
        Ok(())
    }
}

fn disk(data: Vec<u8>, writes: usize) -> Ram {
    Ram(Arc::new(Mutex::new((data, writes))))
}

fn open(r: &Ram, writable: bool) -> Result<Volume<Ram>, String> {
    Volume::open(Disk::new(r.clone(), SIZE, 512)?, writable).map_err(|e| e.to_string())
}

fn data(r: &Ram) -> Vec<u8> {
    r.0.lock().unwrap().0.clone()
}

/// A disk with a hundred files in a folder.
fn start() -> Vec<u8> {
    let r = disk(vec![0; SIZE as usize], usize::MAX);
    format(r.clone(), SIZE, 512, "").unwrap();
    let mut v = open(&r, true).unwrap();
    let folder = v.create(ROOT, "папка", true).unwrap();
    for i in 0..100 {
        let id = v.create(folder, &format!("прежний файл {i:03}"), false).unwrap();
        v.write(id, 0, format!("{i}").repeat(500).as_bytes()).unwrap();
    }
    v.close().unwrap();
    data(&r)
}

/// Enough to split and to join the blocks of the folder; stops where the power does.
fn work(r: &Ram) -> Result<(), String> {
    let say = |e: fs_ntfs::error::Error| e.to_string();
    let mut v = open(r, true)?;
    let folder = v.find(ROOT, "папка").map_err(say)?;
    for i in 0..60 {
        let id = v.create(folder, &format!("новый файл {i:03}"), false).map_err(say)?;
        v.write(id, 0, &[i as u8; 3000]).map_err(say)?;
        if i % 2 == 0 {
            v.remove(folder, &format!("прежний файл {i:03}")).map_err(say)?;
        }
        if i % 7 == 0 {
            v.sync().map_err(say)?;
        }
    }
    v.close().map_err(say)
}

/// The same in parts, and after each of them the disk is left as closed, as the window does it. Which files were there by then is
/// noted.
fn work_with_rests(r: &Ram, safe: &mut usize) -> Result<(), String> {
    let say = |e: fs_ntfs::error::Error| e.to_string();
    let mut v = open(r, true)?;
    let folder = v.find(ROOT, "папка").map_err(say)?;
    for i in 0..30 {
        let id = v.create(folder, &format!("новый файл {i:03}"), false).map_err(say)?;
        v.write(id, 0, &[i as u8; 3000]).map_err(say)?;
        if i % 10 == 9 {
            v.close().map_err(say)?;
            *safe = i + 1;
        }
    }
    Ok(())
}

fn is_dirty(r: &Ram) -> bool {
    fsck::is_dirty_io(&mut Disk::new(r.clone(), SIZE, 512).unwrap()).unwrap()
}

fn log(r: &Ram) -> usize {
    let mut d = Disk::new(r.clone(), SIZE, 512).unwrap();
    let (params, record) = fs_ntfs::mft_io::read_mft_record_io(&mut d, 2).unwrap();
    let a = fs_ntfs::attr_io::find_attribute(&record, fs_ntfs::attr_io::AttrType::Data, None).unwrap();
    let from = a.attr_offset + a.non_resident_mapping_pairs_offset.unwrap() as usize;
    let runs = fs_ntfs::data_runs::decode_runs(&record[from..]).unwrap();
    (runs[0].lcn.unwrap() * params.cluster_size) as usize
}

/// How many writes the whole work makes, and disks cut at some of them.
fn cuts() -> impl Iterator<Item = (usize, Ram)> {
    let before = start();
    let whole = disk(before.clone(), usize::MAX);
    work(&whole).unwrap();
    let writes = usize::MAX - whole.0.lock().unwrap().1;
    (0..writes).step_by(3).map(move |n| {
        let r = disk(before.clone(), n);
        assert!(work(&r).is_err(), "cut at {n} of {writes}");
        r.0.lock().unwrap().1 = usize::MAX;
        (n, r)
    })
}

#[test]
fn a_disk_cut_anywhere_opens_whole_and_takes_files_again() {
    // Every cut there is, on larger work, is looked at by the stand.
    for (n, r) in cuts().step_by(4) {
        let mut v = open(&r, true).unwrap_or_else(|e| panic!("cut at {n}: {e}"));
        let folder = v.find(ROOT, "папка").unwrap();
        assert!(v.list(folder).unwrap().len() >= 100, "cut at {n}: files are gone");
        for i in (1..100).step_by(2) {
            let id = v
                .find(folder, &format!("прежний файл {i:03}"))
                .unwrap_or_else(|e| panic!("cut at {n}: {e}"));
            let mut b = [0; 1500];
            let len = v.read(id, 0, &mut b).unwrap();
            assert_eq!(b[..len], *format!("{i}").repeat(500).as_bytes(), "cut at {n}");
        }
        v.create(ROOT, "после", false).unwrap();
        v.close().unwrap();
        let report = fsck::check_io(&mut Disk::new(r, SIZE, 512).unwrap()).unwrap();
        assert!(
            !report.dirty && report.findings.is_empty(),
            "cut at {n}: {:?}",
            report.findings
        );
    }
}

#[test]
fn reading_such_a_disk_changes_nothing_on_it() {
    for (n, r) in cuts().step_by(5) {
        let before = data(&r);
        let mut v = open(&r, false).unwrap();
        let folder = v.find(ROOT, "папка").unwrap_or_else(|e| panic!("cut at {n}: {e}"));
        assert!(v.list(folder).unwrap().len() >= 100, "cut at {n}");
        v.close().unwrap();
        assert!(data(&r) == before, "cut at {n}: the disk was written");
    }
}

/// Windows changes the first pages of its log whenever it works with the disk.
#[test]
fn what_somebody_did_after_us_is_not_written_over() {
    let mut tried = 0;
    for (n, r) in cuts().step_by(5) {
        let dirty = |r: &Ram| fsck::is_dirty_io(&mut Disk::new(r.clone(), SIZE, 512).unwrap()).unwrap();
        if !dirty(&r) {
            continue;
        }
        let at = log(&r);
        r.0.lock().unwrap().0[at + 40] ^= 1;
        let before = data(&r);
        assert!(
            open(&r, true).is_err(),
            "cut at {n}: a disk Windows has worked with was opened"
        );
        assert!(data(&r) == before, "cut at {n}: and written");
        tried += 1;
    }
    assert!(tried > 5, "{tried}");
}

#[test]
fn the_first_pages_of_the_log_are_never_touched_and_nothing_is_left_after_closing() {
    let before = start();
    let r = disk(before.clone(), usize::MAX);
    work(&r).unwrap();
    let (at, after) = (log(&r), data(&r));
    assert!(before[at..at + HEAD] == after[at..at + HEAD]);
    assert!(!after[at + HEAD..at + (3 << 20)]
        .windows(8)
        .step_by(512)
        .any(|w| w == b"DISKLOG1"));
    let mut d = Disk::new(r, SIZE, 512).unwrap();
    let mut first = [0; 4];
    d.read_exact_at(at as u64, &mut first).unwrap();
    assert_eq!(&first, b"RSTR");
}

#[test]
fn between_two_changes_the_disk_is_closed_and_the_next_one_marks_it_again() {
    let r = disk(start(), usize::MAX);
    let mut v = open(&r, true).unwrap();
    for i in 0..3 {
        let id = v.create(ROOT, &format!("{i}"), false).unwrap();
        v.write(id, 0, &[i; 3000]).unwrap();
        v.sync().unwrap();
        assert!(is_dirty(&r), "{i}");
        v.close().unwrap();
        assert!(!is_dirty(&r), "{i}");
        // Any other driver may take the disk now.
        let report = fsck::check_io(&mut Disk::new(disk(data(&r), usize::MAX), SIZE, 512).unwrap()).unwrap();
        assert!(report.findings.is_empty(), "{i}: {:?}", report.findings);
        let closed = data(&r);
        v.close().unwrap();
        assert!(data(&r) == closed, "{i}: nothing was changed, and it was written");
    }
}

#[test]
fn a_cut_after_the_disk_was_closed_costs_none_of_the_files_there() {
    let before = start();
    let whole = disk(before.clone(), usize::MAX);
    work_with_rests(&whole, &mut 0).unwrap();
    let writes = usize::MAX - whole.0.lock().unwrap().1;
    let mut later = 0;
    for n in (0..writes).step_by(3) {
        let (r, mut safe) = (disk(before.clone(), n), 0);
        assert!(work_with_rests(&r, &mut safe).is_err(), "cut at {n} of {writes}");
        r.0.lock().unwrap().1 = usize::MAX;
        let mut v = open(&r, true).unwrap_or_else(|e| panic!("cut at {n}: {e}"));
        let folder = v.find(ROOT, "папка").unwrap();
        for i in 0..safe {
            let id = v.find(folder, &format!("новый файл {i:03}")).unwrap();
            let mut b = [0; 3001];
            assert!(
                v.read(id, 0, &mut b).unwrap() == 3000 && b[..3000] == [i as u8; 3000],
                "cut at {n}: file {i}"
            );
        }
        later += (safe > 0) as usize;
        v.close().unwrap();
        let report = fsck::check_io(&mut Disk::new(r, SIZE, 512).unwrap()).unwrap();
        assert!(
            !report.dirty && report.findings.is_empty(),
            "cut at {n}: {:?}",
            report.findings
        );
    }
    assert!(later > 10, "{later}");
}

/// The disk as ntfs-3g and many programs built on it leave it: the log of Windows is all 0xFF.
fn start_with_an_empty_log() -> Vec<u8> {
    let r = disk(start(), usize::MAX);
    let at = log(&r);
    let len = fs_ntfs::read::read_stat(&mut Disk::new(r.clone(), SIZE, 512).unwrap(), 2)
        .unwrap()
        .size as usize;
    let mut all = data(&r);
    all[at..at + len].fill(0xFF);
    all
}

fn log_state(r: &Ram) -> LogfileState {
    fsck::logfile_state_io(&mut Disk::new(r.clone(), SIZE, 512).unwrap()).unwrap()
}

#[test]
fn an_empty_log_is_left_empty() {
    // With anything of ours in it Windows asks for a full repair (seen 28.12.2026).
    let r = disk(start_with_an_empty_log(), usize::MAX);
    assert_eq!(log_state(&r), LogfileState::Empty);
    work(&r).unwrap();
    assert_eq!(log_state(&r), LogfileState::Empty);
    let r = disk(start_with_an_empty_log(), usize::MAX);
    work_with_rests(&r, &mut 0).unwrap();
    assert_eq!(log_state(&r), LogfileState::Empty);
    // The power has gone off in the middle of the very first record.
    let at = log(&r) + HEAD + 1024;
    r.0.lock().unwrap().0[at..at + 512].fill(0);
    open(&r, true).unwrap().close().unwrap();
    assert_eq!(log_state(&r), LogfileState::Empty);
}

#[test]
fn a_disk_with_an_empty_log_cut_anywhere_opens_whole() {
    let before = start_with_an_empty_log();
    let whole = disk(before.clone(), usize::MAX);
    work_with_rests(&whole, &mut 0).unwrap();
    let writes = usize::MAX - whole.0.lock().unwrap().1;
    for n in (0..writes).step_by(3) {
        let (r, mut safe) = (disk(before.clone(), n), 0);
        assert!(work_with_rests(&r, &mut safe).is_err(), "cut at {n} of {writes}");
        r.0.lock().unwrap().1 = usize::MAX;
        let mut v = open(&r, true).unwrap_or_else(|e| panic!("cut at {n} of {writes}: {e}"));
        assert_eq!(log_state(&r), LogfileState::Empty, "cut at {n}");
        let folder = v.find(ROOT, "папка").unwrap();
        assert!(
            v.list(folder).unwrap().len() >= 100 + safe,
            "cut at {n}: files are gone"
        );
        v.create(ROOT, "после", false).unwrap();
        v.close().unwrap();
        let report = fsck::check_io(&mut Disk::new(r, SIZE, 512).unwrap()).unwrap();
        assert!(
            !report.dirty && report.findings.is_empty(),
            "cut at {n}: {:?}",
            report.findings
        );
    }
}

/// A disk at rest in Windows and taken out without ejecting; the same if that computer only sleeps.
#[test]
fn a_disk_windows_has_open_is_only_read() {
    let r = disk(start(), usize::MAX);
    let at = log(&r);
    for page in [at, at + 4096] {
        let mut s = r.0.lock().unwrap();
        let area = page + usize::from(u16::from_le_bytes([s.0[page + 0x18], s.0[page + 0x19]]));
        assert_eq!(s.0[area + 0x0E] & 2, 2, "the mark of a closed log");
        s.0[area + 0x0E] &= !2;
    }
    assert_eq!(log_state(&r), LogfileState::Clean(CleanBecause::CheckpointOnly));
    let before = data(&r);
    assert!(open(&r, true).is_err());
    let disk = || Ok(Disk::new(r.clone(), SIZE, 512).unwrap());
    assert_eq!(Volume::open_as_it_may(disk).unwrap().1, Some(OnlyRead::NotClosed));
    // All its files are there, so nothing stands in the way of reading them.
    assert_eq!(Volume::open_to_read(disk).unwrap().1, None);
    // Now the log holds what has not reached the disk: some files may not be seen.
    for page in [at, at + 4096] {
        r.0.lock().unwrap().0[page + 0x10..page + 0x14].fill(9);
    }
    assert!(matches!(log_state(&r), LogfileState::Pending(_)));
    assert_eq!(Volume::open_to_read(disk).unwrap().1, Some(OnlyRead::NotClosed));
    r.0.lock().unwrap().0 = before;
    assert_eq!(Volume::open_to_read(disk).unwrap().1, None);
}

/// `convert` from FAT32 and a log made longer may leave it in several pieces. All that is asked of it is told all the same.
#[test]
fn a_log_in_pieces_is_read_too() {
    let r = disk(start(), usize::MAX);
    let mut v = open(&r, true).unwrap();
    v.create(ROOT, "до", false).unwrap();
    v.close().unwrap();
    mft_io::update_mft_record_io(&mut v.disk, 2, |b| {
        let a = attr_io::find_attribute(b, AttrType::Data, None).unwrap();
        let from = usize::from(a.non_resident_mapping_pairs_offset.unwrap());
        let whole = data_runs::decode_runs(&b[a.attr_offset + from..a.attr_offset + a.attr_length]).unwrap()[0].clone();
        let (mut first, mut second) = (whole.clone(), whole);
        first.length = 40;
        (second.starting_vcn, second.length) = (40, second.length - 40);
        second.lcn = second.lcn.map(|l| l + 40);
        let mut new = b[a.attr_offset..a.attr_offset + from].to_vec();
        new.extend(data_runs::encode_runs(&[first, second]).unwrap());
        new.resize(new.len().next_multiple_of(8), 0);
        let len = new.len() as u32;
        new[4..8].copy_from_slice(&len.to_le_bytes());
        attr_resize::replace_attribute(b, a.attr_offset, &new)
    })
    .unwrap();
    v.disk.commit().unwrap();
    drop(v);
    assert!(fsck::logfile_state_io(&mut Disk::new(r.clone(), SIZE, 512).unwrap()).is_err());
    let disk = || Ok(Disk::new(r.clone(), SIZE, 512).unwrap());
    assert_eq!(Volume::open_to_read(disk).unwrap().1, None);
    let at = log(&r);
    for page in [at, at + 4096] {
        r.0.lock().unwrap().0[page + 0x10..page + 0x14].fill(9);
    }
    assert_eq!(Volume::open_to_read(disk).unwrap().1, Some(OnlyRead::NotClosed));
}

#[test]
fn a_disk_open_only_for_reading_is_never_written() {
    let whole = disk(start_with_an_empty_log(), usize::MAX);
    work_with_rests(&whole, &mut 0).unwrap();
    let writes = usize::MAX - whole.0.lock().unwrap().1;
    for n in (0..writes).step_by(5) {
        let r = disk(start_with_an_empty_log(), n);
        assert!(work_with_rests(&r, &mut 0).is_err());
        let before = data(&r);
        r.0.lock().unwrap().1 = usize::MAX;
        let mut v = open(&r, false).unwrap();
        v.close().unwrap();
        v.close().unwrap();
        assert!(data(&r) == before, "cut at {n}: the disk was written");
    }
}
