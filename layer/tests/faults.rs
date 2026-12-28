//! What must not cost anybody a file: a batch too long for the journal, a disk that fails and
//! goes on, a damaged map of used places, a log that cannot be read.

use fs_ntfs::block_io::BlockIo;
use fs_ntfs::{bitmap, fsck, mft_io, mkfs, read as read_disk};
use ntfs_layer::disk::{Disk, Raw};
use ntfs_layer::format::format;
use ntfs_layer::volume::{Id, OnlyRead, Volume, ROOT};
use std::ops::Range;
use std::sync::{Arc, Mutex};

const SIZE: u64 = 16 << 20;

#[derive(Clone)]
struct State {
    data: Vec<u8>,
    /// How many writes the disk still takes.
    left: usize,
    /// It fails only once, and then goes on.
    once: bool,
    bad: Range<u64>,
    /// Every write, and an empty one for a barrier.
    log: Vec<(u64, Vec<u8>)>,
}

#[derive(Clone)]
struct Ram(Arc<Mutex<State>>);

impl Raw for Ram {
    fn read(&mut self, o: u64, b: &mut [u8]) -> Result<(), String> {
        let s = self.0.lock().unwrap();
        if s.bad.start < o + b.len() as u64 && o < s.bad.end {
            return Err("a bad sector".into());
        }
        b.copy_from_slice(&s.data[o as usize..o as usize + b.len()]);
        Ok(())
    }
    fn write(&mut self, o: u64, b: &[u8]) -> Result<(), String> {
        let mut s = self.0.lock().unwrap();
        if s.left == 0 {
            if s.once {
                s.left = usize::MAX;
            }
            return Err("the write failed".into());
        }
        s.left -= 1;
        s.log.push((o, b.to_vec()));
        s.data[o as usize..o as usize + b.len()].copy_from_slice(b);
        Ok(())
    }
    fn barrier(&mut self) -> Result<(), String> {
        self.0.lock().unwrap().log.push((0, Vec::new()));
        Ok(())
    }
}

impl Ram {
    fn new(data: Vec<u8>) -> Self {
        Ram(Arc::new(Mutex::new(State {
            data,
            left: usize::MAX,
            once: false,
            bad: 0..0,
            log: Vec::new(),
        })))
    }
    fn data(&self) -> Vec<u8> {
        self.0.lock().unwrap().data.clone()
    }
    fn power(&self, writes: usize, once: bool) {
        let mut s = self.0.lock().unwrap();
        (s.left, s.once) = (writes, once);
    }
    /// Runs `f` and tells how many writes it made.
    fn count(&self, f: impl FnOnce()) -> usize {
        self.power(usize::MAX, false);
        f();
        usize::MAX - self.0.lock().unwrap().left
    }
    fn open(&self, writable: bool) -> Result<Volume<Ram>, String> {
        self.open_by(512, writable)
    }
    fn open_by(&self, sector: u32, writable: bool) -> Result<Volume<Ram>, String> {
        Volume::open(Disk::new(self.clone(), SIZE, sector)?, writable).map_err(|e| e.to_string())
    }
}

fn empty() -> Ram {
    let r = Ram::new(vec![0; SIZE as usize]);
    format(r.clone(), SIZE, 512, "").unwrap();
    r
}

fn read(v: &mut Volume<Ram>, id: Id) -> Vec<u8> {
    let mut b = vec![0; v.stat(id).unwrap().size as usize];
    let mut at = 0;
    while at < b.len() {
        at += v.read(id, at as u64, &mut b[at..]).unwrap();
    }
    b
}

#[test]
fn a_batch_too_long_for_the_journal_leaves_files_whole() {
    const FILES: usize = 600;
    let start = empty();
    let mut v = start.open(true).unwrap();
    for i in 0..FILES {
        let id = v.create(ROOT, &format!("{i}"), false).unwrap();
        v.write(id, 0, &[b'a'; 1000]).unwrap();
    }
    v.close().unwrap();
    let whole = Ram::new(start.data());
    let mut v = whole.open(true).unwrap();
    for i in 0..FILES {
        let id = v.find(ROOT, &format!("{i}")).unwrap();
        v.write(id, 1000, &[b'b'; 3000]).unwrap();
    }
    v.close().unwrap();
    let log = std::mem::take(&mut whole.0.lock().unwrap().log);
    let (mut disk, mut tried) = (start.data(), 0);
    for (n, (at, bytes)) in log.iter().enumerate() {
        disk[*at as usize..*at as usize + bytes.len()].copy_from_slice(bytes);
        // The power goes off at every barrier and at some of the writes between them.
        if !bytes.is_empty() && n % 50 != 0 {
            continue;
        }
        let mut v = Ram::new(disk.clone())
            .open(true)
            .unwrap_or_else(|e| panic!("cut at {n}: {e}"));
        for i in 0..FILES {
            let id = v.find(ROOT, &format!("{i}")).unwrap();
            let b = read(&mut v, id);
            let good = b == [b'a'; 1000] || b.len() == 4000 && b[..1000] == [b'a'; 1000] && b[1000..] == [b'b'; 3000];
            assert!(good, "cut at {n}: file {i} is {} bytes nobody wrote", b.len());
        }
        tried += 1;
    }
    assert!(tried > 20, "{tried}");
}

#[test]
fn a_file_whose_place_is_marked_free_is_still_written() {
    let r = empty();
    let mut v = r.open(true).unwrap();
    let id = v.create(ROOT, "file", false).unwrap();
    v.write(id, 0, &[b'a'; 5000]).unwrap();
    v.close().unwrap();
    let at = r.data().windows(5000).position(|w| w == [b'a'; 5000]).unwrap() as u64;
    let mut d = Disk::new(r.clone(), SIZE, 512).unwrap();
    let map = bitmap::locate_bitmap_io(&mut d).unwrap();
    bitmap::free_io(&mut d, &map, at / 4096, 2).unwrap();
    d.commit().unwrap();

    let mut v = r.open(true).unwrap();
    let id = v.find(ROOT, "file").unwrap();
    v.write(id, 0, &[b'b'; 5000]).unwrap();
    v.close().unwrap();
    let mut v = r.open(false).unwrap();
    let id = v.find(ROOT, "file").unwrap();
    assert!(read(&mut v, id) == [b'b'; 5000], "the volume said the file was written");
}

#[test]
fn blocks_smaller_than_a_sector_are_only_read() {
    for block in [512, 1024, 2048] {
        let r = Ram::new(vec![0; SIZE as usize]);
        let mut d = Disk::new(r.clone(), SIZE, 512).unwrap();
        mkfs::format_filesystem(&mut d, SIZE, block, 1024, None, Some(1)).unwrap();
        d.commit().unwrap();
        let open = |writable| Volume::open(Disk::new(r.clone(), SIZE, 4096).unwrap(), writable);
        assert!(open(true).is_err(), "blocks of {block}");
        assert!(open(false).unwrap().list(ROOT).unwrap().is_empty());
        assert!(r.open(true).is_ok(), "sectors of 512 suit every block");
    }
}

#[test]
fn after_a_failed_write_no_place_gets_two_files() {
    let start = empty();
    let mut v = start.open(true).unwrap();
    let id = v.create(ROOT, "old", false).unwrap();
    v.write(id, 0, &[b'a'; 1000]).unwrap();
    v.close().unwrap();
    // The disk fails once while "old" gets longer; then "old" is cut and "other" is written.
    let work = |r: &Ram, fail: usize| {
        let mut v = r.open(true).unwrap();
        let id = v.find(ROOT, "old").unwrap();
        v.set_times(id, Default::default()).unwrap();
        v.sync().unwrap();
        r.power(fail, true);
        let mut failed = v.write(id, 0, &[b'a'; 300_000]).is_err();
        failed |= v.sync().is_err();
        r.power(usize::MAX, false);
        if failed {
            let _ = v.set_size(id, 1000);
            if let Ok(other) = v.create(ROOT, "other", false) {
                let _ = v.write(other, 0, &[b'b'; 300_000]);
            }
        }
        failed
    };
    let mut fail = 0;
    loop {
        let r = Ram::new(start.data());
        if !work(&r, fail) {
            break;
        }
        // The power goes off here: the volume was not closed.
        let mut v = r.open(true).unwrap_or_else(|e| panic!("failed at {fail}: {e}"));
        let id = v.find(ROOT, "old").unwrap();
        let b = read(&mut v, id);
        assert!(
            b.iter().all(|&b| b == b'a'),
            "failed at {fail}: the content of another file"
        );
        fail += 1;
    }
    assert!(fail > 5, "{fail}");
}

/// Record 3 and its copy tell whether the volume is closed; Windows compares them.
#[test]
fn a_cut_while_the_mark_goes_leaves_no_copy_behind() {
    [512, 4096].into_iter().for_each(cut_while_the_mark_goes);
}

fn cut_while_the_mark_goes(sector: u32) {
    let start = empty();
    let mut tried = 0;
    let work = |r: &Ram| {
        let Ok(mut v) = r.open_by(sector, true) else { return };
        if let Ok(id) = v.create(ROOT, "file", false) {
            let _ = v.write(id, 0, &[1; 3000]);
        }
        let _ = v.close();
    };
    let whole = Ram::new(start.data());
    let writes = whole.count(|| work(&whole));
    for n in 0..writes {
        let cut = Ram::new(start.data());
        cut.power(n, false);
        work(&cut);
        let again = Ram::new(cut.data());
        let open = again.count(|| drop(again.open_by(sector, true)));
        for m in 0..open {
            let r = Ram::new(cut.data());
            r.power(m, false);
            let _ = r.open_by(sector, true);
            r.power(usize::MAX, false);
            drop(
                r.open_by(sector, true)
                    .unwrap_or_else(|e| panic!("sector {sector}, cut at {n}, then at {m}: {e}")),
            );
            let report = fsck::check_io(&mut Disk::new(r, SIZE, 512).unwrap()).unwrap();
            assert!(
                !report.dirty && report.findings.is_empty(),
                "sector {sector}, cut at {n}, then at {m}: {:?}",
                report.findings
            );
            tried += 1;
        }
    }
    assert!(tried > 20, "{tried}");
}

#[test]
fn files_are_read_when_the_log_cannot_be() {
    let start = empty();
    let mut v = start.open(true).unwrap();
    let id = v.create(ROOT, "photo", false).unwrap();
    v.write(id, 0, &[b'a'; 9000]).unwrap();
    v.close().unwrap();
    let mut d = Disk::new(start.clone(), SIZE, 512).unwrap();
    let (params, _) = mft_io::read_mft_record_io(&mut d, 2).unwrap();
    let record = (params.mft_lcn * params.cluster_size + 2 * params.file_record_size) as usize;
    let look = |r: &Ram, what: &str| {
        let mut v = r.open(false).unwrap_or_else(|e| panic!("{what}: {e}"));
        let id = v.find(ROOT, "photo").unwrap();
        assert!(read(&mut v, id) == [b'a'; 9000], "{what}");
    };
    let log = start.data().windows(4).position(|w| w == b"RSTR").unwrap() as u64;
    for (what, at) in [("the first pages", log), ("our place", log + (16 << 10))] {
        let r = Ram::new(start.data());
        r.0.lock().unwrap().bad = at..at + 512;
        look(&r, what);
    }
    let torn = Ram::new(start.data());
    torn.0.lock().unwrap().data[record + 510] ^= 1;
    look(&torn, "a torn record of the log");
    let mut b = [0; 4];
    d.read_exact_at(record as u64, &mut b).unwrap();
    assert_eq!(&b, b"FILE", "the record was found");
}

/// Another program closed the disk after the power cut and worked with it, and does not know our
/// journal: what we had begun is its business no more.
#[test]
fn a_disk_somebody_else_has_closed_is_not_changed_by_the_journal() {
    let start = empty();
    let mut v = start.open(true).unwrap();
    v.create(ROOT, "old", false).unwrap();
    v.close().unwrap();
    let work = |r: &Ram| {
        let Ok(mut v) = r.open(true) else { return };
        for i in 0..5 {
            if let Ok(id) = v.create(ROOT, &format!("{i}"), false) {
                let _ = v.write(id, 0, &[1; 3000]);
            }
        }
        let _ = v.close();
    };
    let whole = Ram::new(start.data());
    let writes = whole.count(|| work(&whole));
    let mut tried = 0;
    for n in 0..writes {
        let r = Ram::new(start.data());
        r.power(n, false);
        work(&r);
        r.power(usize::MAX, false);
        let mut d = Disk::new(r.clone(), SIZE, 512).unwrap();
        if !fsck::clear_dirty_io(&mut d).unwrap() {
            continue;
        }
        d.commit().unwrap();
        let names = |v: &mut Volume<Ram>| v.list(ROOT).unwrap().into_iter().map(|e| e.name).collect::<Vec<_>>();
        let log = start.data().windows(4).position(|w| w == b"RSTR").unwrap() + (16 << 10);
        let mut bare = r.data();
        bare[log..log + (3 << 20)].fill(0);
        let seen = names(&mut Ram::new(bare).open(false).unwrap());
        assert_eq!(names(&mut r.open(true).unwrap()), seen, "cut at {n}");
        tried += 1;
    }
    assert!(tried > 5, "{tried}");
}

#[test]
fn a_cut_after_a_failed_write_leaves_the_disk_writable() {
    let start = empty();
    let mut v = start.open(true).unwrap();
    v.create(ROOT, "old", false).unwrap();
    v.close().unwrap();
    let work = |r: &Ram| {
        let Ok(mut v) = r.open(true) else { return };
        for i in 0..3 {
            if let Ok(id) = v.create(ROOT, &format!("{i}"), false) {
                let _ = v.write(id, 0, &[1; 3000]);
            }
            let _ = v.sync();
        }
    };
    let whole = Ram::new(start.data());
    let writes = whole.count(|| work(&whole));
    for fail in 0..writes {
        let r = Ram::new(start.data());
        r.power(fail, true);
        r.0.lock().unwrap().log.clear();
        work(&r);
        let log = std::mem::take(&mut r.0.lock().unwrap().log);
        // The power goes off at a barrier; of what was written after the last one some is lost.
        let (mut disk, mut last) = (start.data(), 0);
        let put =
            |disk: &mut Vec<u8>, w: &(u64, Vec<u8>)| disk[w.0 as usize..w.0 as usize + w.1.len()].copy_from_slice(&w.1);
        for n in 0..log.len() {
            if !log[n].1.is_empty() {
                continue;
            }
            for skip in last..n {
                let mut cut = disk.clone();
                (last..n).filter(|i| *i != skip).for_each(|i| put(&mut cut, &log[i]));
                if let Err(e) = Ram::new(cut).open(true) {
                    panic!("failed at {fail}, cut before the barrier {n} without the write {skip}: {e}");
                }
            }
            (last..n).for_each(|i| put(&mut disk, &log[i]));
            last = n + 1;
        }
    }
}

#[test]
fn a_record_that_points_outside_the_files_is_not_ours() {
    use ntfs_layer::journal::{Change, Journal, ANY};
    let start = empty();
    let log = start.data().windows(4).position(|w| w == b"RSTR").unwrap() as u64;
    for at in [0, SIZE, SIZE - 100, 8192 + 7, u64::MAX - 511] {
        let mut r = Ram::new(start.data());
        let mut journal = Journal::new(vec![(log, 3 << 20)], 512, &[0; 16]).unwrap();
        journal
            .write(
                &mut r,
                &[Change {
                    at,
                    new: vec![7; 512],
                    before: ANY,
                }],
            )
            .unwrap();
        assert!(journal.last(&mut r, SIZE).unwrap().is_none(), "{at}");
    }
}

/// The first records of the file table tell where everything is. The power goes off between the
/// two halves of one of them.
#[test]
fn a_torn_record_of_the_table_itself_is_mended() {
    let r = empty();
    let start = r.data();
    let mut d = Disk::new(r.clone(), SIZE, 512).unwrap();
    let boot = mft_io::read_boot_params_io(&mut d).unwrap();
    let table = boot.mft_lcn * boot.cluster_size;
    r.0.lock().unwrap().log.clear();
    let mut v = r.open(true).unwrap();
    for i in 0..400 {
        v.create(ROOT, &format!("{i}"), false).unwrap();
        if i % 50 == 0 {
            v.sync().unwrap();
        }
    }
    v.close().unwrap();
    let log = std::mem::take(&mut r.0.lock().unwrap().log);
    let (mut disk, mut tried) = (start, 0);
    for (at, bytes) in &log {
        let (from, to) = (*at as usize, *at as usize + bytes.len());
        for record in 0..4 {
            let half = (table + record * boot.file_record_size) as usize + 512;
            if from < half && half < to && disk[half..half + 512] != bytes[half - from..half - from + 512] {
                let mut cut = disk.clone();
                cut[from..half].copy_from_slice(&bytes[..half - from]);
                if let Err(e) = Ram::new(cut).open(true) {
                    panic!("record {record}: {e}");
                }
                tried += 1;
            }
        }
        disk[from..to].copy_from_slice(bytes);
    }
    assert!(tried > 1, "{tried}");
}

/// «Closed» is said only of a disk that has no mark: with it Windows would check the disk.
#[test]
fn a_disk_that_failed_is_not_called_closed() {
    let start = empty();
    let work = |r: &Ram| {
        let mut v = r.open(true).unwrap();
        let failed = v.create(ROOT, "a", false).and_then(|_| v.sync()).is_err();
        (failed, v.close().is_ok())
    };
    let whole = Ram::new(start.data());
    let writes = whole.count(|| assert_eq!(work(&whole), (false, true)));
    let mut failures = 0;
    for fail in 0..writes {
        let r = Ram::new(start.data());
        r.power(fail, true);
        let (failed, closed) = work(&r);
        failures += failed as usize;
        let marked = fsck::is_dirty_io(&mut Disk::new(r, SIZE, 512).unwrap()).unwrap();
        assert!(!(closed && marked), "failed at {fail}");
    }
    assert!(failures > 3, "{failures}");
}

/// The place of the mark cannot be read just when it is to go: the disk keeps it, and is not called closed the next time either.
#[test]
fn a_disk_whose_mark_cannot_go_is_never_called_closed() {
    let r = empty();
    let mut d = Disk::new(r.clone(), SIZE, 512).unwrap();
    let (boot, _) = mft_io::read_mft_record_io(&mut d, 3).unwrap();
    let first = boot.mft_lcn * boot.cluster_size + 3 * boot.file_record_size;
    let (copy, _) =
        fs_ntfs::read::nonresident_contiguous_disk_range(&mut d, 1, fs_ntfs::attr_io::AttrType::Data, None).unwrap();
    for (what, at) in [("the mark", first), ("its copy", copy + 3 * boot.file_record_size)] {
        let r = Ram::new(r.data());
        let mut v = r.open(true).unwrap();
        let id = v.create(ROOT, "a", false).unwrap();
        v.write(id, 0, &[7; 3000]).unwrap();
        v.sync().unwrap();
        r.0.lock().unwrap().bad = at..at + 512;
        let one = v.close().is_err();
        r.0.lock().unwrap().bad = 0..0;
        let dirty = || fsck::is_dirty_io(&mut Disk::new(r.clone(), SIZE, 512).unwrap()).unwrap();
        assert_eq!(one, dirty(), "{what}");
        assert_eq!(v.close().is_err(), one, "{what}: the second time");
        assert_eq!(one, dirty(), "{what}: the second time");
        drop(v);
        let mut v = r.open(true).unwrap();
        let id = v.find(ROOT, "a").unwrap();
        assert!(read(&mut v, id) == [7; 3000], "{what}");
    }
}

/// What tells that a disk is sound cannot be read: then it is not written to, but its files can be taken.
#[test]
fn a_disk_with_a_bad_place_is_opened_for_reading() {
    let r = empty();
    let mut v = r.open(true).unwrap();
    v.create(ROOT, "photo", false).unwrap();
    v.close().unwrap();
    drop(v);
    let mut d = Disk::new(r.clone(), SIZE, 512).unwrap();
    let map = fs_ntfs::bitmap::locate_bitmap_io(&mut d).unwrap();
    let map = map.runs[0].lcn.unwrap() * map.params.cluster_size;
    let (copy, _) =
        fs_ntfs::read::nonresident_contiguous_disk_range(&mut d, 1, fs_ntfs::attr_io::AttrType::Data, None).unwrap();
    for (what, at) in [("the map of blocks", map), ("the copy of the table", copy)] {
        r.0.lock().unwrap().bad = at..at + 512;
        let (mut v, why) =
            Volume::open_as_it_may(|| Ok(Disk::new(r.clone(), SIZE, 512)?)).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(why, Some(OnlyRead::Damaged), "{what}");
        assert_eq!(v.list(ROOT).unwrap().len(), 1, "{what}");
    }
}

/// Whichever write fails while the disk is being closed, the next change is not made on a disk that is called closed.
#[test]
fn after_a_failed_closing_the_next_change_marks_the_disk_again() {
    let start = empty();
    let work = |r: &Ram| {
        let mut v = r.open(true).unwrap();
        v.create(ROOT, "a", false).unwrap();
        v.sync().unwrap();
        v
    };
    let whole = Ram::new(start.data());
    let mut v = work(&whole);
    let writes = whole.count(|| v.close().unwrap());
    let mut failed = 0;
    for n in 0..writes {
        let r = Ram::new(start.data());
        let mut v = work(&r);
        r.power(n, true);
        failed += v.close().is_err() as usize;
        r.power(usize::MAX, false);
        v.create(ROOT, "b", false).unwrap();
        v.sync().unwrap();
        let dirty = fsck::is_dirty_io(&mut Disk::new(r.clone(), SIZE, 512).unwrap()).unwrap();
        assert!(dirty, "failed at {n}");
        drop(v);
        let mut v = r.open(true).unwrap_or_else(|e| panic!("failed at {n}: {e}"));
        assert_eq!(v.list(ROOT).unwrap().len(), 2, "failed at {n}");
    }
    assert!(failed > 0);
}

/// It has failed once and is sound: nobody is told that it was taken out without ejecting.
#[test]
fn a_disk_that_failed_for_a_moment_is_opened_for_writing() {
    let r = empty();
    let mut d = Disk::new(r.clone(), SIZE, 512).unwrap();
    let map = fs_ntfs::bitmap::locate_bitmap_io(&mut d).unwrap();
    let map = map.runs[0].lcn.unwrap() * map.params.cluster_size;
    let times = std::cell::Cell::new(0);
    let (mut v, why) = Volume::open_as_it_may(|| {
        r.0.lock().unwrap().bad = if times.replace(times.get() + 1) == 0 {
            map..map + 512
        } else {
            0..0
        };
        Ok(Disk::new(r.clone(), SIZE, 512)?)
    })
    .unwrap();
    assert_eq!(why, None);
    v.create(ROOT, "a", false).unwrap();
}

/// The place of the mark, or of its copy, cannot be read just when it is to be set: nothing of it stays behind on a disk that is
/// called closed.
#[test]
fn a_disk_whose_mark_could_not_be_set_is_told_of_as_it_is() {
    let start = empty();
    let mut d = Disk::new(start.clone(), SIZE, 512).unwrap();
    let (boot, _) = mft_io::read_mft_record_io(&mut d, 3).unwrap();
    let first = boot.mft_lcn * boot.cluster_size + 3 * boot.file_record_size;
    let (copy, _) =
        fs_ntfs::read::nonresident_contiguous_disk_range(&mut d, 1, fs_ntfs::attr_io::AttrType::Data, None).unwrap();
    for at in [first, copy + 3 * boot.file_record_size] {
        let r = Ram::new(start.data());
        let mut v = r.open(true).unwrap();
        r.0.lock().unwrap().bad = at..at + 512;
        let refused = v.create(ROOT, "a", false).is_err();
        r.0.lock().unwrap().bad = 0..0;
        let closed = v.close().is_ok();
        let dirty = fsck::is_dirty_io(&mut Disk::new(r.clone(), SIZE, 512).unwrap()).unwrap();
        assert!(!(closed && dirty), "at {at}: it is marked, and called closed");
        assert!(closed, "at {at}: nothing has been changed, refused: {refused}");
    }
}

/// Opened for reading, it does not take the disk any more when it is tried for writing again.
#[test]
fn a_disk_that_fails_now_and_then_still_gives_its_files() {
    let r = empty();
    let mut d = Disk::new(r.clone(), SIZE, 512).unwrap();
    let map = fs_ntfs::bitmap::locate_bitmap_io(&mut d).unwrap();
    let map = map.runs[0].lcn.unwrap() * map.params.cluster_size;
    let times = std::cell::Cell::new(0);
    let (mut v, why) = Volume::open_as_it_may(|| {
        // For writing, for reading, to find the reason, for writing again.
        r.0.lock().unwrap().bad = if times.replace(times.get() + 1) % 3 == 0 {
            map..map + 512
        } else {
            0..0
        };
        Ok(Disk::new(r.clone(), SIZE, 512)?)
    })
    .unwrap();
    assert_eq!((times.get(), why), (4, Some(OnlyRead::Damaged)));
    assert!(v.list(ROOT).is_ok());
}

#[test]
fn a_read_that_fails_once_does_not_cost_the_journal() {
    let r = empty();
    let mut v = r.open(true).unwrap();
    let id = v.create(ROOT, "a", false).unwrap();
    v.write(id, 0, &[1; 3000]).unwrap();
    v.sync().unwrap();
    v.create(ROOT, "b", false).unwrap();
    r.0.lock().unwrap().bad = 0..SIZE;
    assert!(v.sync().is_err());
    r.0.lock().unwrap().bad = 0..0;
    assert!(v.disk.journal.is_some());
    v.create(ROOT, "c", false).unwrap();
    v.sync().unwrap();
}

/// The log of Windows on this disk: where it is and how long.
fn log_of(r: &Ram) -> Range<usize> {
    let mut d = Disk::new(r.clone(), SIZE, 512).unwrap();
    let (at, len) =
        read_disk::nonresident_contiguous_disk_range(&mut d, 2, fs_ntfs::attr_io::AttrType::Data, None).unwrap();
    at as usize..(at + len) as usize
}

#[test]
fn a_disk_that_fails_while_the_log_is_made_empty_is_not_called_closed() {
    let (mut failed, start) = (0, empty());
    let log = log_of(&start);
    start.0.lock().unwrap().data[log].fill(0xFF);
    for left in 0..40 {
        let r = Ram::new(start.data());
        let mut v = r.open(true).unwrap();
        v.create(ROOT, "a", false).unwrap();
        r.power(left, true);
        let first = v.close();
        r.power(usize::MAX, false);
        failed += first.is_err() as usize;
        if v.close().is_ok() {
            let state = fsck::logfile_state_io(&mut Disk::new(r.clone(), SIZE, 512).unwrap()).unwrap();
            assert_eq!(state, fs_ntfs::logfile::LogfileState::Empty, "write {left} failed");
        }
    }
    assert!(failed > 3, "{failed}");
}

#[test]
fn a_place_of_the_log_that_cannot_be_read_is_not_its_end() {
    let r = empty();
    let log = log_of(&r);
    let why = || Volume::open_to_read(|| Ok(Disk::new(r.clone(), SIZE, 512)?)).unwrap().1;
    // Windows has it open, and its last pages tell whether all it had to do is done.
    for page in [log.start, log.start + 4096] {
        let mut s = r.0.lock().unwrap();
        let area = page + usize::from(u16::from_le_bytes([s.data[page + 0x18], s.data[page + 0x19]]));
        s.data[area + 0x0E] &= !2;
    }
    assert_eq!(why(), None);
    r.0.lock().unwrap().bad = log.start as u64 + 0x22000..log.start as u64 + 0x23000;
    assert_eq!(why(), Some(OnlyRead::Damaged));
}
