//! A new NTFS volume on a disk that held something else.

use fs_ntfs::attr_io::AttrType;
use ntfs_layer::disk::{Disk, Raw};
use ntfs_layer::format::format;
use ntfs_layer::volume::{Volume, ROOT};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Every write in order; blocks never written read as old data. The last number is bytes read.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<(HashMap<u64, Vec<u8>>, Vec<(u64, usize)>, Vec<usize>, usize)>>);
const BLOCK: usize = 512;
const OLD: u8 = 0xE5;

impl Raw for Log {
    fn read(&mut self, o: u64, b: &mut [u8]) -> Result<(), String> {
        let mut s = self.0.lock().unwrap();
        s.3 += b.len();
        for (i, c) in b.chunks_mut(BLOCK).enumerate() {
            match s.0.get(&(o / BLOCK as u64 + i as u64)) {
                Some(d) => c.copy_from_slice(d),
                None => c.fill(OLD),
            }
        }
        Ok(())
    }
    fn write(&mut self, o: u64, b: &[u8]) -> Result<(), String> {
        assert!(o % BLOCK as u64 == 0 && b.len() % BLOCK == 0, "not whole sectors");
        let mut s = self.0.lock().unwrap();
        for (i, c) in b.chunks(BLOCK).enumerate() {
            s.0.insert(o / BLOCK as u64 + i as u64, c.to_vec());
        }
        s.1.push((o, b.len()));
        Ok(())
    }
    fn barrier(&mut self) -> Result<(), String> {
        let mut s = self.0.lock().unwrap();
        let n = s.1.len();
        s.2.push(n);
        Ok(())
    }
}

#[test]
fn a_formatted_disk_opens_empty_and_takes_files() {
    let (log, size) = (Log::default(), 64 << 20);
    format(log.clone(), size, 512, "Флешка Ёж").unwrap();
    let mut v = Volume::open(Disk::new(log.clone(), size, 512).unwrap(), true).unwrap();
    let info = v.info().unwrap();
    assert_eq!((info.label.as_str(), info.block), ("Флешка Ёж", 4096));
    assert!(
        info.total > size - 8192 && info.free > size - (8 << 20),
        "{} of {}",
        info.free,
        info.total
    );
    assert!(v.list(ROOT).unwrap().is_empty());
    for i in 0..300 {
        let id = v.create(ROOT, &format!("Файл {i}.txt"), false).unwrap();
        v.write(id, 0, &vec![i as u8; i * 100]).unwrap();
    }
    v.close().unwrap();
    let mut d = Disk::new(log, size, 512).unwrap();
    let report = fs_ntfs::fsck::check_io(&mut d).unwrap();
    assert!(report.findings.is_empty() && !report.dirty, "{:?}", report.findings);
}

/// Pulled out in the middle, the disk must not look like a whole one: neither old nor new.
#[test]
fn the_first_sector_is_erased_first_and_written_last() {
    let (log, size) = (Log::default(), 64 << 20);
    format(log.clone(), size, 512, "").unwrap();
    let s = log.0.lock().unwrap();
    let first: Vec<usize> = (0..s.1.len()).filter(|&i| s.1[i].0 == 0).collect();
    assert_eq!(first, [0, s.1.len() - 1], "writes to the first sector");
    assert!(
        s.2.contains(&2) && s.2.contains(&(s.1.len() - 1)),
        "a barrier after the erasing and before the end"
    );
    assert_eq!(*s.2.last().unwrap(), s.1.len(), "and at the end");
    // The last sectors hold no old file system either.
    let end = size / BLOCK as u64;
    assert!((end - 128..end - 1).all(|i| s.0[&i].iter().all(|&b| b == 0)));
}

#[test]
fn what_cannot_be_done_is_refused_before_the_first_write() {
    let log = Log::default();
    let long = "д".repeat(33);
    for (size, sector, label) in [(64 << 20, 4096, ""), (1 << 20, 512, ""), (64 << 20, 512, long.as_str())] {
        assert!(format(log.clone(), size, sector, label).is_err());
    }
    assert!(log.0.lock().unwrap().1.is_empty());
}

/// Windows keeps the length of the map of used blocks a multiple of 8 bytes and the bits past the
/// end of the disk set; chkdsk calls anything else an error.
#[test]
fn the_map_of_used_blocks_is_as_windows_keeps_it() {
    for blocks in [16384, 16385, 16384 - 16, 16384 + 7, 16384 + 63] {
        let (log, size) = (Log::default(), blocks * 4096);
        format(log.clone(), size, 512, "").unwrap();
        let mut d = Disk::new(log, size, 512).unwrap();
        let map = fs_ntfs::read::read_attribute_value(&mut d, 6, AttrType::Data, None).unwrap();
        assert_eq!(map.len() as u64, blocks.div_ceil(64) * 8, "{blocks} blocks");
        assert!(
            (blocks..map.len() as u64 * 8).all(|b| map[b as usize / 8] >> (b % 8) & 1 == 1),
            "{blocks} blocks"
        );
    }
}

/// A wrong descriptor costs nobody a file: this one is not a disk.
#[test]
#[cfg(target_os = "macos")]
fn only_a_disk_is_formatted_from_swift() {
    use std::os::fd::AsRawFd;
    let path = std::env::temp_dir().join(format!("disks-{}", std::process::id()));
    std::fs::write(&path, [7; 100_000]).unwrap();
    let file = std::fs::File::options().read(true).write(true).open(&path).unwrap();
    let mut why = [0 as std::ffi::c_char; 200];
    let done = unsafe {
        ntfs_layer::device::disks_format_ntfs(file.as_raw_fd(), 0, 64 << 20, 512, c"A".as_ptr(), why.as_mut_ptr(), 200)
    };
    let left = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(done == libc::EIO && left == [7; 100_000], "the file was written");
    let why = unsafe { std::ffi::CStr::from_ptr(why.as_ptr()) }.to_string_lossy();
    assert!(why.starts_with("not a disk"), "{why}");
}

/// The map of used blocks of a large disk is tens of megabytes, and a file is not worth reading it.
#[test]
fn a_large_disk_with_much_on_it_is_not_searched_from_the_start_every_time() {
    let (log, size) = (Log::default(), 1 << 40);
    format(log.clone(), size, 512, "").unwrap();
    let mut v = Volume::open(Disk::new(log.clone(), size, 512).unwrap(), true).unwrap();
    let large = v.create(ROOT, "large", false).unwrap();
    v.set_size(large, 600 << 30).unwrap();
    for i in 0..300 {
        if i == 10 {
            v.info().unwrap();
            log.0.lock().unwrap().3 = 0;
        }
        let id = v.create(ROOT, &format!("{i}"), false).unwrap();
        v.write(id, 0, &[7; 10_000]).unwrap();
        if i % 3 == 0 {
            v.remove(ROOT, &format!("{i}")).unwrap();
        }
        if i % 50 == 0 {
            v.sync().unwrap();
        }
        v.info().unwrap();
    }
    let read = log.0.lock().unwrap().3 >> 20;
    assert!(read < 16, "{read} MB were read");
    let free = v.info().unwrap().free / 4096;
    v.close().unwrap();
    let map = fs_ntfs::bitmap::locate_bitmap_io(&mut v.disk).unwrap();
    assert_eq!(free, fs_ntfs::bitmap::count_free_io(&mut v.disk, &map).unwrap());
}

/// Much is free, but nowhere a whole megabyte of it: that is found out once, not for every write.
#[test]
fn a_disk_in_small_pieces_is_not_searched_over_and_over() {
    let (log, size) = (Log::default(), 1u64 << 40);
    format(log.clone(), size, 512, "").unwrap();
    let mut d = Disk::new(log.clone(), size, 512).unwrap();
    let map = fs_ntfs::bitmap::locate_bitmap_io(&mut d).unwrap();
    drop(d);
    let at = map.runs[0].lcn.unwrap() * 4096;
    for piece in (at..at + size / 4096 / 8).step_by(1 << 16) {
        // One block of every 64 is taken.
        let mut bits = vec![0; 1 << 16];
        log.clone().read(piece, &mut bits).unwrap();
        bits.iter_mut().step_by(8).for_each(|b| *b |= 1);
        log.clone().write(piece, &bits).unwrap();
    }
    let mut v = Volume::open(Disk::new(log.clone(), size, 512).unwrap(), true).unwrap();
    let id = v.create(ROOT, "film", false).unwrap();
    v.write(id, 0, &[1; 1 << 20]).unwrap();
    log.0.lock().unwrap().3 = 0;
    for i in 1..20 {
        v.write(id, i << 20, &[1; 1 << 20]).unwrap();
    }
    let read = log.0.lock().unwrap().3 >> 20;
    assert!(read < 100, "{read} MB were read");
    // What is given back may make a whole one.
    v.set_size(id, 0).unwrap();
    v.sync().unwrap();
    v.write(id, 0, &[2; 1 << 20]).unwrap();
}

/// Files made one after another leave no holes between them.
#[test]
fn free_space_stays_in_one_piece() {
    let (log, size) = (Log::default(), 256 << 20);
    format(log.clone(), size, 512, "").unwrap();
    let mut v = Volume::open(Disk::new(log, size, 512).unwrap(), true).unwrap();
    for i in 0..4000 {
        v.create(ROOT, &format!("Документ {i}"), false).unwrap();
    }
    v.close().unwrap();
    let map = fs_ntfs::bitmap::locate_bitmap_io(&mut v.disk).unwrap();
    let bits = fs_ntfs::bitmap::read_range_io(&mut v.disk, &map, 0, map.total_bits).unwrap();
    let free = |i: u64| bits[i as usize / 8] >> (i % 8) & 1 == 0;
    let pieces = (1..map.total_bits).filter(|&i| free(i) && !free(i - 1)).count();
    assert!(pieces < 8, "{pieces} pieces");
}
