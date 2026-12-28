//! Files in many pieces, files whose record is full, disks with no room.

use fs_ntfs::attr_io::{self, AttrType};
use fs_ntfs::{fsck, index_io, mft_io, mkfs, write};
use ntfs_layer::disk::{Disk, Raw};
use ntfs_layer::volume::{Id, Volume, ROOT};
use std::sync::{Arc, Mutex};

const RECORD: u64 = 0xffff_ffff_ffff;
const SIZE: u64 = 16 << 20;

#[derive(Clone)]
struct Ram(Arc<Mutex<Vec<u8>>>);
impl Raw for Ram {
    fn read(&mut self, o: u64, b: &mut [u8]) -> Result<(), String> {
        b.copy_from_slice(&self.0.lock().unwrap()[o as usize..o as usize + b.len()]);
        Ok(())
    }
    fn write(&mut self, o: u64, b: &[u8]) -> Result<(), String> {
        self.0.lock().unwrap()[o as usize..o as usize + b.len()].copy_from_slice(b);
        Ok(())
    }
    fn barrier(&mut self) -> Result<(), String> {
        Ok(())
    }
}

fn volume() -> (Volume<Ram>, Ram) {
    let ram = Ram(Arc::new(Mutex::new(vec![0; SIZE as usize])));
    let mut d = Disk::new(ram.clone(), SIZE, 512).unwrap();
    mkfs::format_filesystem(&mut d, SIZE, 4096, 1024, None, Some(1)).unwrap();
    d.commit().unwrap();
    (Volume::open(d, true).unwrap(), ram)
}

fn whole(v: &mut Volume<Ram>, why: &str) {
    v.sync().unwrap();
    let report = fsck::check_io(&mut v.disk).unwrap();
    assert!(report.findings.is_empty(), "{why}: {:?}", report.findings);
}

/// Lets the file grow by `n` blocks, each in a piece of its own; returns what is in it.
fn in_pieces(v: &mut Volume<Ram>, id: Id, other: Id, from: usize, n: usize) -> Vec<u8> {
    let mut all = vec![0; from];
    for i in 0..n {
        let block = vec![(i % 250) as u8 + 1; 4096];
        v.write(id, all.len() as u64, &block)
            .unwrap_or_else(|e| panic!("piece {i}: {e}"));
        v.write(other, i as u64 * 4096, &block).unwrap();
        all.extend(block);
    }
    all
}

fn content(v: &mut Volume<Ram>, id: Id, len: usize) -> Vec<u8> {
    let (mut b, mut at) = (vec![0; len + 1], 0);
    while let n @ 1.. = v.read(id, at as u64, &mut b[at..]).unwrap() {
        at += n;
    }
    b.truncate(at);
    b
}

/// A file with `links` more names in its record, which leave little room there.
fn crowded(v: &mut Volume<Ram>, links: usize) -> (Id, Id) {
    let id = v.create(ROOT, "файл", false).unwrap();
    for i in 0..links {
        v.link(ROOT, "файл", ROOT, &format!("{} ещё одно имя {i}", "ж".repeat(9 * i)))
            .unwrap();
    }
    (id, v.create(ROOT, "сосед", false).unwrap())
}

#[test]
fn a_file_with_a_full_record_grows_in_pieces_and_far_from_its_end() {
    for links in 0..9 {
        let (mut v, _) = volume();
        let (id, other) = crowded(&mut v, links);
        let all = in_pieces(&mut v, id, other, 0, 230);
        assert!(content(&mut v, id, all.len()) == all, "{links} links");
        whole(&mut v, &format!("{links} links"));

        let (mut v, _) = volume();
        let (id, _) = crowded(&mut v, links);
        v.write(id, 0, b"start").unwrap();
        v.write(id, 9000, b"far")
            .unwrap_or_else(|e| panic!("{links} links: {e}"));
        let mut all = vec![0; 9003];
        all[..5].copy_from_slice(b"start");
        all[9000..].copy_from_slice(b"far");
        assert!(content(&mut v, id, all.len()) == all, "{links} links");
        whole(&mut v, &format!("{links} links, far"));
    }
}

/// Windows may keep more blocks for a file than its size asks for.
#[test]
fn a_file_with_blocks_to_spare_grows_inside_them() {
    let (mut v, _) = volume();
    let id = v.create(ROOT, "файл", false).unwrap();
    v.write(id, 0, &[1; 40_000]).unwrap();
    v.write(id, 0, &[1; 5000]).unwrap();
    mft_io::update_mft_record_io(&mut v.disk, id & RECORD, |r| {
        let a = attr_io::find_attribute(r, AttrType::Data, None).unwrap().attr_offset;
        for field in [0x30, 0x38] {
            r[a + field..a + field + 8].copy_from_slice(&5000u64.to_le_bytes());
        }
        Ok(())
    })
    .unwrap();
    v.write(id, 5000, &[2; 100]).unwrap();
    let all = content(&mut v, id, 5100);
    assert!(all.len() == 5100 && all[5000..] == [2; 100]);
    whole(&mut v, "after growing");
}

#[test]
fn a_long_file_is_cut_on_a_full_disk() {
    let (mut v, _) = volume();
    let (id, other) = (
        v.create(ROOT, "длинный", false).unwrap(),
        v.create(ROOT, "сосед", false).unwrap(),
    );
    in_pieces(&mut v, id, other, 0, 1000);
    let mut i = 0;
    while v
        .create(ROOT, &format!("ещё {i}"), false)
        .and_then(|f| v.write(f, 0, &[1; 700]))
        .is_ok()
    {
        i += 1;
        assert!(i < 20_000, "the disk does not fill up");
    }
    let last = v.create(ROOT, "остаток", false);
    if let Ok(f) = last {
        let mut at = 0;
        while v.write(f, at, &[1; 4096]).is_ok() {
            at += 4096;
        }
    }
    v.set_size(id, 4096).unwrap();
    v.set_size(id, 0).unwrap();
    whole(&mut v, "after cutting");
}

#[test]
fn a_file_with_hundreds_of_names_takes_more() {
    let (mut v, _) = volume();
    let folder = v.create(ROOT, "папка", true).unwrap();
    v.create(folder, "файл", false).unwrap();
    for i in 0..400 {
        let name = format!("{} {i:03}", "длинное имя ".repeat(i % 12));
        v.link(folder, "файл", folder, &name)
            .unwrap_or_else(|e| panic!("name {i}: {e}"));
    }
    whole(&mut v, "400 names");
}

/// Its list of pieces fills the record, and the longer name goes to another one.
#[test]
fn a_file_in_many_pieces_takes_a_longer_name() {
    let mut refused = Vec::new();
    for pieces in [100, 150, 170, 185, 195, 210, 400] {
        let (mut v, _) = volume();
        let (id, other) = (v.create(ROOT, "a", false).unwrap(), v.create(ROOT, "b", false).unwrap());
        let all = in_pieces(&mut v, id, other, 0, pieces);
        let long = "длинное имя ".repeat(15) + "a";
        if let Err(e) = v.rename(ROOT, "a", ROOT, &long, false) {
            refused.push(format!("{pieces}: {e}"));
            continue;
        }
        assert!(content(&mut v, id, all.len()) == all, "{pieces} pieces");
        whole(&mut v, &format!("{pieces} pieces"));
    }
    assert!(refused.is_empty(), "{refused:?}");
}

/// Folders inside each other, as a broken disk may have them, lead nowhere and not for ever.
#[test]
fn a_ring_of_folders_is_not_walked_for_ever() {
    let (mut v, ram) = volume();
    let a = v.create(ROOT, "a", true).unwrap();
    let b = v.create(a, "b", true).unwrap();
    let id = v.create(ROOT, "файл", false).unwrap();
    v.link(ROOT, "файл", b, "второе имя").unwrap();
    // The inner folder has the outer one in its list under a name of its own.
    v.create(b, "c", true).unwrap();
    mft_io::update_mft_record_io(&mut v.disk, b & RECORD, |r| {
        let entry = index_io::find_index_entry(r, "c", None)?.unwrap();
        r[entry.record_offset..entry.record_offset + 8].copy_from_slice(&a.to_le_bytes());
        Ok(())
    })
    .unwrap();
    mft_io::update_mft_record_io(&mut v.disk, a & RECORD, |r| {
        let name = attr_io::iter_attributes(r)
            .find(|l| l.type_code == AttrType::FileName as u32)
            .unwrap();
        let at = attr_io::resident_value_start(&name).unwrap();
        r[at..at + 8].copy_from_slice(&b.to_le_bytes());
        Ok(())
    })
    .unwrap();
    v.close().unwrap();
    let mut v = Volume::open(Disk::new(ram, SIZE, 512).unwrap(), true).unwrap();
    assert_eq!(v.find(ROOT, "файл").unwrap(), id);
    let (done, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        v.remove(ROOT, "файл").unwrap();
        let lost = v.write(id, 0, b"text").is_err();
        // Whoever opens them one by one comes back to the first, for ever; the first one does not know its name in the root.
        let first = v.find(ROOT, "a");
        assert!(first
            .and_then(|a| (0..9).try_fold(a, |up, i| v.find(up, ["b", "c"][i % 2])))
            .is_err());
        done.send(lost).unwrap();
    });
    assert!(wait
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("it goes round for ever"));
}

/// Blocks that lie side by side are read at once. From any place and of any length it has to be what was written, over the ends of
/// pieces and past the end of what has been written.
#[test]
fn any_part_of_a_file_reads_the_same() {
    let (mut v, _) = volume();
    let (id, other) = (
        v.create(ROOT, "файл", false).unwrap(),
        v.create(ROOT, "сосед", false).unwrap(),
    );
    let mut all: Vec<u8> = Vec::new();
    // Pieces of 1, 9, 17… blocks with somebody else's between them.
    for i in 0..8 {
        let piece: Vec<u8> = (0..(1 + i * 8) * 4096)
            .map(|n| ((n / 7 + i * 31) % 251) as u8)
            .collect();
        v.write(id, all.len() as u64, &piece).unwrap();
        v.write(other, i as u64 * 4096, &[9; 4096]).unwrap();
        v.sync().unwrap();
        all.extend(piece);
    }
    // Windows notes how much of a file has been written; what lies behind that is of somebody else and reads as zeros.
    v.sync().unwrap();
    let written = all.len() - 50_000;
    mft_io::update_mft_record_io(&mut v.disk, id & RECORD, |r| {
        let at = attr_io::find_attribute(r, AttrType::Data, None).unwrap().attr_offset + 0x38;
        r[at..at + 8].copy_from_slice(&(written as u64).to_le_bytes());
        Ok(())
    })
    .unwrap();
    v.forget_all();
    all[written..].fill(0);
    let mut dice = 7u64;
    let mut roll = |n: usize| {
        dice = dice
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (dice >> 33) as usize % n
    };
    for _ in 0..3000 {
        let at = roll(all.len() + 5000);
        let most = [20, 5000, 300_000][roll(3)];
        let mut b = vec![0xEE; 1 + roll(most)];
        let n = v.read(id, at as u64, &mut b).unwrap();
        let want = &all[at.min(all.len())..(at + b.len()).min(all.len())];
        assert!(b[..n] == *want, "{} bytes from {at}", b.len());
    }
    whole(&mut v, "after that");
}

/// A large file of OneDrive that has come whole may lie in many pieces.
#[test]
fn a_file_of_onedrive_in_many_pieces_is_here() {
    let (mut v, _) = volume();
    let (id, other) = (
        v.create(ROOT, "видео.mov", false).unwrap(),
        v.create(ROOT, "сосед", false).unwrap(),
    );
    let all = in_pieces(&mut v, id, other, 0, 700);
    v.sync().unwrap();
    let (_, r) = mft_io::read_mft_record_io(&mut v.disk, id & RECORD).unwrap();
    assert!(attr_io::find_attribute(&r, AttrType::AttributeList, None).is_some());
    write::write_reparse_point_io(&mut v.disk, "/видео.mov", 0x9000_601A, &[1; 16]).unwrap();
    let mut seen = Vec::new();
    v.look(ROOT, |i| seen.push((i.name, i.replaced))).unwrap();
    seen.sort();
    assert_eq!(seen, [("видео.mov".to_string(), false), ("сосед".to_string(), false)]);
    assert!(content(&mut v, id, all.len()) == all);
}
