//! Several names of one file: short 8.3 ones, second links, names that outgrow the record.

use fs_ntfs::attr_io::{self, AttrType};
use fs_ntfs::error::Kind;
use fs_ntfs::{fsck, index_io, mft_io, mkfs, write};
use ntfs_layer::disk::{Disk, Raw};
use ntfs_layer::volume::{Id, Volume, ROOT};

struct Ram(Vec<u8>);
impl Raw for Ram {
    fn read(&mut self, o: u64, b: &mut [u8]) -> Result<(), String> {
        b.copy_from_slice(&self.0[o as usize..o as usize + b.len()]);
        Ok(())
    }
    fn write(&mut self, o: u64, b: &[u8]) -> Result<(), String> {
        self.0[o as usize..o as usize + b.len()].copy_from_slice(b);
        Ok(())
    }
    fn barrier(&mut self) -> Result<(), String> {
        Ok(())
    }
}

/// The first folder of a new disk: record 24, used for the first time.
const DIR: Id = 24 | 1 << 48;
const LONG: &str = "Длинное имя.txt";
const SHORT: &str = "26F1~1.TXT";
const OTHER: &str = "другая ссылка.txt";

fn volume() -> Volume<Ram> {
    let size = 16 << 20;
    let mut d = Disk::new(Ram(vec![0; size]), size as u64, 512).unwrap();
    mkfs::format_filesystem(&mut d, size as u64, 4096, 1024, None, Some(1)).unwrap();
    d.commit().unwrap();
    let mut v = Volume::open(d, true).unwrap();
    // A folder of a few names keeps them in its record, where the test can change their kind.
    assert_eq!(v.create(ROOT, "папка", true).unwrap(), DIR);
    v
}

/// Set the kind of a name in the record and in the folder.
fn set_kind(v: &mut Volume<Ram>, name: &str, kind: u8) {
    let record = v.find(DIR, name).unwrap() & 0xffff_ffff_ffff;
    mft_io::update_mft_record_io(&mut v.disk, record, |r| {
        let want: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let at = attr_io::iter_attributes(r)
            .filter(|l| l.type_code == AttrType::FileName as u32)
            .filter_map(|l| attr_io::resident_value_start(&l))
            .find(|&at| r[at + 0x40] as usize * 2 == want.len() && r[at + 0x42..].starts_with(&want));
        r[at.expect("the name is in the record") + 0x41] = kind;
        Ok(())
    })
    .unwrap();
    mft_io::update_mft_record_io(&mut v.disk, DIR & 0xffff_ffff_ffff, |r| {
        let e = index_io::find_index_entry(r, name, None)
            .unwrap()
            .expect("the name is in the folder");
        r[e.record_offset + 0x10 + 0x41] = kind;
        Ok(())
    })
    .unwrap();
}

/// A file as Windows writes one on a disk with short names.
fn pair(v: &mut Volume<Ram>) -> Id {
    let id = v.create(DIR, LONG, false).unwrap();
    v.write(id, 0, b"text").unwrap();
    v.link(DIR, LONG, DIR, SHORT).unwrap();
    set_kind(v, LONG, 1);
    set_kind(v, SHORT, 2);
    id
}

/// The names of the file with their kinds, once the record and the folder agree about them.
fn names(v: &mut Volume<Ram>, one: &str) -> Vec<(String, u8)> {
    let mut all: Vec<_> = write::read_file_names_io(&mut v.disk, &format!("/папка/{one}"))
        .unwrap()
        .into_iter()
        .map(|n| (n.name, n.namespace))
        .collect();
    all.sort();
    let (_, dir) = mft_io::read_mft_record_io(&mut v.disk, DIR & 0xffff_ffff_ffff).unwrap();
    for (name, kind) in &all {
        if let Some(e) = index_io::find_index_entry(&dir, name, None).unwrap() {
            assert_eq!(
                dir[e.record_offset + 0x10 + 0x41],
                *kind,
                "{name}: the folder and the record differ"
            );
        }
    }
    let has = |kind| all.iter().any(|n| n.1 == kind);
    assert_eq!(has(1), has(2), "half of a pair is left: {all:?}");
    let report = fsck::check_io(&mut v.disk).unwrap();
    // Windows counts a short name among the links, and the check does not.
    let known = |f: &&fsck::CheckFinding| {
        has(2)
            && matches!(f, fsck::CheckFinding::LinkCountDrift { links, names, .. } if *links as usize == *names as usize + 1)
    };
    let bad: Vec<_> = report.findings.iter().filter(|f| !known(f)).collect();
    assert!(bad.is_empty(), "{bad:?}");
    all
}

fn text(v: &mut Volume<Ram>, name: &str) -> Vec<u8> {
    let id = v.find(DIR, name).unwrap();
    let mut buf = vec![0; 10_000];
    let n = v.read(id, 0, &mut buf).unwrap();
    buf[..n].to_vec()
}

fn both() -> Vec<(String, u8)> {
    vec![(SHORT.into(), 2), (LONG.into(), 1)]
}

#[test]
fn a_change_of_another_link_leaves_the_pair_alone() {
    let mut v = volume();
    pair(&mut v);
    v.link(DIR, LONG, DIR, OTHER).unwrap();
    v.rename(DIR, OTHER, DIR, "ещё одна.txt", false).unwrap();
    assert_eq!(names(&mut v, LONG).len(), 3);
    v.remove(DIR, "ещё одна.txt").unwrap();
    assert_eq!(names(&mut v, LONG), both());
}

#[test]
fn the_short_name_goes_with_the_long_one() {
    let mut v = volume();
    pair(&mut v);
    v.link(DIR, LONG, DIR, OTHER).unwrap();
    v.rename(DIR, LONG, DIR, "новое.txt", false).unwrap();
    assert_eq!(names(&mut v, OTHER).len(), 2);
    v.remove(DIR, "новое.txt").unwrap();
    assert_eq!(names(&mut v, OTHER).len(), 1);
    assert_eq!(text(&mut v, OTHER), b"text");
}

#[test]
fn the_short_name_itself_is_not_a_name_to_change() {
    let mut v = volume();
    pair(&mut v);
    assert_eq!(v.remove(DIR, SHORT).unwrap_err().kind(), Kind::NotFound);
    assert_eq!(
        v.rename(DIR, SHORT, DIR, "новое.txt", false).unwrap_err().kind(),
        Kind::NotFound
    );
    assert_eq!(names(&mut v, LONG), both());
}

#[test]
fn a_pair_beside_many_links_is_renamed_and_removed() {
    for remove in [false, true] {
        let mut v = volume();
        pair(&mut v);
        // More names than the record holds: they go on in other records.
        for i in 0..8 {
            v.link(DIR, LONG, DIR, &format!("{} {i}", "ссылка".repeat(12))).unwrap();
        }
        if remove {
            v.remove(DIR, LONG).unwrap();
        } else {
            v.rename(DIR, LONG, DIR, "новое.txt", false).unwrap();
        }
        let one = format!("{} 0", "ссылка".repeat(12));
        assert_eq!(names(&mut v, &one).len(), if remove { 8 } else { 9 });
        assert_eq!(text(&mut v, &one), b"text");
    }
}

#[test]
fn a_rename_over_the_same_file_changes_nothing() {
    let mut v = volume();
    pair(&mut v);
    v.link(DIR, LONG, DIR, OTHER).unwrap();
    v.rename(DIR, LONG, DIR, OTHER, true).unwrap();
    v.rename(DIR, LONG, DIR, LONG, true).unwrap();
    assert_eq!(names(&mut v, LONG).len(), 3);
    // Only the case of the letters differs: that is a new name.
    v.rename(DIR, OTHER, DIR, "Другая ссылка.txt", false).unwrap();
    assert!(names(&mut v, LONG).iter().any(|n| n.0 == "Другая ссылка.txt"));
}

#[test]
fn a_file_stays_open_while_it_has_a_name() {
    let mut v = volume();
    let id = v.create(DIR, LONG, false).unwrap();
    v.link(DIR, LONG, DIR, OTHER).unwrap();
    v.remove(DIR, LONG).unwrap();
    v.write(id, 0, b"more").unwrap();
    assert_eq!(text(&mut v, OTHER), b"more");
    v.remove(DIR, OTHER).unwrap();
    assert_eq!(v.write(id, 0, b"gone").unwrap_err().kind(), Kind::NotFound);
}

/// The content of a small file lies in its record and leaves no room there for a longer name.
#[test]
fn a_small_file_takes_a_longer_name() {
    let mut v = volume();
    let content = [7; 700];
    let folder = v.create(ROOT, "другая", true).unwrap();
    for (i, name) in ["a", "b", "c"].iter().enumerate() {
        let id = v.create(DIR, name, false).unwrap();
        v.write(id, 0, &content).unwrap();
        let long = format!("{} {i}", "длинное имя ".repeat(15));
        match i {
            0 => v.rename(DIR, name, DIR, &long, false).unwrap(),
            1 => v.link(DIR, name, DIR, &long).unwrap(),
            _ => {
                v.rename(DIR, name, folder, &long, false).unwrap();
                v.rename(folder, &long, DIR, &long, false).unwrap();
            }
        }
        assert_eq!(text(&mut v, &long), content);
        names(&mut v, &long);
    }
}

/// A file that only looks like a record of the file table goes to the disk like any other.
#[test]
fn a_file_that_looks_like_a_record_is_content() {
    let mut v = volume();
    let mut content = vec![1; 1024];
    content[..4].copy_from_slice(b"FILE");
    let id = v.create(DIR, "похож", false).unwrap();
    v.write(id, 0, &content).unwrap();
    v.sync().unwrap();
    assert_eq!(text(&mut v, "похож"), content);
}

/// Only the long half of a pair is tied to its short name: another link moves freely.
#[test]
fn another_link_of_a_pair_moves_to_another_folder() {
    let mut v = volume();
    pair(&mut v);
    v.link(DIR, LONG, DIR, OTHER).unwrap();
    let folder = v.create(ROOT, "другая", true).unwrap();
    v.rename(DIR, OTHER, folder, OTHER, false).unwrap();
    assert_eq!(names(&mut v, LONG).len(), 3);
}

/// The record is full of names, and the content is too short to make room by moving out.
#[test]
fn a_short_file_with_many_names_takes_a_longer_one() {
    let mut refused = Vec::new();
    for size in [0, 1, 30, 60, 100, 300] {
        for names in 1..8 {
            let mut v = volume();
            let id = v.create(DIR, "короткое", false).unwrap();
            v.write(id, 0, &vec![7; size]).unwrap();
            for i in 0..names {
                v.link(DIR, "короткое", DIR, &format!("{} {i}", "имя ".repeat(20)))
                    .unwrap();
            }
            let long = "длинное ".repeat(20) + "имя";
            if let Err(e) = v.rename(DIR, "короткое", DIR, &long, false) {
                refused.push(format!("{size} bytes, {names} names: {e}"));
                continue;
            }
            let id = v.find(DIR, &long).unwrap();
            let mut b = vec![0; size + 1];
            assert_eq!(v.read(id, 0, &mut b).unwrap(), size);
            assert!(b[..size].iter().all(|b| *b == 7));
            v.close().unwrap();
            let report = fsck::check_io(&mut v.disk).unwrap();
            assert!(
                report.findings.is_empty(),
                "{size} bytes, {names} names: {:?}",
                report.findings
            );
        }
    }
    assert!(refused.is_empty(), "{refused:?}");
}

/// Names of all lengths come, change and go, so every node of the folder is full at some moment.
#[test]
fn a_folder_with_names_of_all_lengths_refuses_nothing() {
    let mut refused = Vec::new();
    for seed in 1..=12u64 {
        let mut x = seed * 7919;
        let mut dice = |n: u64| {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (x >> 33) % n
        };
        let mut v = volume();
        let mut all: Vec<String> = Vec::new();
        for i in 0..1500 {
            let new = format!(
                "{}{i}",
                "имя".repeat(dice(if seed % 3 == 0 { 70 } else { 20 }) as usize)
            );
            let one = dice(all.len().max(1) as u64) as usize;
            // The folder grows, then only shrinks.
            let (what, done) = match dice(if i < 700 { 6 } else { 2 }) {
                _ if all.is_empty() => ("create", v.create(DIR, &new, false).map(|_| all.push(new.clone()))),
                0 => ("remove", v.remove(DIR, &all[one]).map(|()| drop(all.swap_remove(one)))),
                1 | 2 => (
                    "rename",
                    v.rename(DIR, &all[one], DIR, &new, false)
                        .map(|()| all[one] = new.clone()),
                ),
                _ => ("create", v.create(DIR, &new, false).map(|_| all.push(new.clone()))),
            };
            if let Err(e) = done {
                refused.push(format!("seed {seed}, {i}, {what}, {} names: {e}", all.len()));
            }
        }
        let mut there: Vec<_> = v.list(DIR).unwrap().into_iter().map(|e| e.name).collect();
        there.sort();
        all.sort();
        assert!(there == all, "seed {seed}");
        v.close().unwrap();
        let report = fsck::check_io(&mut v.disk).unwrap();
        assert!(report.findings.is_empty(), "seed {seed}: {:?}", report.findings);
    }
    assert!(
        refused.is_empty(),
        "{} refused, first {:?}",
        refused.len(),
        &refused[..refused.len().min(5)]
    );
}
