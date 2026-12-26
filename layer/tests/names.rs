//! Several names of one file: short 8.3 ones, second links, names that outgrow the record.

use fs_ntfs::attr_io::{self, AttrType};
use fs_ntfs::error::Kind;
use fs_ntfs::{fsck, idx_block, index_io, mft_io, mkfs, write};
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

/// Another name of the same length, put there past the engine, as Linux makes one.
fn write_name(v: &mut Volume<Ram>, name: &str, new: &str) {
    let record = v.find(DIR, name).unwrap() & 0xffff_ffff_ffff;
    let bytes = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
    let (old, new) = (bytes(name), bytes(new));
    let change = |r: &mut [u8]| {
        let at = r.windows(old.len()).position(|w| w == old).expect("the name is there");
        r[at..at + new.len()].copy_from_slice(&new);
        Ok(())
    };
    mft_io::update_mft_record_io(&mut v.disk, record, change).unwrap();
    mft_io::update_mft_record_io(&mut v.disk, DIR & 0xffff_ffff_ffff, change).unwrap();
}

fn seen(v: &mut Volume<Ram>, folder: Id) -> Vec<(String, Id)> {
    let mut all = vec![];
    v.look(folder, |i| all.push((i.name, i.id))).unwrap();
    all.sort();
    all
}

fn content(v: &mut Volume<Ram>, id: Id) -> Vec<u8> {
    let mut buf = [0; 100];
    let n = v.read(id, 0, &mut buf).unwrap();
    buf[..n].to_vec()
}

/// For Linux these are two files, and the engine takes the first name that is the same but for the
/// size of letters. What was meant for one of them must never come to the other.
#[test]
fn of_two_names_in_other_letters_the_right_one_is_changed_or_none() {
    let twins = || {
        let mut v = volume();
        for (name, is_folder) in [("Aa", false), ("aB", false), ("Da", true), ("dB", true)] {
            let id = v.create(DIR, name, is_folder).unwrap();
            if !is_folder {
                v.write(id, 0, name.as_bytes()).unwrap();
            }
        }
        write_name(&mut v, "aB", "aA");
        write_name(&mut v, "dB", "dA");
        let all = seen(&mut v, DIR);
        assert_eq!(
            all.iter().map(|i| &i.0[..]).collect::<Vec<_>>(),
            ["Aa", "Da", "aA", "dA"]
        );
        (v, all)
    };
    let mut done = [0; 5];
    for (this, other) in [(0, 2), (2, 0)] {
        let (mut v, all) = twins();
        let ((name, id), (_, other_id)) = (&all[this], &all[other]);
        let was = content(&mut v, *other_id);
        v.recall(&[*id]).unwrap();
        done[0] += v.write(*id, 0, b"new").is_ok() as usize;
        assert_eq!(content(&mut v, *other_id), was, "a write to {name}");

        done[1] += v.set_attribute(*id, "tag", Some(b"1")).is_ok() as usize;
        assert!(
            v.attributes(*other_id).map_or(true, |a| a.is_empty()),
            "an attribute of {name}"
        );

        // Their dates are set by the number, so both are open to that.
        for (n, twin) in [&all[this], &all[other]].into_iter().enumerate() {
            let day = 132_000_000_000_000_000 + n as u64;
            let times = write::FileTimes {
                modification: Some(day),
                ..Default::default()
            };
            v.set_times(twin.1, times).unwrap();
            let (_, dir) = mft_io::read_mft_record_io(&mut v.disk, DIR & 0xffff_ffff_ffff).unwrap();
            let entry = dir.windows(8).position(|w| w == twin.1.to_le_bytes()).unwrap();
            assert_eq!(
                dir[entry + 0x20..entry + 0x28],
                day.to_le_bytes(),
                "the date of {}",
                twin.0
            );
        }

        done[2] += v.remove(DIR, name).is_ok() as usize;
        assert!(seen(&mut v, DIR).contains(&all[other]), "{name} is removed");

        let (mut v, all) = twins();
        done[3] += v.rename(DIR, &all[this].0, ROOT, "moved", false).is_ok() as usize;
        assert!(seen(&mut v, DIR).contains(&all[other]), "{} is moved", all[this].0);

        // The second way to lose one: something new comes in its place.
        let (mut v, all) = twins();
        v.create(ROOT, "x", false).unwrap();
        let _ = v.rename(ROOT, "x", DIR, &all[this].0, true);
        assert!(seen(&mut v, DIR).contains(&all[other]), "{} is replaced", all[this].0);

        let (mut v, all) = twins();
        let (folder, other_folder) = (all[this + 1].1, all[other + 1].1);
        v.recall(&[folder]).unwrap();
        done[4] += v.create(folder, "inside", false).is_ok() as usize;
        assert!(seen(&mut v, other_folder).is_empty(), "a file for {}", all[this + 1].0);
    }
    assert!(
        done.iter().all(|n| *n > 0),
        "the first of two is open to everything: {done:?}"
    );
}

/// After a cut another system may leave a name whose record belongs to another file by now.
#[test]
fn an_old_name_does_not_lead_to_the_file_that_has_its_record_now() {
    let mut v = volume();
    let [old, photo] = ["old", "photo"].map(|n| v.create(DIR, n, false).unwrap());
    v.write(photo, 0, b"photo").unwrap();
    mft_io::update_mft_record_io(&mut v.disk, DIR & 0xffff_ffff_ffff, |r| {
        let e = index_io::find_index_entry(r, "old", None).unwrap().unwrap();
        let there = photo & 0xffff_ffff_ffff | (old >> 48) + 1 << 48;
        r[e.record_offset..e.record_offset + 8].copy_from_slice(&there.to_le_bytes());
        Ok(())
    })
    .unwrap();
    let all = seen(&mut v, DIR);
    assert_eq!((&all[0].0[..], &all[1]), ("old", &("photo".to_string(), photo)));
    let mut buf = [0; 9];
    assert_eq!(v.read(all[0].1, 0, &mut buf).unwrap_err().kind(), Kind::NotFound);
    v.recall(&[all[0].1]).unwrap();
    assert!(v.write(all[0].1, 0, b"lost").is_err());
    assert_eq!(content(&mut v, photo), b"photo");
}

/// Windows moves the list of a crowded folder out of its first record, and the engine leaves the copies there alone.
#[test]
fn a_date_is_set_where_the_folder_keeps_its_list_elsewhere() {
    let mut v = volume();
    let id = v.create(DIR, "файл", false).unwrap();
    mft_io::update_mft_record_io(&mut v.disk, DIR & 0xffff_ffff_ffff, |r| {
        let list = attr_io::find_attribute(r, AttrType::IndexRoot, Some("$I30")).unwrap();
        r[list.attr_offset] = 0x91;
        Ok(())
    })
    .unwrap();
    let day = 132_000_000_000_000_000;
    let times = write::FileTimes {
        modification: Some(day),
        ..Default::default()
    };
    v.set_times(id, times).unwrap();
    assert_eq!(v.stat(id).unwrap().modified_nt, day);
}

/// Windows shows a folder by the copy of the dates that lies in it, until somebody opens the file.
#[test]
fn a_date_is_in_the_folder_too() {
    let mut v = volume();
    let day = |n: u64| 132_000_000_000_000_000 + n;
    for n in 0..300 {
        let id = v.create(DIR, &format!("файл {n}"), n % 7 == 0).unwrap();
        v.link(DIR, &format!("файл {n}"), ROOT, &format!("ссылка {n}")).ok();
        let times = write::FileTimes {
            creation: Some(day(n)),
            modification: Some(day(n) + 1),
            ..Default::default()
        };
        v.set_times(id, times).unwrap();
        if n % 10 == 1 {
            v.rename(DIR, &format!("файл {n}"), DIR, &format!("имя {n}"), false)
                .unwrap();
        }
        if n % 10 == 2 {
            v.create(DIR, "другой", n % 7 == 0).unwrap();
            v.rename(DIR, &format!("файл {n}"), DIR, "другой", true).unwrap();
            v.rename(DIR, "другой", ROOT, &format!("имя {n}"), false).unwrap();
        }
    }
    let up = v.create(ROOT, "папка с датой", true).unwrap();
    v.set_times(
        up,
        write::FileTimes {
            modification: Some(day(9)),
            ..Default::default()
        },
    )
    .unwrap();
    let mut found = 0;
    for folder in [DIR, ROOT] {
        let record = folder & 0xffff_ffff_ffff;
        let (_, root) = mft_io::read_mft_record_io(&mut v.disk, record).unwrap();
        let mut nodes = vec![root];
        let ia = idx_block::load_for_directory_io(&mut v.disk, record).unwrap();
        for vcn in ia.tree_block_vcns(&mut v.disk).unwrap() {
            nodes.push(idx_block::read_indx_block_io(&mut v.disk, &ia, vcn).unwrap());
        }
        for n in 0..300u64 {
            for name in ["ссылка", "файл", "имя"].map(|s| format!("{s} {n}")) {
                let entry = nodes.iter().enumerate().find_map(|(i, node)| {
                    let e = if i == 0 {
                        index_io::find_index_entry(node, &name, None)
                    } else {
                        index_io::find_entry_in_indx_block(node, &name, None)
                    };
                    e.unwrap().map(|e| &node[e.record_offset + 0x10..])
                });
                let Some(e) = entry else { continue };
                let time = |at: usize| u64::from_le_bytes(e[at..at + 8].try_into().unwrap());
                assert_eq!((time(0x08), time(0x10)), (day(n), day(n) + 1), "{name}");
                found += 1;
            }
        }
    }
    assert!(found > 500, "{found}");
    let report = fsck::check_io(&mut v.disk).unwrap();
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

/// Changes the folder wherever its list lies.
fn everywhere(v: &mut Volume<Ram>, change: impl Fn(&mut [u8])) {
    let dir = DIR & 0xffff_ffff_ffff;
    let put = |b: &mut [u8]| {
        change(b);
        Ok(())
    };
    mft_io::update_mft_record_io(&mut v.disk, dir, put).unwrap();
    let ia = idx_block::load_for_directory_io(&mut v.disk, dir).unwrap();
    for vcn in ia.tree_block_vcns(&mut v.disk).unwrap() {
        idx_block::update_indx_block_io(&mut v.disk, &ia, vcn, put).unwrap();
    }
}

/// The short name goes first, and the name that takes its place at the top of a large folder may be the same in other
/// letters: from then on the path leads there.
#[test]
fn a_file_with_a_short_name_goes_and_not_its_twin() {
    let units = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
    let place = |b: &[u8], name: &[u8]| b.windows(name.len()).position(|w| w == name);
    let (one, two, short) = ("Aa long.txt", "aA long.txt", "AALONG~1.TXT");
    let mut refused = 0;
    for (before, letters) in (0..40).flat_map(|n| [(n, 1), (n, 30), (n, 60), (n, 90)]) {
        let mut v = volume();
        for i in 0..before {
            v.create(DIR, &format!("A{i:03} {}", "x".repeat(letters)), false)
                .unwrap();
        }
        let id = v.create(DIR, one, false).unwrap();
        let other = v.create(DIR, "aA lonh.txt", false).unwrap();
        v.link(DIR, one, DIR, short).unwrap();
        for i in 0..40 {
            v.create(DIR, &format!("b{i:03} {}", "x".repeat(letters)), false)
                .unwrap();
        }
        let twin = |b: &mut [u8]| {
            if let Some(at) = place(b, &units("aA lonh.txt")) {
                b[at..at + units(two).len()].copy_from_slice(&units(two));
            }
        };
        let kinds = |b: &mut [u8]| {
            for (name, kind) in [(one, 1), (short, 2)] {
                if let Some(at) = place(b, &units(name)) {
                    b[at - 1] = kind;
                }
            }
        };
        for (id, change) in [(other, &twin as &dyn Fn(&mut [u8])), (id, &kinds)] {
            let put = |b: &mut [u8]| {
                change(b);
                Ok(())
            };
            mft_io::update_mft_record_io(&mut v.disk, id & 0xffff_ffff_ffff, put).unwrap();
            everywhere(&mut v, change);
        }
        for step in ["remove", "rename"] {
            let was = seen(&mut v, DIR);
            assert!(
                was.contains(&(one.into(), id)) && was.contains(&(two.into(), other)),
                "{before}: {was:?}"
            );
            let done = match step {
                "remove" => v.remove(DIR, one),
                _ => v.rename(DIR, one, ROOT, "moved", false),
            };
            let now = seen(&mut v, DIR);
            assert!(
                now.contains(&(two.into(), other)),
                "{before}, {step}: the other file is gone"
            );
            assert_eq!(
                now.contains(&(one.into(), id)),
                done.is_err(),
                "{before}, {step}: {done:?}"
            );
            if done.is_ok() {
                break;
            }
            refused += 1;
        }
    }
    assert!(refused > 0, "no folder came out as it has to be for this");
}

/// The same with the folder a file goes to: there are two in other letters, and the short name of the file stood behind them.
#[test]
fn a_file_moves_to_its_folder_and_not_to_the_twin() {
    let units = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
    let place = |b: &[u8], name: &[u8]| b.windows(name.len()).position(|w| w == name);
    let (file, short) = ("My Docs backup.txt", "MYDOCS~1.TXT");
    let mut refused = 0;
    for (before, letters) in (0..40).flat_map(|n| [(n, 1), (n, 30), (n, 60), (n, 90)]) {
        let mut v = volume();
        for i in 0..before {
            v.create(DIR, &format!("A{i:03} {}", "x".repeat(letters)), false)
                .unwrap();
        }
        let id = v.create(DIR, file, false).unwrap();
        let folders = ["mydocr", "MyDocs"].map(|n| v.create(DIR, n, true).unwrap());
        v.link(DIR, file, DIR, short).unwrap();
        for i in 0..40 {
            v.create(DIR, &format!("z{i:03} {}", "x".repeat(letters)), false)
                .unwrap();
        }
        let twin = |b: &mut [u8]| {
            if let Some(at) = place(b, &units("mydocr")) {
                b[at..at + 12].copy_from_slice(&units("mydocs"));
            }
        };
        let kinds = |b: &mut [u8]| {
            for (name, kind) in [(file, 1), (short, 2)] {
                if let Some(at) = place(b, &units(name)) {
                    b[at - 1] = kind;
                }
            }
        };
        for (id, change) in [(folders[0], &twin as &dyn Fn(&mut [u8])), (id, &kinds)] {
            let put = |b: &mut [u8]| {
                change(b);
                Ok(())
            };
            mft_io::update_mft_record_io(&mut v.disk, id & 0xffff_ffff_ffff, put).unwrap();
            everywhere(&mut v, change);
        }
        v.forget_all(); // the names have changed
        for to in folders {
            v.recall(&[DIR, to]).unwrap();
            let done = v.rename(DIR, file, to, "new", false);
            let there = folders.map(|f| seen(&mut v, f).len());
            let want = folders.map(|f| (done.is_ok() && f == to) as usize);
            assert_eq!(there, want, "{before}, {letters}: {done:?}");
            assert_eq!(seen(&mut v, DIR).iter().any(|i| i.1 == id), done.is_err());
            if done.is_ok() {
                break;
            }
            refused += 1;
        }
    }
    assert!(refused > 0, "no folder came out as it has to be for this");
}

/// One file with two names in other letters: the name that was asked for goes, or none.
#[test]
fn of_two_links_in_other_letters_the_right_one_goes_or_none() {
    for (ask, stays) in [("Aa", "aA"), ("aA", "Aa")] {
        for step in ["remove", "rename"] {
            let mut v = volume();
            v.create(DIR, "Aa", false).unwrap();
            v.link(DIR, "Aa", DIR, "aB").unwrap();
            write_name(&mut v, "aB", "aA");
            let done = match step {
                "remove" => v.remove(DIR, ask),
                _ => v.rename(DIR, ask, ROOT, "moved", false),
            };
            let now: Vec<_> = seen(&mut v, DIR).into_iter().map(|i| i.0).collect();
            assert!(now.contains(&stays.to_string()), "{step} {ask}: {now:?}, {done:?}");
            assert_eq!(
                now.contains(&ask.to_string()),
                done.is_err(),
                "{step} {ask}: {now:?}, {done:?}"
            );
        }
    }
}

/// macOS does not open a folder whose list is an empty block (seen 26.12.2026): with the last file gone it has to be as a new one.
#[test]
fn a_folder_left_without_files_is_as_a_new_one() {
    let shape = |v: &mut Volume<Ram>, folder: Id| {
        let (_, r) = mft_io::read_mft_record_io(&mut v.disk, folder & 0xffff_ffff_ffff).unwrap();
        let parts: Vec<_> = attr_io::iter_attributes(&r)
            .filter(|a| a.type_code > AttrType::FileName as u32)
            .map(|a| r[a.attr_offset..a.attr_offset + a.attr_length].to_vec())
            .collect();
        parts
    };
    for (files, attribute) in [(1, 0), (8, 0), (40, 0), (40, 300), (300, 0), (2000, 0)] {
        for step in ["remove", "move", "replace"] {
            let mut v = volume();
            let other = v.create(ROOT, "другая", true).unwrap();
            for i in 0..files {
                v.create(other, &format!("место для файла {i}"), false).unwrap();
            }
            let folder = v.create(ROOT, "папка с файлами", true).unwrap();
            if attribute > 0 {
                v.set_attribute(folder, "tag", Some(&vec![1; attribute])).unwrap();
            }
            v.sync().unwrap();
            let new = shape(&mut v, folder);
            for i in 0..files {
                v.create(folder, &format!("файл {i}"), false).unwrap();
            }
            for i in 0..files {
                let name = format!("файл {i}");
                match step {
                    "remove" => v.remove(folder, &name),
                    "move" => v.rename(folder, &name, DIR, &name, false),
                    _ => v.rename(folder, &name, other, &format!("место для файла {i}"), true),
                }
                .unwrap();
            }
            assert_eq!(shape(&mut v, folder), new, "{files}, {step}");
            v.sync().unwrap();
            let report = fsck::check_io(&mut v.disk).unwrap();
            assert!(report.findings.is_empty(), "{files}, {step}: {:?}", report.findings);
            // Once more, and once more nothing: not a block is lost.
            let free = v.info().unwrap().free;
            for i in 0..files {
                v.create(folder, &format!("снова {i}"), false).unwrap();
            }
            assert_eq!(seen(&mut v, folder).len(), files as usize);
            let report = fsck::check_io(&mut v.disk).unwrap();
            assert!(
                report.findings.is_empty(),
                "{files}, {step}, again: {:?}",
                report.findings
            );
            for i in 0..files {
                v.remove(folder, &format!("снова {i}")).unwrap();
            }
            v.sync().unwrap();
            assert!(
                step == "move" || v.info().unwrap().free == free,
                "{files}, {step}: blocks are lost"
            );
        }
    }
}
