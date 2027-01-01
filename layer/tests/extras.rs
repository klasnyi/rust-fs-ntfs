//! Extended attributes, marks, symbolic links, the label, and names Windows does not take.

use fs_ntfs::error::Kind;
use fs_ntfs::write::file_attr::{HIDDEN, READONLY};
use fs_ntfs::{fsck, index_io, mft_io, read, write};
use ntfs_layer::disk::{Disk, Raw};
use ntfs_layer::format::format;
use ntfs_layer::volume::{Id, Volume, ROOT};
use std::sync::{Arc, Mutex};

const SIZE: u64 = 32 << 20;
const TAGS: &str = "com.apple.metadata:_kMDItemUserTags";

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

fn open(r: &Ram) -> Volume<Ram> {
    Volume::open(Disk::new(r.clone(), SIZE, 512).unwrap(), true).unwrap()
}

fn volume() -> (Volume<Ram>, Ram) {
    let r = Ram(Arc::new(Mutex::new(vec![0; SIZE as usize])));
    format(r.clone(), SIZE, 512, "Диск").unwrap();
    (open(&r), r)
}

/// Closed, checked and opened again.
fn again(mut v: Volume<Ram>, r: &Ram) -> Volume<Ram> {
    v.close().unwrap();
    let report = fsck::check_io(&mut Disk::new(r.clone(), SIZE, 512).unwrap()).unwrap();
    assert!(!report.dirty && report.findings.is_empty(), "{:?}", report.findings);
    open(r)
}

fn sorted(mut all: Vec<String>) -> Vec<String> {
    all.sort();
    all
}

#[test]
fn names_windows_does_not_take_come_back_as_they_were() {
    let (mut v, r) = volume();
    let names = [
        "Отчёт: май?.txt",
        "a\"b*c<d>e|f\\g",
        "конец.",
        "пробел ",
        "...",
        "строка\nвторая",
        "обычное.txt",
    ];
    for n in names {
        let id = v.create(ROOT, n, false).unwrap();
        v.write(id, 0, n.as_bytes()).unwrap();
    }
    v.rename(ROOT, "обычное.txt", ROOT, "новое?", false).unwrap();
    v.link(ROOT, "новое?", ROOT, "второе:").unwrap();
    v.remove(ROOT, "...").unwrap();
    let mut v = again(v, &r);
    let mut want: Vec<_> = names.iter().map(|n| n.to_string()).collect();
    want.retain(|n| n != "..." && n != "обычное.txt");
    want.extend(["новое?".into(), "второе:".into()]);
    let listed = v.list(ROOT).unwrap().into_iter().map(|e| e.name).collect();
    assert_eq!(sorted(listed), sorted(want));
    let id = v.find(ROOT, "Отчёт: май?.txt").unwrap();
    assert_eq!(v.stat(id).unwrap().size, "Отчёт: май?.txt".len() as u64);
    // What Windows sees has no character it does not take.
    for e in read::read_dir_entries(&mut v.disk, ROOT).unwrap() {
        assert!(
            !e.name.contains(['"', '*', ':', '<', '>', '?', '\\', '|', '\n']) && !e.name.ends_with([' ', '.'])
                || e.record_number < 16,
            "{:?}",
            e.name
        );
    }
}

#[test]
fn attributes_come_change_and_go() {
    let (mut v, r) = volume();
    let folder = v.create(ROOT, "папка", true).unwrap();
    let file = v.create(folder, "файл", false).unwrap();
    v.write(file, 0, b"content").unwrap();
    let value = |i: usize, n: usize| vec![i as u8; n];
    for id in [ROOT, folder, file] {
        for (i, n) in [0, 1, 300, 5000, 3_000_000].into_iter().enumerate() {
            v.set_attribute(id, TAGS, Some(&value(i, n))).unwrap();
            assert!(v.attribute(id, TAGS).unwrap() == value(i, n), "{n}");
            let mut part = vec![9; 5000];
            assert_eq!(v.read_attribute(id, TAGS, &mut part).unwrap(), n.min(5000));
            assert!(part[..n.min(5000)] == value(i, n.min(5000)), "{n}");
        }
        v.set_attribute(id, TAGS, Some(b"short")).unwrap();
        for i in 0..60 {
            v.set_attribute(id, &format!("user.{i}"), Some(&value(i, i * 20)))
                .unwrap();
        }
    }
    let mut v = again(v, &r);
    let folder = v.find(ROOT, "папка").unwrap();
    let file = v.find(folder, "файл").unwrap();
    for id in [ROOT, folder, file] {
        let mut want: Vec<_> = (0..60).map(|i| format!("user.{i}")).collect();
        want.push(TAGS.into());
        assert_eq!(sorted(v.attributes(id).unwrap()), sorted(want));
        assert_eq!(v.attribute(id, TAGS).unwrap(), b"short");
        for i in 0..60 {
            let name = format!("user.{i}");
            assert!(v.attribute(id, &name).unwrap() == value(i, i * 20));
            v.set_attribute(id, &name, None).unwrap();
        }
        assert_eq!(v.attributes(id).unwrap(), [TAGS]);
        assert_eq!(
            v.read_attribute(id, "user.1", &mut [0; 9]).unwrap_err().kind(),
            Kind::NotFound
        );
        assert!(v.attribute(id, "user.1").is_err() && v.set_attribute(id, "user.1", None).is_err());
    }
    let mut b = [0; 7];
    v.read(file, 0, &mut b).unwrap();
    assert_eq!(&b, b"content");
    again(v, &r);
}

/// The marks of a file as a listing on Windows takes them: from the folder.
fn listed(v: &mut Volume<Ram>, folder: Id, name: &str) -> u32 {
    let (_, record) = mft_io::read_mft_record_io(&mut v.disk, folder & 0xffff_ffff_ffff).unwrap();
    let e = index_io::find_index_entry(&record, name, None).unwrap().unwrap();
    let at = e.record_offset + 0x10 + 0x38;
    u32::from_le_bytes(record[at..at + 4].try_into().unwrap())
}

#[test]
fn a_hidden_file_is_hidden_in_the_listing_too() {
    let (mut v, r) = volume();
    let folder = v.create(ROOT, "папка", true).unwrap();
    let id = v.create(folder, "файл", false).unwrap();
    v.set_marks(id, HIDDEN | READONLY, 0).unwrap();
    assert_eq!(v.stat(id).unwrap().file_attributes & 3, HIDDEN | READONLY);
    assert_eq!(listed(&mut v, folder, "файл") & 3, HIDDEN | READONLY);
    v.set_marks(id, 0, READONLY).unwrap();
    assert_eq!(listed(&mut v, folder, "файл") & 3, HIDDEN);
    v.set_marks(id, 0, HIDDEN).unwrap();
    assert_eq!(v.stat(id).unwrap().file_attributes & 3, 0);
    assert_eq!(listed(&mut v, folder, "файл") & 3, 0);
    again(v, &r);
}

#[test]
fn links_lead_where_they_were_made_to() {
    let (mut v, r) = volume();
    let folder = v.create(ROOT, "папка", true).unwrap();
    let all = [
        "файл",
        "../другая/й.txt",
        "/etc/hosts",
        "c:/не диск?",
        ".",
        "a/b/",
        &"длинная/".repeat(25),
    ];
    for (i, t) in all.iter().enumerate() {
        let id = v.link_to(folder, &format!("ссылка {i}?"), t).unwrap();
        assert_eq!(v.target(id).unwrap().as_deref(), Some(*t));
    }
    // The place it leads to lies in the record of the link, and a longer one does not fit there.
    assert!(v.link_to(folder, "длинная", &"длинная/".repeat(40)).is_err());
    assert_eq!(v.list(folder).unwrap().len(), all.len());
    let mut v = again(v, &r);
    let folder = v.find(ROOT, "папка").unwrap();
    for (i, t) in all.iter().enumerate() {
        let id = v.find(folder, &format!("ссылка {i}?")).unwrap();
        assert_eq!(v.target(id).unwrap().as_deref(), Some(*t));
        v.remove(folder, &format!("ссылка {i}?")).unwrap();
    }
    assert_eq!(v.target(folder).unwrap(), None);
    again(v, &r);
}

#[test]
fn the_label_changes() {
    let (mut v, r) = volume();
    for label in ["Новое имя диска", "", "A", &"й".repeat(32)] {
        v.set_label(label).unwrap();
        v = again(v, &r);
        assert_eq!(v.info().unwrap().label, label);
    }
    assert!(v.set_label(&"й".repeat(33)).is_err());
}

/// Linux writes such names as they are. They are shown, opened, renamed and removed like any other.
#[test]
fn names_another_system_left_as_they_are_can_be_worked_with() {
    let (mut v, r) = volume();
    for i in 0..3 {
        let id = v.create(ROOT, &format!("a:b{i}"), false).unwrap();
        v.write(id, 0, &[i; 10]).unwrap();
    }
    v.close().unwrap();
    let units = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
    let (ours, theirs) = (units("a\u{F022}b"), units("a:b"));
    let mut data = r.0.lock().unwrap();
    let places: Vec<_> = (0..data.len() - 6).filter(|&i| data[i..i + 6] == ours).collect();
    assert!(places.len() >= 6, "in the records and in the folder");
    places.into_iter().for_each(|i| data[i..i + 6].copy_from_slice(&theirs));
    drop(data);

    let mut v = open(&r);
    let id = v.find(ROOT, "a:b0").unwrap();
    assert_eq!(v.stat(id).unwrap().size, 10);
    assert!(v.create(ROOT, "a:b0", false).is_err(), "a second file by the same name");
    v.rename(ROOT, "a:b1", ROOT, "c:d", false).unwrap();
    v.remove(ROOT, "a:b2").unwrap();
    v.create(ROOT, "plain", false).unwrap();
    assert!(
        v.rename(ROOT, "plain", ROOT, "a:b0", false).is_err(),
        "two files by one name"
    );
    v.rename(ROOT, "a:b0", ROOT, "a:b0", false).unwrap();
    v.rename(ROOT, "a:b0", ROOT, "A:B0", false).unwrap();
    let id = v.find(ROOT, "A:B0").unwrap();
    v.rename(ROOT, "plain", ROOT, "a:b0", true).unwrap();
    assert!(v.stat(id).is_err());
    let id = v.find(ROOT, "a:b0").unwrap();
    v.set_attribute(id, "note", Some(b"x")).unwrap();
    let mut v = again(v, &r);
    let names = v.list(ROOT).unwrap().into_iter().map(|e| e.name).collect();
    assert_eq!(sorted(names), ["a:b0", "c:d"]);
}

#[test]
fn the_root_takes_marks_too() {
    let (mut v, r) = volume();
    v.set_marks(ROOT, HIDDEN, 0).unwrap();
    assert_eq!(v.stat(ROOT).unwrap().file_attributes & 3, HIDDEN);
    v.set_marks(ROOT, 0, HIDDEN).unwrap();
    again(v, &r);
}

/// The attributes of a folder may leave no room in its record for its names, and for the marks
/// of the blocks where they go then.
#[test]
fn a_folder_with_attributes_takes_files() {
    let mut refused = Vec::new();
    for size in (0..700).step_by(12) {
        let (mut v, r) = volume();
        let folder = v.create(ROOT, "папка", true).unwrap();
        v.set_attribute(folder, "a", Some(&vec![1; size])).unwrap();
        for i in 0..20 {
            if let Err(e) = v.create(folder, &format!("длинное имя файла {i}"), false) {
                refused.push(format!("{size} bytes, file {i}: {e}"));
            }
        }
        let mut v = again(v, &r);
        let folder = v.find(ROOT, "папка").unwrap();
        assert!(v.attribute(folder, "a").unwrap() == vec![1; size]);
    }
    assert!(
        refused.is_empty(),
        "{} refused, first {:?}",
        refused.len(),
        &refused[..refused.len().min(3)]
    );
}

#[test]
fn a_full_disk_says_so() {
    let (mut v, r) = volume();
    let folders: Vec<_> = (0..40)
        .map(|i| v.create(ROOT, &format!("папка {i}"), true).unwrap())
        .collect();
    // Records for files are there, blocks for the lists of the folders are not.
    for i in 0..3000 {
        v.create(ROOT, &format!("{i}"), false).unwrap();
    }
    for i in 0..3000 {
        v.remove(ROOT, &format!("{i}")).unwrap();
    }
    v.sync().unwrap();
    let big = v.create(ROOT, "big", false).unwrap();
    let (mut size, mut step) = (0, 1 << 20);
    while step >= 4096 {
        match v.set_size(big, size + step) {
            Ok(()) => size += step,
            Err(_) => step /= 2,
        }
    }
    let mut refused = 0;
    for i in 0..60 {
        for &folder in &folders {
            if let Err(e) = v.create(folder, &format!("длинное имя файла {i}"), false) {
                assert_eq!(e.kind(), fs_ntfs::error::Kind::NoSpace, "{e}");
                refused += 1;
            }
        }
    }
    assert!(refused > 0);
    again(v, &r);
}

#[test]
fn a_look_tells_what_another_driver_may_hide() {
    let (mut v, r) = volume();
    let inside = v.create(ROOT, "Папка", true).unwrap();
    let file = v.create(inside, "файл.txt", false).unwrap();
    v.write(file, 0, &[7; 70_000]).unwrap();
    v.link_to(ROOT, "ссылка", "Папка/файл.txt").unwrap();
    v.set_attribute(file, TAGS, Some(&[1; 5000])).unwrap();
    v.set_attribute(file, "Zone.Identifier", Some(b"internet")).unwrap();
    // The same letter in two forms: for macOS one name, on the disk two files.
    let forms = ["\u{439}.txt", "\u{438}\u{306}.txt"];
    for n in forms {
        v.create(ROOT, n, false).unwrap();
    }
    let mut v = again(v, &r);
    let mut look = |folder| {
        let mut all = vec![];
        v.look(folder, |i| {
            all.push((i.name, i.is_dir, i.size, i.replaced, i.encrypted, i.id, i.streams))
        })
        .unwrap();
        all.sort();
        all
    };
    let root = look(ROOT);
    let names: Vec<&str> = root.iter().map(|i| i.0.as_str()).collect();
    assert_eq!(names, ["Папка", "и\u{306}.txt", "й.txt", "ссылка"]);
    let odd: Vec<&str> = root.iter().filter(|i| i.3 || i.4).map(|i| i.0.as_str()).collect();
    assert_eq!(odd, ["ссылка"]);
    assert!(root[0].1);
    let one = look(root[0].5);
    assert_eq!(one.len(), 1);
    assert_eq!(
        (one[0].0.as_str(), one[0].1, one[0].2, one[0].6),
        ("файл.txt", false, 70_000, 1)
    );
}

#[test]
fn a_look_gives_names_and_streams_as_macos_shows_them() {
    let (mut v, r) = volume();
    // What macOS shows for the characters Windows does not take (seen 25.12.2026).
    let names = ["время 12:30?.txt", "конец.", "\u{F8FF}", "не в конце \u{F028}\u{F029}."];
    for n in names {
        v.create(ROOT, n, false).unwrap();
    }
    // A server keeps these for a Mac beside every file, most often with nothing in them; macOS does not show them.
    let mut mark = [0u8; 60];
    mark[..4].copy_from_slice(b"AFP\0");
    let empty = v.create(ROOT, "a", false).unwrap();
    v.set_attribute(empty, "AFP_AfpInfo", Some(&mark)).unwrap();
    v.set_attribute(empty, "AFP_Resource", Some(&[])).unwrap();
    mark[25] = 12;
    let tagged = v.create(ROOT, "b", false).unwrap();
    v.set_attribute(tagged, "AFP_AfpInfo", Some(&mark)).unwrap();
    let forked = v.create(ROOT, "c", false).unwrap();
    v.set_attribute(forked, "AFP_Resource", Some(&[1; 300])).unwrap();
    let mut v = again(v, &r);
    let mut all = vec![];
    v.look(ROOT, |i| all.push((i.name, i.streams))).unwrap();
    let streams = |n: &str| all.iter().find(|i| i.0 == n).map(|i| i.1);
    assert_eq!(names.map(streams), [Some(0); 4], "{all:?}");
    assert_eq!(["a", "b", "c"].map(streams), [Some(0), Some(1), Some(1)]);
}

/// Swift keeps only the numbers it was given, nobody looks the names up for it.
#[test]
fn a_number_from_a_look_is_enough_to_work_with_an_item() {
    let (mut v, r) = volume();
    let one = v.create(ROOT, "Один", true).unwrap();
    let two = v.create(one, "Два", true).unwrap();
    let film = v.create(two, "фильм", false).unwrap();
    v.write(film, 0, b"begin").unwrap();
    let mut v = again(v, &r);
    fn ids(v: &mut Volume<Ram>, folder: Id) -> Vec<(String, Id)> {
        let mut all = vec![];
        v.look(folder, |i| all.push((i.name, i.id))).unwrap();
        all.sort();
        all
    }
    assert_eq!(ids(&mut v, ROOT), [("Один".into(), one)]);
    assert_eq!(ids(&mut v, one), [("Два".into(), two)]);
    assert_eq!(ids(&mut v, two), [("фильм".into(), film)]);
    v.recall(&[film]).unwrap();
    v.write(film, 5, b" and end").unwrap();
    // More than are kept in memory; the folder is found again after them.
    let mut last = 0;
    for n in 0..10_001 {
        v.recall(&[two]).unwrap();
        last = v.create(two, &format!("{n}"), false).unwrap();
    }
    v.recall(&[last]).unwrap();
    v.write(last, 0, b"last").unwrap();
    v.recall(&[two, ROOT]).unwrap();
    v.rename(two, "фильм", ROOT, "кино", false).unwrap();
    let mut buf = [0; 20];
    assert_eq!(
        (v.read(film, 0, &mut buf).unwrap(), &buf[..13]),
        (13, &b"begin and end"[..])
    );

    // The record of a file that is gone goes to a new one, and the old number does not lead there.
    v.recall(&[two]).unwrap();
    v.remove(two, "10000").unwrap();
    v.sync().unwrap();
    let new = v.create(two, "новый", false).unwrap();
    assert_eq!(new & 0xffff_ffff_ffff, last & 0xffff_ffff_ffff, "the same record");
    v.recall(&[last]).unwrap();
    assert_eq!(v.write(last, 0, b"lost").unwrap_err().kind(), Kind::NotFound);
    assert_eq!(v.create(last, "a", false).unwrap_err().kind(), Kind::NotFound);
    let mut v = again(v, &r);
    v.recall(&[last]).unwrap();
    assert_eq!(v.write(last, 0, b"lost").unwrap_err().kind(), Kind::NotFound);
}

#[test]
fn names_nobody_could_open_are_refused() {
    let (mut v, r) = volume();
    let long = "я".repeat(256);
    for name in ["", ".", "..", "a/b", long.as_str()] {
        assert!(v.create(ROOT, name, false).is_err(), "'{name}'");
        assert!(v.create(ROOT, name, true).is_err(), "'{name}'");
    }
    let file = v.create(ROOT, "file", false).unwrap();
    for name in ["", ".", "..", "a/b", long.as_str()] {
        assert!(v.rename(ROOT, "file", ROOT, name, false).is_err(), "'{name}'");
    }
    v.create(ROOT, &"я".repeat(255), false).unwrap();
    v.write(file, 0, b"still here").unwrap();
    again(v, &r);
}

/// OneDrive marks what it keeps in step. A folder with its mark is that very folder, and a file is whole unless Windows says it is not here.
#[test]
fn what_onedrive_keeps_in_step_is_not_a_link() {
    let (mut v, r) = volume();
    let folder = v.create(ROOT, "Документы", true).unwrap();
    let file = v.create(folder, "договор.docx", false).unwrap();
    v.write(file, 0, &[7; 9000]).unwrap();
    for n in ["здесь.bin", "в облаке.bin", "чужое.bin"] {
        let id = v.create(ROOT, n, false).unwrap();
        v.write(id, 0, &[7; 9000]).unwrap();
    }
    v.create(ROOT, "соединение", true).unwrap();
    v.create(ROOT, "без места.bin", false).unwrap();
    v.sync().unwrap();
    // The beginning has come, the rest is still in the cloud.
    let mut part = vec![0; 600_000];
    part[..70_000].fill(7);
    write::write_sparse_file_io(&mut v.disk, "/без места.bin", &part).unwrap();
    const CLOUD: u32 = 0x9000_601A;
    for (path, tag) in [
        ("/Документы", CLOUD),
        ("/здесь.bin", CLOUD),
        ("/в облаке.bin", CLOUD),
        ("/чужое.bin", 0x8000_0021),
        ("/соединение", 0xA000_0003),
        ("/без места.bin", CLOUD),
    ] {
        write::write_reparse_point_io(&mut v.disk, path, tag, &[1; 16]).unwrap();
    }
    let away = write::FileAttributesChange {
        add: write::file_attr::OFFLINE,
        remove: 0,
    };
    write::set_file_attributes_io(&mut v.disk, "/в облаке.bin", away).unwrap();
    let mut v = again(v, &r);
    let mut seen = Vec::new();
    v.look(ROOT, |i| seen.push((i.name, i.replaced))).unwrap();
    seen.sort();
    let want = [
        ("в облаке.bin", true),
        ("без места.bin", true),
        ("Документы", false),
        ("здесь.bin", false),
        ("соединение", true),
        ("чужое.bin", true),
    ];
    let mut want = want.map(|(n, r)| (n.to_string(), r)).to_vec();
    want.sort();
    assert_eq!(seen, want);
    let mut inside = Vec::new();
    v.look(folder, |i| inside.push((i.name, i.size, i.replaced))).unwrap();
    assert_eq!(inside, [("договор.docx".to_string(), 9000, false)]);
    let mut all = vec![0; 9000];
    let whole = v.find(ROOT, "здесь.bin").unwrap();
    assert!(v.read(whole, 0, &mut all).unwrap() == 9000 && all == [7; 9000]);
}

/// Backup and search in Windows follow the changes by its own journal. We write nothing there, so it has to be begun anew.
#[test]
fn a_journal_of_changes_is_told_that_it_has_missed_some() {
    let (v, r) = volume();
    let mut v = again(v, &r);
    let flags = |v: &mut Volume<Ram>| read::read_volume_info(&mut v.disk).unwrap().flags;
    v.create(ROOT, "до", false).unwrap();
    v.close().unwrap();
    assert_eq!(flags(&mut v) & 9, 0, "there is no such journal yet");
    // Nobody but Windows makes it, so a neighbour gets its name.
    let utf16 = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
    let (old, new) = (utf16("$Reparse"), utf16("$UsnJrnl"));
    let mut all = r.0.lock().unwrap();
    let places: Vec<_> = (0..all.len() - old.len())
        .step_by(2)
        .filter(|&i| all[i..].starts_with(&old))
        .collect();
    assert!(places.len() > 1);
    places
        .iter()
        .for_each(|&at| all[at..at + new.len()].copy_from_slice(&new));
    drop(all);
    let mut v = open(&r);
    v.create(ROOT, "после", false).unwrap();
    v.close().unwrap();
    assert_eq!(flags(&mut v) & 9, 8);
}
