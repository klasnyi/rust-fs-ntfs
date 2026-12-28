//! One damaged place each: what `broken` meets once in many thousands of disks.

use fs_ntfs::attr_io::{self, AttrType};
use fs_ntfs::block_io::BlockIo;
use fs_ntfs::data_runs;
use fs_ntfs::{bitmap, fsck, idx_block, index_io, mft_bitmap, mft_io, read};
use ntfs_layer::disk::{Disk, Raw};
use ntfs_layer::format::format;
use ntfs_layer::volume::{Id, OnlyRead, Volume, ROOT};
use std::sync::{Arc, Mutex};

const SIZE: u64 = 48 << 20;
const RECORD: u64 = 0xffff_ffff_ffff;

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
impl Ram {
    fn disk(&self) -> Disk<Ram> {
        Disk::new(self.clone(), SIZE, 512).unwrap()
    }
    fn open(&self) -> Result<Volume<Ram>, String> {
        Volume::open(self.disk(), true).map_err(|e| e.to_string())
    }
    /// Changes a record as damage would, its checks stay good.
    fn spoil(&self, record: u64, how: impl FnOnce(&mut Vec<u8>)) {
        let mut d = self.disk();
        let (_, mut r) = mft_io::read_mft_record_io(&mut d, record).unwrap();
        how(&mut r);
        mft_io::update_mft_record_io(&mut d, record, |now| {
            now.copy_from_slice(&r);
            Ok(())
        })
        .unwrap();
        d.commit().unwrap();
    }
}

/// A disk with the files «one» and «two», both of two pieces, and with a folder.
fn disk() -> (Ram, [Id; 3]) {
    let ram = Ram(Arc::new(Mutex::new(vec![0; SIZE as usize])));
    format(ram.clone(), SIZE, 512, "").unwrap();
    let mut v = ram.open().unwrap();
    let [one, two] = ["one", "two"].map(|n| v.create(ROOT, n, false).unwrap());
    for i in 0..2 {
        for (id, byte) in [(one, 1), (two, 2)] {
            v.write(id, i * 4096, &[byte; 4096]).unwrap();
            v.sync().unwrap();
        }
    }
    let folder = v.create(ROOT, "folder", true).unwrap();
    v.close().unwrap();
    (ram, [one, two, folder])
}

fn content(v: &mut Volume<Ram>, id: Id) -> Result<Vec<u8>, String> {
    let mut b = vec![0; 8192];
    let n = v.read(id, 0, &mut b).map_err(|e| e.to_string())?;
    b.truncate(n);
    Ok(b)
}

/// Where the pieces of the content are told in the record.
fn pieces(r: &[u8], kind: AttrType) -> usize {
    let a = attr_io::find_attribute(r, kind, None).unwrap();
    a.attr_offset + usize::from(a.non_resident_mapping_pairs_offset.unwrap())
}

#[test]
fn a_name_that_leads_to_another_file_does_not_cost_that_file() {
    let (ram, [.., folder]) = disk();
    let mut v = ram.open().unwrap();
    v.recall(&[folder]).unwrap();
    let [_, y] = ["x", "y"].map(|n| v.create(folder, n, false).unwrap());
    let other = v.create(folder, "other", true).unwrap();
    v.write(y, 0, &[2; 8192]).unwrap();
    v.close().unwrap();
    ram.spoil(folder & RECORD, |r| {
        let e = index_io::find_index_entry(r, "x", None).unwrap().unwrap();
        r[e.record_offset..e.record_offset + 8].copy_from_slice(&y.to_le_bytes());
    });
    let mut v = ram.open().unwrap();
    v.recall(&[folder]).unwrap();
    assert!(v.remove(folder, "x").is_err());
    assert!(v.rename(folder, "x", ROOT, "x", false).is_err());
    assert!(v.rename(folder, "other", folder, "x", true).is_err());
    let mut seen = Vec::new();
    v.look(folder, |i| seen.push((i.name, i.id))).unwrap();
    assert_eq!(
        (&seen[1].0[..], seen[1].1, seen[2].1),
        ("x", y - (1 << 48), y),
        "{seen:?} {other}"
    );
    assert!(v.recall(&[seen[1].1]).is_ok() && v.write(seen[1].1, 0, b"lost").is_err());
    assert!(content(&mut v, seen[1].1).is_err());
    v.recall(&[y]).unwrap();
    assert_eq!(content(&mut v, y).unwrap(), [2; 8192]);
}

#[test]
fn nothing_is_written_where_the_disk_keeps_its_own() {
    let (ram, [one, ..]) = disk();
    let mut d = ram.disk();
    let boot = mft_io::read_boot_params_io(&mut d).unwrap();
    // The first piece of the file is now at $MFT: one byte tells how long it is, two where it lies.
    ram.spoil(one & RECORD, |r| {
        let at = pieces(r, AttrType::Data);
        assert_eq!(r[at], 0x21);
        r[at + 2..at + 4].copy_from_slice(&(boot.mft_lcn as u16).to_le_bytes());
    });
    let mut v = ram.open().unwrap();
    v.recall(&[one]).unwrap();
    assert!(v.write(one, 0, b"over the file table").is_err());
    v.close().unwrap();
    assert!(ram.open().is_ok(), "the file table is as it was");

    // The first sector is never a place for anything.
    assert!(v.disk.write_all_at(0, &[0; 512]).is_err() && v.disk.write_all_at(100, &[0; 9]).is_err());

    // The map calls the file table free.
    let (ram, _) = disk();
    let mut d = ram.disk();
    let map = bitmap::locate_bitmap_io(&mut d).unwrap();
    let mut byte = [0];
    let at = map.runs[0].lcn.unwrap() * 4096 + boot.mft_lcn / 8;
    d.read_exact_at(at, &mut byte).unwrap();
    d.write_all_at(at, &[byte[0] & !(1 << (boot.mft_lcn % 8))]).unwrap();
    d.commit().unwrap();
    assert!(ram.open().is_err());
    assert!(Volume::open(ram.disk(), false).is_ok(), "it can still be read");
}

#[test]
fn a_record_in_use_is_not_taken_though_its_map_calls_it_free() {
    let (ram, [one, ..]) = disk();
    let mut d = ram.disk();
    let map = mft_bitmap::locate_io(&mut d).unwrap();
    mft_bitmap::free_io(&mut d, &map, one & RECORD).unwrap();
    d.commit().unwrap();
    let mut v = ram.open().unwrap();
    assert!(v.create(ROOT, "new", false).is_err());
    v.recall(&[one]).unwrap();
    assert_eq!(content(&mut v, one).unwrap(), [1; 8192]);
}

#[test]
fn a_file_with_a_lost_piece_is_not_read_as_zeros_nor_written() {
    let (ram, [one, ..]) = disk();
    // The second piece is not told any more.
    ram.spoil(one & RECORD, |r| {
        let at = pieces(r, AttrType::Data);
        r[at + 4] = 0;
    });
    let mut v = ram.open().unwrap();
    v.recall(&[one]).unwrap();
    assert!(content(&mut v, one).is_err());
    assert!(v.write(one, 8192, b"longer").is_err() && v.set_size(one, 10_000).is_err());
    v.close().unwrap();
    // The file has more places than content: what is left of them is enough for its length, and still a part is lost.
    ram.spoil(one & RECORD, |r| {
        let a = attr_io::find_attribute(r, AttrType::Data, None).unwrap();
        for at in [0x30, 0x38] {
            r[a.attr_offset + at..a.attr_offset + at + 8].copy_from_slice(&4096u64.to_le_bytes());
        }
    });
    let mut v = ram.open().unwrap();
    v.recall(&[one]).unwrap();
    assert!(content(&mut v, one).is_err());
}

#[test]
fn the_journal_is_no_longer_than_the_log() {
    let (ram, _) = disk();
    let length = |r: &[u8]| (pieces(r, AttrType::Data) + 1, r[pieces(r, AttrType::Data)]);
    let before = ram.0.lock().unwrap().clone();
    // One byte: the log seems to go on over the files behind it.
    ram.spoil(2, |r| {
        let (at, sizes) = length(r);
        assert_eq!(sizes & 15, 2, "two bytes for the length");
        r[at + 1] += 4;
    });
    let end = {
        let (_, r) = mft_io::read_mft_record_io(&mut ram.disk(), 2).unwrap();
        let a = attr_io::find_attribute(&r, AttrType::Data, None).unwrap();
        let runs = fs_ntfs::data_runs::decode_runs(&r[pieces(&r, AttrType::Data)..]).unwrap();
        (runs[0].lcn.unwrap() * 4096 + a.non_resident_value_length.unwrap()) as usize
    };
    if let Ok(mut v) = ram.open() {
        for i in 0..4 {
            let id = v.create(ROOT, &format!("new {i}"), false).unwrap();
            v.write(id, 0, b"small").unwrap();
            v.sync().unwrap();
        }
    }
    let after = ram.0.lock().unwrap();
    let journal = |d: &[u8]| d[end..].windows(8).filter(|w| w == b"DISKLOG1").count();
    assert_eq!(
        (journal(&before), journal(&after)),
        (0, 0),
        "it is written past the log"
    );
}

#[test]
fn the_file_table_and_its_copy_tell_the_same() {
    let (ram, _) = disk();
    let mut d = ram.disk();
    let boot = mft_io::read_boot_params_io(&mut d).unwrap();
    // Only the first one, past the engine, which would write the copy too.
    let at = (boot.mft_lcn * boot.cluster_size) as usize;
    let place = pieces(&mft_io::read_mft_record_io(&mut d, 0).unwrap().1, AttrType::Bitmap);
    ram.0.lock().unwrap()[at + place + 2] ^= 1;
    assert!(ram.open().is_err());
    assert!(Volume::open(ram.disk(), false).is_ok(), "it can still be read");
}

/// Opened as the window does it: the files can be read whatever the reason is.
fn why(ram: &Ram) -> Option<OnlyRead> {
    let (mut v, why) = Volume::open_as_it_may(|| Ok(ram.disk())).unwrap();
    assert!(!v.list(ROOT).unwrap().is_empty());
    assert_eq!(v.create(ROOT, "проба", false).is_err(), why.is_some(), "{why:?}");
    why
}

#[test]
fn it_is_told_why_a_disk_is_only_read() {
    let (ram, _) = disk();
    let change = |ram: &Ram, how: fn(&mut Disk<Ram>)| {
        let mut d = ram.disk();
        how(&mut d);
        d.commit().unwrap();
    };
    change(&ram, |d| fsck::set_dirty_io(d).map(|_| ()).unwrap());
    let before = ram.0.lock().unwrap().clone();
    assert_eq!(why(&ram), Some(OnlyRead::NotClosed));
    assert!(*ram.0.lock().unwrap() == before, "it was written to");
    change(&ram, |d| fsck::clear_dirty_io(d).map(|_| ()).unwrap());
    let boot = mft_io::read_boot_params_io(&mut ram.disk()).unwrap();
    let small = Ram(ram.0.clone());
    let (mut v, reason) =
        Volume::open_as_it_may(|| Ok(Disk::new(small.clone(), SIZE, 2 * boot.cluster_size as u32).unwrap())).unwrap();
    assert_eq!(reason, Some(OnlyRead::SmallBlocks));
    assert!(!v.list(ROOT).unwrap().is_empty());
    let at = (boot.mft_lcn * boot.cluster_size) as usize;
    let place = pieces(
        &mft_io::read_mft_record_io(&mut ram.disk(), 0).unwrap().1,
        AttrType::Bitmap,
    );
    ram.0.lock().unwrap()[at + place + 2] ^= 1;
    assert_eq!(why(&ram), Some(OnlyRead::Damaged));
    ram.0.lock().unwrap()[at + place + 2] ^= 1;
    assert_eq!(why(&ram), None);
    // Torn records: that of the map of blocks and that of the log.
    for record in [6, 2] {
        let last = at + (record * boot.file_record_size) as usize + 510;
        ram.0.lock().unwrap()[last] ^= 1;
        assert_eq!(why(&ram), Some(OnlyRead::Damaged), "record {record}");
        ram.0.lock().unwrap()[last] ^= 1;
    }
    assert_eq!(why(&ram), None);
}

/// Pulled out while files were written, and damaged: what was begun is finished, but the mark stays, and Windows offers a check.
#[test]
fn a_damaged_disk_keeps_its_mark() {
    let (ram, _) = disk();
    let mut v = ram.open().unwrap();
    v.create(ROOT, "last", false).unwrap();
    v.sync().unwrap();
    drop(v);
    let boot = mft_io::read_boot_params_io(&mut ram.disk()).unwrap();
    let at = (boot.mft_lcn * boot.cluster_size) as usize;
    let place = pieces(
        &mft_io::read_mft_record_io(&mut ram.disk(), 0).unwrap().1,
        AttrType::Bitmap,
    );
    ram.0.lock().unwrap()[at + place + 2] ^= 1;
    assert_eq!(why(&ram), Some(OnlyRead::Damaged));
    assert!(fsck::is_dirty_io(&mut ram.disk()).unwrap());
    ram.0.lock().unwrap()[at + place + 2] ^= 1;
    assert_eq!(why(&ram), None);
}

/// Not damaged, but only read as well: Windows comes back to what it remembers of the disk. It writes «WAKE» when it has.
#[test]
fn a_disk_of_a_sleeping_windows_is_only_read() {
    let (ram, _) = disk();
    let mut v = ram.open().unwrap();
    let id = v.create(ROOT, "hiberfil.sys", false).unwrap();
    for (head, sleeps) in [
        (b"HIBR", true),
        (b"hibr", true),
        (b"\0\0\0\0", false),
        (b"WAKE", false),
        (b"RSTR", true),
    ] {
        v.recall(&[id]).unwrap();
        v.write(id, 0, &[&head[..], &[0; 9000]].concat()).unwrap();
        v.close().unwrap();
        assert_eq!(ram.open().is_err(), sleeps, "{head:?}");
        assert_eq!(why(&ram), sleeps.then_some(OnlyRead::Asleep), "{head:?}");
    }
}

/// The entries of the list in the record of a folder: where each begins, its length and its marks.
fn root(r: &[u8]) -> (usize, Vec<(usize, usize, u8)>) {
    let a = attr_io::find_attribute(r, AttrType::IndexRoot, Some("$I30")).unwrap();
    let start = attr_io::resident_value_start(&a).unwrap();
    let (mut at, mut all) = (start + 16 + r[start + 16] as usize, Vec::new());
    loop {
        let length = usize::from(u16::from_le_bytes([r[at + 8], r[at + 9]]));
        all.push((at, length, r[at + 12]));
        if r[at + 12] & 2 != 0 {
            return (start, all);
        }
        at += length;
    }
}

/// A folder with so many files that its list has blocks below blocks.
fn with_files(ram: &Ram, name: &str, files: usize) -> Id {
    let mut v = ram.open().unwrap();
    let folder = v.create(ROOT, name, true).unwrap();
    for i in 0..files {
        v.create(
            folder,
            &format!("{name}: a photograph with a long name {i:04}.jpg"),
            false,
        )
        .unwrap();
    }
    v.close().unwrap();
    folder
}

/// Neither the list is told as if it were whole, nor names change in it.
fn refused(ram: &Ram, folder: Id, why: &str) {
    let mut v = ram.open().unwrap();
    v.recall(&[folder]).unwrap();
    assert!(v.look(folder, |_| {}).is_err(), "{why}: nothing is said of it");
    v.recall(&[folder]).unwrap();
    assert!(v.create(folder, "new", false).is_err(), "{why}: a new name");
    v.close().unwrap();
}

#[test]
fn a_list_with_something_missing_is_not_told_as_whole() {
    let (ram, [.., small]) = disk();
    let long = with_files(&ram, "long", 400);
    let whole = ram.0.lock().unwrap().clone();
    let again = || *ram.0.lock().unwrap() = whole.clone();
    ram.open().unwrap().look(long, |_| {}).unwrap();

    ram.spoil(small & RECORD, |r| {
        let (start, _) = root(r);
        r[start + 8..start + 12].fill(0);
    });
    refused(&ram, small, "blocks of no length");

    again();
    ram.spoil(long & RECORD, |r| {
        let (_, all) = root(r);
        assert!(all.len() > 1 && all[0].2 == 1);
        r[all[0].0 + 12] = 0;
    });
    refused(&ram, long, "a name without the block below it");

    // The list is as if it had no blocks, though its names lead to them.
    again();
    ram.spoil(long & RECORD, |r| {
        let (start, _) = root(r);
        assert_eq!(r[start + 16 + 12], 1);
        r[start + 16 + 12] = 0;
    });
    refused(&ram, long, "blocks nobody speaks of");

    // The way to a part of the list goes past its head, to one block below it.
    again();
    let mut d = ram.disk();
    let blocks = idx_block::load_for_directory_io(&mut d, long & RECORD).unwrap();
    ram.spoil(long & RECORD, |r| {
        let &(at, length, _) = root(r).1.last().unwrap();
        let child = |b: &[u8], end: usize| u64::from_le_bytes(b[end - 8..end].try_into().unwrap());
        let head = idx_block::read_indx_block_io(&mut d, &blocks, child(r, at + length)).unwrap();
        assert_eq!(head[0x18 + 12], 1, "the list is not deep enough");
        let first = 0x18 + head[0x18] as usize;
        let below = child(
            &head,
            first + usize::from(head[first + 8]) + (usize::from(head[first + 9]) << 8),
        );
        r[at + length - 8..at + length].copy_from_slice(&below.to_le_bytes());
    });
    refused(&ram, long, "a part of the list nothing leads to");
}

#[test]
fn the_names_of_another_folder_are_not_told_as_its_own() {
    let (ram, _) = disk();
    let [a, b] = ["a", "b"].map(|name| with_files(&ram, name, 12));
    let runs = |r: &[u8]| {
        let l = attr_io::find_attribute(r, AttrType::IndexAllocation, Some("$I30")).unwrap();
        (l.attr_offset + usize::from(l.non_resident_mapping_pairs_offset.unwrap()))..l.attr_offset + l.attr_length
    };
    let (_, other) = mft_io::read_mft_record_io(&mut ram.disk(), b & RECORD).unwrap();
    ram.spoil(a & RECORD, |r| {
        let (to, from) = (runs(r), runs(&other));
        assert_eq!(to.len(), from.len());
        r[to].copy_from_slice(&other[from]);
    });
    refused(&ram, a, "names of another folder");
    let mut seen = 0;
    ram.open().unwrap().look(b, |_| seen += 1).unwrap();
    assert_eq!(seen, 12);
}

/// A file of so many pieces that they are told in other records.
#[test]
fn a_piece_lost_in_another_record_is_noticed_too() {
    let (ram, [one, two, _]) = disk();
    let mut v = ram.open().unwrap();
    v.recall(&[one, two]).unwrap();
    for i in 2..400u64 {
        for id in [one, two] {
            v.write(id, i * 4096, &[3; 4096]).unwrap();
            v.sync().unwrap();
        }
    }
    v.close().unwrap();
    let mut d = ram.disk();
    let list = read::read_attribute_value(&mut d, one & RECORD, AttrType::AttributeList, None).unwrap();
    let list = read::parse_attribute_list(&list).unwrap();
    let data = list.iter().filter(|e| e.type_code == AttrType::Data as u32);
    let last = data.map(|e| e.record_number).last().unwrap();
    assert_ne!(last, one & RECORD, "it all is in the first record");
    let mut v = ram.open().unwrap();
    v.recall(&[one]).unwrap();
    assert_eq!(content(&mut v, one).unwrap(), [1; 8192]);
    v.close().unwrap();

    // The list of the records loses a line, or leads to another file.
    let whole = ram.0.lock().unwrap().clone();
    let of = |record: u64, d: &mut Disk<Ram>| {
        let (_, r) = mft_io::read_mft_record_io(d, record).unwrap();
        let a = attr_io::find_attribute(&r, AttrType::AttributeList, None).unwrap();
        let start = attr_io::resident_value_start(&a).expect("the list is in the record");
        let lines = (0..64).scan(start, |at, _| {
            let was = *at;
            let length = u16::from_le_bytes([r[was + 4], r[was + 5]]);
            *at += usize::from(length);
            (length > 0 && was < start + a.resident_value_length.unwrap() as usize).then_some(was)
        });
        let data = lines.filter(|at| r[*at] == 0x80);
        data.collect::<Vec<_>>()
    };
    let (mine, theirs) = (of(one & RECORD, &mut d), of(two & RECORD, &mut d));
    let (_, r) = mft_io::read_mft_record_io(&mut d, two & RECORD).unwrap();
    let other = r[theirs[0] + 0x10..theirs[0] + 0x18].to_vec();
    for (at, with) in [(mine[1] + 4, vec![0, 0]), (mine[0] + 0x10, other)] {
        *ram.0.lock().unwrap() = whole.clone();
        ram.spoil(one & RECORD, |r| r[at..at + with.len()].copy_from_slice(&with));
        let mut v = ram.open().unwrap();
        assert!(content(&mut v, one).is_err(), "{with:?} is not noticed");
        assert!(v
            .recall(&[one])
            .and_then(|()| v.write(one, 400 * 4096, b"longer"))
            .is_err());
    }
    *ram.0.lock().unwrap() = whole;

    ram.spoil(last, |r| {
        let at = pieces(r, AttrType::Data);
        let second = at + 1 + usize::from(r[at] & 15) + usize::from(r[at] >> 4);
        r[second] = 0;
    });
    let mut v = ram.open().unwrap();
    v.recall(&[one]).unwrap();
    assert!(content(&mut v, one).is_err());
    assert!(v.write(one, 400 * 4096, b"longer").is_err());
}

#[test]
fn a_name_called_short_with_no_long_one_is_not_passed_over() {
    let (ram, [.., small]) = disk();
    let long = with_files(&ram, "long", 40);
    let mut v = ram.open().unwrap();
    v.recall(&[small]).unwrap();
    v.create(small, "x", false).unwrap();
    v.close().unwrap();
    ram.spoil(small & RECORD, |r| {
        let e = index_io::find_index_entry(r, "x", None).unwrap().unwrap();
        r[e.record_offset + 0x51] = 2;
    });
    refused(&ram, small, "in a small folder");
    let mut d = ram.disk();
    let all = idx_block::load_for_directory_io(&mut d, long & RECORD).unwrap();
    let vcn = all.tree_block_vcns(&mut d).unwrap()[0];
    idx_block::update_indx_block_io(&mut d, &all, vcn, |b| {
        let first = 0x18 + b[0x18] as usize;
        b[first + 0x51] = 2;
        Ok(())
    })
    .unwrap();
    d.commit().unwrap();
    refused(&ram, long, "in a long one");
}

#[test]
fn a_new_block_of_a_list_is_not_put_over_the_file_table() {
    let (ram, _) = disk();
    let folder = with_files(&ram, "long", 300);
    let mut v = ram.open().unwrap();
    v.recall(&[folder]).unwrap();
    for i in 12..300 {
        v.remove(folder, &format!("long: a photograph with a long name {i:04}.jpg"))
            .unwrap();
    }
    v.close().unwrap();
    let mut d = ram.disk();
    let boot = mft_io::read_boot_params_io(&mut d).unwrap();
    let all = idx_block::load_for_directory_io(&mut d, folder & RECORD).unwrap();
    let last = *all.runs.last().unwrap();
    assert!(all.runs.len() > 1 && all.allocated_block_vcns().iter().all(|vcn| *vcn < last.starting_vcn));
    ram.spoil(folder & RECORD, |r| {
        let a = attr_io::find_attribute(r, AttrType::IndexAllocation, Some("$I30")).unwrap();
        let at = a.attr_offset + usize::from(a.non_resident_mapping_pairs_offset.unwrap());
        let mut runs = data_runs::decode_runs(&r[at..a.attr_offset + a.attr_length]).unwrap();
        runs.last_mut().unwrap().lcn = Some(boot.mft_lcn);
        let told = data_runs::encode_runs(&runs).unwrap();
        assert!(told.len() <= a.attr_offset + a.attr_length - at);
        r[at..at + told.len()].copy_from_slice(&told);
    });
    refused(&ram, folder, "a part of it is at the file table");
}

/// One block of the list cannot be read any more: the names in the others are told, every one with its file.
#[test]
fn what_is_left_of_a_damaged_list_is_told() {
    let (ram, _) = disk();
    let long = with_files(&ram, "long", 400);
    let mut v = ram.open().unwrap();
    v.recall(&[long]).unwrap();
    // A name that is gone must not come back from an older block.
    for i in 0..60 {
        v.remove(long, &format!("long: a photograph with a long name {i:04}.jpg"))
            .unwrap();
    }
    v.close().unwrap();
    let names = |v: &mut Volume<Ram>| {
        let mut all = Vec::new();
        let done = v.look(long, |i| all.push((i.name, i.id)));
        all.sort();
        (all, done)
    };
    let (whole, done) = names(&mut ram.open().unwrap());
    assert!(whole.len() == 340 && done.is_ok());
    let mut d = ram.disk();
    let blocks = idx_block::load_for_directory_io(&mut d, long & RECORD).unwrap();
    let clean = ram.0.lock().unwrap().clone();
    let mut told = Vec::new();
    for vcn in blocks.allocated_block_vcns() {
        let at = idx_block::vcn_to_disk_offset(&blocks, vcn, SIZE).unwrap() as usize;
        ram.0.lock().unwrap()[at] = 0;
        let mut v = ram.open().unwrap();
        let (part, done) = names(&mut v);
        assert!(done.is_err() && part.len() < 340, "block {vcn}: {}", part.len());
        assert!(
            part.iter().all(|p| whole.contains(p)),
            "block {vcn}: a name that is not there"
        );
        for (_, id) in &part {
            v.recall(&[*id]).unwrap();
            assert_eq!(v.stat(*id).unwrap().size, 0);
        }
        told.push(part.len());
        drop(v);
        *ram.0.lock().unwrap() = clean.clone();
    }
    assert!(told.len() > 5 && told.iter().all(|n| *n > 200), "{told:?}");
}

/// A block has names from before: of a file that has been deleted, and the first name of one that has got another.
#[test]
fn names_of_the_past_do_not_come_back_from_a_damaged_list() {
    let (ram, _) = disk();
    let long = with_files(&ram, "long", 400);
    let name = |i: usize| format!("long: a photograph with a long name {i:04}.jpg");
    let mut d = ram.disk();
    let blocks = idx_block::load_for_directory_io(&mut d, long & RECORD).unwrap();
    let place = |vcn| idx_block::vcn_to_disk_offset(&blocks, vcn, SIZE).unwrap() as usize;
    let all = blocks.allocated_block_vcns();
    let size = blocks.block_size as usize;
    let before = ram.0.lock().unwrap().clone();
    let inside = |vcn: u64, i: usize| {
        // Past «:», which lies on the disk as another letter.
        let wide: Vec<u8> = name(i)[5..].encode_utf16().flat_map(u16::to_le_bytes).collect();
        before[place(vcn)..place(vcn) + size]
            .windows(wide.len())
            .any(|w| w == wide)
    };
    // A block with many of them: one goes, one gets another name, one stays.
    let at = *all
        .iter()
        .max_by_key(|vcn| (0..400).filter(|i| inside(**vcn, *i)).count())
        .unwrap();
    let mut some = (0..400).filter(|i| inside(at, *i));
    let [gone, other, stays] = [(); 3].map(|_| some.next().unwrap());
    let mut v = ram.open().unwrap();
    v.recall(&[long]).unwrap();
    v.remove(long, &name(gone)).unwrap();
    v.rename(long, &name(other), long, "another.jpg", false).unwrap();
    v.close().unwrap();
    // The old block as it was; another one cannot be read, and the whole list is not to be trusted.
    ram.0.lock().unwrap()[place(at)..place(at) + size].copy_from_slice(&before[place(at)..place(at) + size]);
    ram.0.lock().unwrap()[place(*all.iter().find(|vcn| **vcn != at).unwrap())] = 0;
    let mut told = Vec::new();
    let mut v = ram.open().unwrap();
    assert!(v.look(long, |i| told.push(i.name)).is_err());
    assert!(told.len() > 100, "{}", told.len());
    let there = [gone, other, stays].map(|i| told.contains(&name(i)));
    assert_eq!(there, [false, false, true]);
}
