//! Folders that lose files: macOS does not open one if a single block of its list is left empty, and shows none of the
//! files that are still there (seen 26.12.2026).

use fs_ntfs::attr_io::{self, AttrType};
use fs_ntfs::block_io::BlockIo;
use fs_ntfs::data_runs::{self, DataRun};
use fs_ntfs::{attr_resize, bitmap, fsck, idx_block, index_io, mft_io, mkfs, record_build};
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

fn volume(cluster: u32) -> Volume<Ram> {
    let size = if cluster > 4096 { 130 << 20 } else { 48 << 20 };
    let mut d = Disk::new(Ram(vec![0; size]), size as u64, 512).unwrap();
    mkfs::format_filesystem(&mut d, size as u64, cluster, 1024, None, Some(1)).unwrap();
    d.commit().unwrap();
    Volume::open(d, true).unwrap()
}

/// The same numbers every time.
struct Dice(u64);
impl Dice {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as usize % n
    }
}

/// Every block in use has a name, every name is there once and in order, and the folder is as the check wants it.
fn whole(v: &mut Volume<Ram>, folder: Id, want: &[String], why: &str) {
    let record = folder & 0xffff_ffff_ffff;
    let (_, r) = mft_io::read_mft_record_io(&mut v.disk, record).unwrap();
    if attr_io::find_attribute(&r, AttrType::IndexAllocation, Some("$I30")).is_some() {
        let all = idx_block::load_for_directory_io(&mut v.disk, record).unwrap();
        let reached = all.tree_block_vcns(&mut v.disk).unwrap();
        assert_eq!(reached, all.allocated_block_vcns(), "{why}: blocks nothing leads to");
        for vcn in reached {
            let mut names = Vec::new();
            let block = idx_block::read_indx_block_io(&mut v.disk, &all, vcn).unwrap();
            index_io::collect_indx_block_entries(&block, &mut names).unwrap();
            assert!(!names.is_empty(), "{why}: the block {vcn} is empty");
        }
    }
    let mut seen = Vec::new();
    v.look(folder, |i| seen.push(i.name)).unwrap();
    assert!(
        seen.windows(2).all(|two| two[0] != two[1]),
        "{why}: a name is there twice"
    );
    seen.sort();
    let mut want = want.to_vec();
    want.sort();
    assert!(seen == want, "{why}: {} names of {}", seen.len(), want.len());
    for name in want.iter() {
        assert!(v.find(folder, name).is_ok(), "{why}: no way to {name}");
    }
}

#[test]
fn no_block_of_a_list_is_left_empty() {
    // SEED and RUNS: other folders, or more of them.
    let number = |name, or: u64| std::env::var(name).map_or(or, |n| n.parse().unwrap());
    let (first, runs) = (number("SEED", 1), number("RUNS", 60));
    // In 498 every name around is too long for the root when the one in it goes.
    let seeds = (first..first + runs).chain([498]);
    for (seed, cluster) in seeds.map(|n| (n, if n % 5 == 0 { 65_536 } else { 4096 })) {
        let (mut v, mut dice) = (volume(cluster), Dice(seed));
        let other = v.create(ROOT, "другая", true).unwrap();
        // A long name of its own and a mark leave the folder little room for its list.
        let long = "папка ".to_string() + &"д".repeat([0, 0, 100, 200][dice.below(4)]);
        let folder = v.create(ROOT, &long, true).unwrap();
        if dice.below(4) == 0 {
            v.set_attribute(folder, "tag", Some(&vec![1; dice.below(300)])).unwrap();
        }
        let mut names = Vec::new();
        let new = |dice: &mut Dice, i: usize| {
            let first = ["а", "б", "в", "г", "д", "е"];
            let (a, b) = (first[dice.below(6)], first[dice.below(6)]);
            format!("{a}{b}{i:04}{}", "я".repeat([0, 3, 10, 60, 120, 200][dice.below(6)]))
        };
        for round in 0..3 {
            for i in 0..15 + dice.below(250) {
                let name = new(&mut dice, round * 1000 + i);
                v.create(folder, &name, false)
                    .unwrap_or_else(|e| panic!("{seed}: a new file: {e}"));
                names.push(name);
            }
            for _ in 0..1 + dice.below(8) {
                names.sort();
                let (from, count) = (dice.below(names.len()), 5 + dice.below(60));
                let away: Vec<_> = names[from..names.len().min(from + count)].to_vec();
                for name in away {
                    let done = match dice.below(3) {
                        0 => v.rename(folder, &name, other, &name, false),
                        _ => v.remove(folder, &name),
                    };
                    done.unwrap_or_else(|e| panic!("{seed}: {name} does not go: {e}"));
                    names.retain(|n| *n != name);
                }
                if names.is_empty() {
                    break;
                }
            }
            whole(&mut v, folder, &names, &format!("{seed}, {round}"));
        }
        v.sync().unwrap();
        let report = fsck::check_io(&mut v.disk).unwrap();
        assert!(report.findings.is_empty(), "{seed}: {:?}", report.findings);
    }
}

/// The top block of a list, and the names in it with the blocks below them.
fn top(v: &mut Volume<Ram>, folder: Id) -> (idx_block::IndexAllocation, u64) {
    let record = folder & 0xffff_ffff_ffff;
    let all = idx_block::load_for_directory_io(&mut v.disk, record).unwrap();
    let vcn = all.tree_block_vcns(&mut v.disk).unwrap().into_iter().find(|vcn| {
        let block = idx_block::read_indx_block_io(&mut v.disk, &all, *vcn).unwrap();
        block[0x24] == 1
    });
    (all, vcn.expect("a list of three levels"))
}

/// A list that another system has damaged is not written anew: names nobody sees any more would be lost for good.
#[test]
fn a_damaged_list_stays_as_it_is() {
    let mut v = volume(4096);
    let folder = v.create(ROOT, "папка", true).unwrap();
    let name = |i: usize| format!("{i:04}{}", "я".repeat(150));
    for i in 0..400 {
        v.create(folder, &name(i), false).unwrap();
    }
    v.sync().unwrap();
    let (all, vcn) = top(&mut v, folder);
    // The first entry of the block does not tell any more that others are below it.
    idx_block::update_indx_block_io(&mut v.disk, &all, vcn, |b| {
        let at = 0x18 + u32::from_le_bytes(b[0x18..0x1C].try_into().unwrap()) as usize;
        assert_eq!(b[at + 12] & 3, 1);
        b[at + 12] = 0;
        Ok(())
    })
    .unwrap();
    v.sync().unwrap();
    let was = v.disk.raw.0.clone();
    let mut refused = 0;
    for i in 0..400 {
        refused += v.remove(folder, &name(i)).is_err() as usize;
    }
    v.sync().unwrap();
    assert!(refused > 0);
    // Whatever went, no block with names in it was taken away or written over by the others.
    let blocks = |disk: &[u8]| -> Vec<u8> {
        let first = "0000".encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
        disk.windows(first.len())
            .filter(|w| *w == first)
            .count()
            .to_le_bytes()
            .to_vec()
    };
    assert_eq!(
        blocks(&was),
        blocks(&v.disk.raw.0),
        "the names below are not there any more"
    );
}

/// A folder of so many files whose map of blocks lies out of its record, as Windows keeps it for a crowded one.
fn with_map_elsewhere(cluster: u32, name: &impl Fn(usize) -> String, files: usize) -> (Volume<Ram>, Id) {
    let mut v = volume(cluster);
    let folder = v.create(ROOT, "папка", true).unwrap();
    for i in 0..files {
        v.create(folder, &name(i), false).unwrap();
    }
    v.sync().unwrap();
    let map = bitmap::locate_bitmap_io(&mut v.disk).unwrap();
    let place = bitmap::find_free_run_io(&mut v.disk, &map, 1, 0).unwrap().unwrap();
    bitmap::allocate_io(&mut v.disk, &map, place, 1).unwrap();
    let (mut value, size) = (Vec::new(), u64::from(cluster));
    mft_io::update_mft_record_io(&mut v.disk, folder & 0xffff_ffff_ffff, |r| {
        let a = attr_io::find_attribute(r, AttrType::Bitmap, Some("$I30")).unwrap();
        let start = attr_io::resident_value_start(&a).unwrap();
        value = r[start..start + a.resident_value_length.unwrap() as usize].to_vec();
        let run = DataRun {
            starting_vcn: 0,
            length: 1,
            lcn: Some(place),
        };
        let (runs, len) = (data_runs::encode_runs(&[run]).unwrap(), value.len() as u64);
        let id = u16::from_le_bytes([r[a.attr_offset + 14], r[a.attr_offset + 15]]);
        let new = record_build::build_nonresident_attribute(
            AttrType::Bitmap as u32,
            Some("$I30"),
            id,
            len,
            size,
            len,
            0,
            &runs,
        )?;
        attr_resize::replace_attribute(r, a.attr_offset, &new)
    })
    .unwrap();
    value.resize(cluster as usize, 0);
    v.disk.write_all_at(place * size, &value).unwrap();
    v.sync().unwrap();
    (v, folder)
}

/// The map of the list is said to lie where something else is, and there every bit is set.
#[test]
fn a_map_of_a_list_that_is_not_one_is_not_written_to() {
    let name = |i: usize| format!("a photograph with a long name {i:05}.jpg");
    for own in [true, false] {
        let (mut v, folder) = with_map_elsewhere(4096, &name, 300);
        let map = bitmap::locate_bitmap_io(&mut v.disk).unwrap();
        let map_of = |v: &mut Volume<Ram>, record: u64, kind, name| {
            let (_, r) = mft_io::read_mft_record_io(&mut v.disk, record).unwrap();
            let a = attr_io::find_attribute(&r, kind, name).unwrap();
            let at = a.attr_offset + usize::from(a.non_resident_mapping_pairs_offset.unwrap());
            data_runs::decode_runs(&r[at..a.attr_offset + a.attr_length]).unwrap()[0]
        };
        // The end of the log of Windows with the very same map in it, or a place full of ones.
        let place = if own {
            let log = map_of(&mut v, 2, AttrType::Data, None);
            let now = map_of(&mut v, folder & 0xffff_ffff_ffff, AttrType::Bitmap, Some("$I30"));
            let (mut bits, place) = ([0; 4096], log.lcn.unwrap() + log.length - 1);
            v.disk.read_exact_at(now.lcn.unwrap() * 4096, &mut bits).unwrap();
            v.disk.write_all_at(place * 4096, &bits).unwrap();
            place
        } else {
            let place = bitmap::find_free_run_io(&mut v.disk, &map, 1, 0).unwrap().unwrap();
            bitmap::allocate_io(&mut v.disk, &map, place, 1).unwrap();
            v.disk.write_all_at(place * 4096, &[0xFF; 4096]).unwrap();
            place
        };
        mft_io::update_mft_record_io(&mut v.disk, folder & 0xffff_ffff_ffff, |r| {
            let a = attr_io::find_attribute(r, AttrType::Bitmap, Some("$I30")).unwrap();
            let at = a.attr_offset + usize::from(a.non_resident_mapping_pairs_offset.unwrap());
            let run = DataRun {
                starting_vcn: 0,
                length: 1,
                lcn: Some(place),
            };
            let told = data_runs::encode_runs(&[run]).unwrap();
            assert!(at + told.len() <= a.attr_offset + a.attr_length);
            r[at..at + told.len()].copy_from_slice(&told);
            Ok(())
        })
        .unwrap();
        v.sync().unwrap();
        v.forget_all();
        v.recall(&[folder]).unwrap();
        assert!(v.create(folder, "new", false).is_err(), "own: {own}");
    }
}

/// All its blocks are given back too, and a refused removal changes nothing there.
#[test]
fn the_map_of_a_list_may_lie_elsewhere() {
    let name = |i: usize| format!("{i:04}{}", "я".repeat([3, 120, 200][i % 3]));
    for (cluster, journal) in [(4096, true), (65_536, true), (4096, false), (65_536, false)] {
        let (mut v, folder) = with_map_elsewhere(cluster, &name, 300);
        if !journal {
            v.disk.journal = None;
        }
        let (mut left, mut refused): (Vec<_>, _) = ((0..300).map(name).collect(), 0);
        for from in [0, 40, 7, 90, 3, 0] {
            for gone in left.iter().skip(from).take(37).cloned().collect::<Vec<_>>() {
                match v.remove(folder, &gone) {
                    Ok(()) => left.retain(|n| *n != gone),
                    Err(e) if journal => panic!("{cluster}: {e}"),
                    Err(_) => refused += 1,
                }
            }
            whole(
                &mut v,
                folder,
                &left,
                &format!("{cluster}, {journal}, {} left", left.len()),
            );
        }
        if journal {
            left.drain(..).for_each(|gone| v.remove(folder, &gone).unwrap());
        }
        assert!(journal || refused > 0);
        v.sync().unwrap();
        let report = fsck::check_io(&mut v.disk).unwrap();
        assert!(
            report.findings.is_empty(),
            "{cluster}, {journal}: {:?}",
            report.findings
        );
    }
}

/// After a cut a block may be left that nothing leads to. With old copies of names it is no reason to keep the last
/// file for ever; with a name of a file that is there and is seen nowhere else it stays.
#[test]
fn a_block_nothing_leads_to_is_looked_into() {
    for hidden in [false, true] {
        let mut v = volume(4096);
        let folder = v.create(ROOT, "папка", true).unwrap();
        let other = v.create(ROOT, "другая", true).unwrap();
        let name = |i: usize| format!("{i:04}{}", "я".repeat(60));
        for i in 0..60 {
            v.create(folder, &name(i), false).unwrap();
        }
        v.sync().unwrap();
        // The way to the first block of the list is lost, and the block with its names is still there.
        let record = folder & 0xffff_ffff_ffff;
        let all = idx_block::load_for_directory_io(&mut v.disk, record).unwrap();
        let first = all.tree_block_vcns(&mut v.disk).unwrap()[0];
        let block = idx_block::read_indx_block_io(&mut v.disk, &all, first).unwrap();
        let mut names = Vec::new();
        index_io::collect_indx_block_entries(&block, &mut names).unwrap();
        for i in 0..60 {
            v.remove(folder, &name(i)).unwrap();
        }
        // The folder is as a new one. Again a list, and a block of it nothing leads to.
        for i in 0..60 {
            v.create(folder, &name(i), false).unwrap();
        }
        let all = idx_block::load_for_directory_io(&mut v.disk, record).unwrap();
        let used = all.allocated_block_vcns();
        let spare = (0..all.data_length / 4096).find(|vcn| !used.contains(vcn));
        let Some(spare) = spare else {
            panic!("no block to spare")
        };
        let lost = v.create(other, "потерянный", false).unwrap();
        let mut copy = idx_block::read_indx_block_io(&mut v.disk, &all, used[0]).unwrap();
        copy[0x10..0x18].copy_from_slice(&spare.to_le_bytes());
        let at = 0x18 + u32::from_le_bytes(copy[0x18..0x1C].try_into().unwrap()) as usize;
        if hidden {
            copy[at..at + 8].copy_from_slice(&lost.to_le_bytes());
            let units: Vec<u8> = "потерянный".encode_utf16().flat_map(u16::to_le_bytes).collect();
            copy[at + 0x50] = 10;
            copy[at + 0x52..at + 0x52 + units.len()].copy_from_slice(&units);
            mft_io::update_mft_record_io(&mut v.disk, lost & 0xffff_ffff_ffff, |r| {
                let a = attr_io::find_attribute(r, AttrType::FileName, None).unwrap();
                let start = attr_io::resident_value_start(&a).unwrap();
                r[start..start + 8].copy_from_slice(&folder.to_le_bytes());
                Ok(())
            })
            .unwrap();
        }
        put_block(&mut v, &all, spare, &copy);
        mft_io::update_mft_record_io(&mut v.disk, record, |r| {
            let a = attr_io::find_attribute(r, AttrType::Bitmap, Some("$I30")).unwrap();
            let start = attr_io::resident_value_start(&a).unwrap();
            r[start + spare as usize / 8] |= 1 << (spare % 8);
            Ok(())
        })
        .unwrap();
        for i in 0..59 {
            v.remove(folder, &name(i)).unwrap();
        }
        assert_eq!(v.remove(folder, &name(59)).is_err(), hidden, "the last file");
    }
}

/// A block written whole, with the marks of its sectors.
fn put_block(v: &mut Volume<Ram>, all: &idx_block::IndexAllocation, vcn: u64, clean: &[u8]) {
    let mut b = clean.to_vec();
    let marks = u16::from_le_bytes([b[4], b[5]]) as usize;
    for i in 1..=b.len() / 512 {
        let end = [b[512 * i - 2], b[512 * i - 1]];
        b[marks + 2 * i..marks + 2 * i + 2].copy_from_slice(&end);
        let mark = [b[marks], b[marks + 1]];
        b[512 * i - 2..512 * i].copy_from_slice(&mark);
    }
    let at = idx_block::vcn_to_disk_offset(all, vcn, v.disk.size()).unwrap();
    v.disk.write_all_at(at, &b).unwrap();
}

/// Without a journal that takes the whole list the removal is refused: a power cut in the middle would lose names.
#[test]
fn a_list_is_not_written_anew_without_the_journal() {
    let mut v = volume(4096);
    let folder = v.create(ROOT, "папка", true).unwrap();
    let name = |i: usize| format!("{i:04}{}", "я".repeat([3, 120, 200][i % 3]));
    for i in 0..600 {
        v.create(folder, &name(i), false).unwrap();
    }
    v.sync().unwrap();
    v.disk.journal = None;
    let mut left = Vec::new();
    for i in 0..590 {
        if v.remove(folder, &name(i)).is_err() {
            left.push(name(i));
        }
    }
    assert!(!left.is_empty(), "nothing was refused");
    left.extend((590..600).map(name));
    whole(&mut v, folder, &left, "no journal");
}
