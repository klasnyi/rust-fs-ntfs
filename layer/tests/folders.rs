//! Folders that lose files: macOS does not open one if a single block of its list is left empty, and shows none of the
//! files that are still there (seen 26.12.2026).

use fs_ntfs::attr_io::{self, AttrType};
use fs_ntfs::{fsck, idx_block, index_io, mft_io, mkfs};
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
    seen.sort();
    let mut want = want.to_vec();
    want.sort();
    assert!(seen == want, "{why}: {} names of {}", seen.len(), want.len());
    for name in want.iter().step_by(7) {
        assert!(v.find(folder, name).is_ok(), "{why}: no way to {name}");
    }
}

#[test]
fn no_block_of_a_list_is_left_empty() {
    // SEED and RUNS: other folders, or more of them.
    let number = |name, or: u64| std::env::var(name).map_or(or, |n| n.parse().unwrap());
    let (first, runs) = (number("SEED", 1), number("RUNS", 60));
    for (seed, cluster) in (first..first + runs).map(|n| (n, if n % 5 == 0 { 65_536 } else { 4096 })) {
        let (mut v, mut dice) = (volume(cluster), Dice(seed));
        let other = v.create(ROOT, "другая", true).unwrap();
        // A long name of its own and a mark leave the folder little room for its list.
        let long = "папка ".to_string() + &"д".repeat([0, 0, 100, 200][dice.below(4)]);
        let folder = v.create(ROOT, &long, true).unwrap();
        if dice.below(4) == 0 {
            v.set_attribute(folder, "tag", Some(&vec![1; dice.below(300)])).unwrap();
        }
        let mut names = Vec::new();
        let mut new = |dice: &mut Dice, i: usize| {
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
