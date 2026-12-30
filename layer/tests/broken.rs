//! A damaged disk: random bytes of its records, lists of folders and maps are changed, then the disk is read and worked with.
//! No panic, nothing endless, no memory as large as a number on the disk tells; and a file nobody has worked with stays as it
//! was, with its name, whatever is damaged beside it.
//! RUNS sets how many disks, SEED the first of them; BROKEN is an image of an NTFS volume to damage instead of our own.

use fs_ntfs::attr_io::{self, AttrType};
use fs_ntfs::data_runs;
use fs_ntfs::error::Kind;
use fs_ntfs::mft_io;
use ntfs_layer::disk::{Disk, Raw};
use ntfs_layer::format::format;
use ntfs_layer::volume::{Id, Volume, ROOT};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const RECORD: u64 = 0xffff_ffff_ffff;

/// How much memory a run holds, and the most it held.
struct Counted;
thread_local! { static HELD: Cell<(isize, isize)> = const { Cell::new((0, 0)) }; }
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        held(l.size() as isize);
        System.alloc(l)
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        held(l.size() as isize);
        System.alloc_zeroed(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        held(-(l.size() as isize));
        System.dealloc(p, l)
    }
}
fn held(n: isize) {
    HELD.with(|h| {
        let now = h.get().0 + n;
        h.set((now, h.get().1.max(now)))
    });
}
#[global_allocator]
static COUNTED: Counted = Counted;

/// The disk as it was, and the sectors written since.
struct State {
    start: Arc<Vec<u8>>,
    now: HashMap<u64, [u8; 512]>,
    reads: usize,
}
#[derive(Clone)]
struct Ram(Arc<Mutex<State>>);
impl Raw for Ram {
    fn read(&mut self, at: u64, to: &mut [u8]) -> Result<(), String> {
        let mut s = self.0.lock().unwrap();
        s.reads += 1;
        assert!(s.reads < 300_000, "it reads without an end");
        to.copy_from_slice(&s.start[at as usize..][..to.len()]);
        for (i, part) in to.chunks_mut(512).enumerate() {
            if let Some(new) = s.now.get(&(at / 512 + i as u64)) {
                part.copy_from_slice(new);
            }
        }
        Ok(())
    }
    fn write(&mut self, at: u64, data: &[u8]) -> Result<(), String> {
        let now = &mut self.0.lock().unwrap().now;
        assert!(at.is_multiple_of(512) && data.len().is_multiple_of(512));
        let parts = data.chunks(512).enumerate();
        now.extend(parts.map(|(i, part)| (at / 512 + i as u64, part.try_into().unwrap())));
        Ok(())
    }
    fn barrier(&mut self) -> Result<(), String> {
        Ok(())
    }
}
impl Ram {
    fn new(start: Arc<Vec<u8>>) -> Self {
        let (now, reads) = (HashMap::new(), 0);
        Ram(Arc::new(Mutex::new(State { start, now, reads })))
    }
    fn disk(&self) -> Disk<Ram> {
        let size = self.0.lock().unwrap().start.len() as u64;
        Disk::new(self.clone(), size, 512).unwrap()
    }
}

struct Dice(u64);
impl Dice {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 20
    }
    fn below(&mut self, n: usize) -> usize {
        self.next() as usize % n
    }
    fn pick<T: Clone>(&mut self, all: &[T]) -> T {
        all[self.below(all.len())].clone()
    }
}

/// Files of every kind: small, of many pieces, in long lists, with a name in two folders.
fn ours() -> Vec<u8> {
    let size = 48 << 20;
    let ram = Ram::new(Arc::new(vec![0; size]));
    format(ram.clone(), size as u64, 512, "Broken").unwrap();
    let mut v = Volume::open(ram.disk(), true).unwrap();
    let (long, deep) = (
        v.create(ROOT, "Long", true).unwrap(),
        v.create(ROOT, "Deep", true).unwrap(),
    );
    for i in 0..600 {
        let id = v
            .create(long, &format!("A photograph with a long name {i:04}.jpg"), false)
            .unwrap();
        v.write(id, 0, &vec![i as u8; i % 7 * 1500]).unwrap();
    }
    for i in (0..600).step_by(5) {
        v.remove(long, &format!("A photograph with a long name {i:04}.jpg"))
            .unwrap();
    }
    let mut at = deep;
    for i in 0..5 {
        for k in 0..12 {
            let id = v.create(at, &format!("file {i} {k}"), false).unwrap();
            v.write(id, 0, &vec![k as u8 + 1; k * k * 700]).unwrap();
        }
        at = v.create(at, &format!("folder {i}"), true).unwrap();
    }
    // Two files that grow in turn are made of many pieces.
    let both = ["one", "two"].map(|n| v.create(ROOT, n, false).unwrap());
    for i in 0..150u64 {
        for id in both {
            v.write(id, i * 4096, &[i as u8 + 1; 4096]).unwrap();
            v.sync().unwrap();
        }
    }
    v.link(ROOT, "one", deep, "one more name").unwrap();
    let id = v.find(ROOT, "two").unwrap();
    v.set_attribute(id, "tag", Some(&[7; 9000])).unwrap();
    v.close().unwrap();
    let s = ram.0.lock().unwrap();
    let mut data = s.start.to_vec();
    s.now
        .iter()
        .for_each(|(at, new)| data[*at as usize * 512..][..512].copy_from_slice(new));
    data
}

/// What lies where on the whole disk.
struct Places {
    /// Every record in use: where it is, the record it belongs to, whether that is a folder.
    records: BTreeMap<u64, (u64, u64, bool)>,
    /// Ranges of bytes, the record they belong to and the kind of the attribute.
    used: Vec<(u64, u64, u64, u32)>,
    record_size: u64,
}
fn places(ram: &Ram) -> Places {
    let mut d = ram.disk();
    let boot = mft_io::read_boot_params_io(&mut d).unwrap();
    let (mut records, mut used) = (BTreeMap::new(), Vec::new());
    let (_, table) = mft_io::read_mft_record_io(&mut d, 0).unwrap();
    let data = attr_io::find_attribute(&table, AttrType::Data, None).unwrap();
    for n in 0..data.non_resident_value_length.unwrap() / boot.file_record_size {
        let Ok((_, r)) = mft_io::read_mft_record_io(&mut d, n) else {
            continue;
        };
        if r[0x16] & 1 == 0 {
            continue;
        }
        let base = u64::from_le_bytes(r[0x20..0x28].try_into().unwrap()) & RECORD;
        let owner = if base == 0 { n } else { base };
        let at = mft_io::mft_record_offset_io(&mut d, &boot, n).unwrap();
        records.insert(n, (at, owner, r[0x16] & 2 != 0));
        for a in attr_io::iter_attributes(&r).filter(|a| !a.is_resident) {
            let from = a.attr_offset + usize::from(a.non_resident_mapping_pairs_offset.unwrap());
            for run in data_runs::decode_runs(&r[from..a.attr_offset + a.attr_length]).unwrap() {
                let Some(lcn) = run.lcn else { continue };
                used.push((
                    lcn * boot.cluster_size,
                    (lcn + run.length) * boot.cluster_size,
                    owner,
                    a.type_code,
                ));
            }
        }
    }
    let record_size = boot.file_record_size;
    Places {
        records,
        used,
        record_size,
    }
}

/// Damages a few places, and tells the records they belong to; `None` for the maps and the table, which tell where to write.
fn damage(data: &mut [u8], p: &Places, dice: &mut Dice) -> Vec<(Option<u64>, String)> {
    let all: Vec<_> = p.records.iter().map(|(n, r)| (*n, *r)).collect();
    let lists: Vec<_> = p
        .used
        .iter()
        .filter(|u| u.3 == AttrType::IndexAllocation as u32)
        .collect();
    let maps: Vec<_> = p
        .used
        .iter()
        .filter(|u| u.3 == AttrType::Bitmap as u32 || u.2 == 6)
        .collect();
    let mut done = Vec::new();
    for _ in 0..1 + dice.below(3) {
        let (from, length, owner, what) = match dice.below(20) {
            0 => (0, 90, None, "the first sector".into()),
            1 => {
                let m = dice.pick(&maps);
                (m.0, m.1 - m.0, None, format!("the map of {}", m.2))
            }
            2..=8 => {
                let l = dice.pick(&lists);
                let block = l.0 + dice.below(((l.1 - l.0) / 4096) as usize) as u64 * 4096;
                (
                    block,
                    dice.pick(&[0x100, 4096]),
                    Some(l.2),
                    format!("the list of {}", l.2),
                )
            }
            n => {
                // Folders and what the disk itself needs come as often as all the rest.
                let few: Vec<_> = all.iter().filter(|r| r.1 .2 || r.0 < 12).cloned().collect();
                let (n, (at, owner, _)) = dice.pick(if n < 13 { &few } else { &all });
                let used = u32::from_le_bytes(data[at as usize + 0x18..][..4].try_into().unwrap());
                (
                    at,
                    u64::from(used).clamp(1, p.record_size),
                    (n > 0).then_some(owner),
                    format!("record {n} of {owner}"),
                )
            }
        };
        let n = dice.pick(&[1, 1, 2, 4, 8]);
        let at = (from + dice.below(length as usize) as u64) / n * n;
        let value = match dice.below(4) {
            0 => 0,
            1 => u64::MAX,
            2 => dice.next() % 300,
            _ => dice.next() << 24 ^ dice.next(),
        };
        data[at as usize..][..n as usize].copy_from_slice(&value.to_le_bytes()[..n as usize]);
        done.push((owner, format!("{what}, {n} bytes at {}: {value:#x}", at - from)));
    }
    done
}

type Names = BTreeMap<(Id, String), (Id, bool)>;
/// The length and a sum of the content, by the folder and the name.
type Content = HashMap<(u64, String), (u64, u64)>;
/// Every name that can be seen, down from the root.
fn walk(v: &mut Volume<Ram>, mut content: Option<&mut Content>, folders: &mut Vec<u64>) -> Names {
    let (mut all, mut left, mut been) = (Names::new(), vec![ROOT], HashSet::new());
    while let Some(folder) = left.pop() {
        let (mut files, mut buf) = (Vec::new(), vec![0; 1 << 16]);
        if !been.insert(folder) {
            continue;
        }
        if v.look(folder, |i| files.push(i)).is_ok() {
            folders.push(folder & RECORD);
        }
        for i in files {
            // A damaged letter may make two names one.
            let other = all.insert((folder, i.name.clone()), (i.id, i.is_dir));
            if let Some(other) = other {
                all.insert((folder, format!("{} twice {}", i.name, other.0)), other);
            }
            if i.is_dir {
                left.push(i.id);
            }
            let (Some(all), false) = (&mut content, i.is_dir) else {
                continue;
            };
            let (mut at, mut sum) = (0, 0u64);
            let whole = loop {
                match v.read(i.id, at, &mut buf) {
                    Ok(n) if n > 0 && at < 64 << 20 => {
                        at += n as u64;
                        sum = buf[..n]
                            .iter()
                            .fold(sum, |s, b| s.wrapping_mul(1_099_511_628_211) ^ u64::from(*b));
                    }
                    end => break end.is_ok(),
                }
            };
            if whole {
                all.insert((folder & RECORD, i.name), (at, sum));
            }
        }
    }
    all
}

/// Which file a name belongs to on the whole disk.
type Known = HashMap<(u64, String), u64>;

/// Work with whatever can be seen. The files it was about, by their names on the whole disk, and whether a damaged one was
/// among them: where its content lies nobody can tell.
fn work(
    v: &mut Volume<Ram>,
    dice: &mut Dice,
    names: &Names,
    bad: &HashSet<u64>,
    known: &Known,
) -> (HashSet<u64>, bool, usize) {
    let (mut touched, mut blind, mut done) = (HashSet::new(), false, 0);
    let all: Vec<_> = names.iter().map(|((f, n), (i, d))| (*f, n.clone(), *i, *d)).collect();
    let mut folders: Vec<Id> = all.iter().filter(|e| e.3).map(|e| e.2).collect();
    folders.push(ROOT);
    // Half of the work is where the damage is.
    let near: Vec<_> = all.iter().filter(|e| bad.contains(&(e.0 & RECORD))).cloned().collect();
    let near_folders: Vec<_> = folders
        .iter()
        .filter(|f| bad.contains(&(**f & RECORD)))
        .cloned()
        .collect();
    for step in 0..40 {
        let from = if dice.below(2) == 0 && !near.is_empty() {
            &near
        } else {
            &all
        };
        let near_this = dice.below(2) == 0 && !near_folders.is_empty();
        let to = dice.pick(if near_this { &near_folders } else { &folders });
        let new = format!("new {step} {}", "x".repeat(dice.pick(&[0, 3, 60, 200])));
        let e = (!from.is_empty()).then(|| dice.pick(from));
        let what = dice.below(10);
        if let (3.., Some((folder, name, id, _))) = (what, &e) {
            let file = known
                .get(&(folder & RECORD, name.clone()))
                .copied()
                .unwrap_or(id & RECORD);
            touched.insert(file);
            blind |= bad.contains(&file) || bad.contains(&(id & RECORD));
        }
        let result = match (what, e) {
            (0..=2, _) | (_, None) => v
                .recall(&[to])
                .and_then(|()| v.create(to, &new, step % 5 == 0).map(|_| ())),
            (3..=5, Some((_, _, id, false))) => {
                let data = vec![0xEE; dice.pick(&[10, 5000, 100_000])];
                v.recall(&[id]).and_then(|()| v.write(id, dice.next() % 20_000, &data))
            }
            (6..=8, Some((folder, name, ..))) => v.recall(&[folder]).and_then(|()| v.remove(folder, &name)),
            (_, Some((folder, name, ..))) => v
                .recall(&[folder, to])
                .and_then(|()| v.rename(folder, &name, to, &new, false)),
        };
        match result {
            Ok(()) => done += 1,
            // As the call from Swift does.
            Err(e) if e.kind() != Kind::Exists => v.forget_all(),
            Err(_) => {}
        }
        if dice.below(12) == 0 {
            let _ = v.sync();
        }
    }
    let _ = v.close();
    (touched, blind, done)
}

/// What has changed that nobody has asked for. `blind`: which blocks are free, or where a file lies, is not known any more,
/// and only what the disk itself needs is looked at.
fn harm(ram: &Ram, p: &Places, touched: &HashSet<u64>, blind: bool) -> Option<String> {
    let s = ram.0.lock().unwrap();
    let changed = |from: u64, to: u64| {
        (from / 512..to.div_ceil(512)).any(|n| {
            s.now
                .get(&n)
                .is_some_and(|new| s.start[n as usize * 512..][..512] != new[..])
        })
    };
    if changed(0, 512) {
        return Some("the first sector".into());
    }
    for (n, (at, owner, folder)) in &p.records {
        if *owner > 11 && !folder && !touched.contains(owner) && changed(*at, at + p.record_size) {
            return Some(format!("the record {n} of the file {owner}"));
        }
    }
    let data = AttrType::Data as u32;
    let file = p
        .used
        .iter()
        .find(|u| !blind && u.2 > 11 && u.3 == data && !touched.contains(&u.2) && changed(u.0, u.1));
    file.map(|u| format!("the content of the file {}", u.2))
}

fn number(name: &str, or: u64) -> u64 {
    std::env::var(name).map_or(or, |n| n.parse().unwrap())
}

#[test]
fn a_damaged_disk_costs_nobody_another_file() {
    let whole = std::env::var("BROKEN").map_or_else(|_| ours(), |f| std::fs::read(f).unwrap());
    let p = places(&Ram::new(Arc::new(whole.clone())));
    let (first, runs) = (number("SEED", 1), number("RUNS", 1000));
    let (next, wrong) = (AtomicU64::new(first), Mutex::new(Vec::new()));
    let total = Mutex::new([0usize; 6]);
    let (known, content): (Known, Content) = {
        let mut v = Volume::open(Ram::new(Arc::new(whole.clone())).disk(), false).unwrap();
        let mut content = Content::new();
        let names = walk(&mut v, Some(&mut content), &mut Vec::new());
        (
            names
                .into_iter()
                .map(|((f, n), (i, _))| ((f & RECORD, n), i & RECORD))
                .collect(),
            content,
        )
    };
    let run = |seed: u64| {
        let (mut dice, mut data) = (Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15)), whole.clone());
        let what = damage(&mut data, &p, &mut dice);
        // Which blocks are free is not known any more.
        let lost = what
            .iter()
            .any(|w| w.0 == Some(6) || w.0.is_none() && !w.1.starts_with("the map of 0"));
        let bad: HashSet<u64> = what.iter().filter_map(|w| w.0).collect();
        let start = Arc::new(data);
        HELD.set((0, 0));
        let (stage, seen) = (Cell::new("reading"), Cell::new([0usize; 6]));
        let all = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let (ram, mut told) = (Ram::new(start.clone()), None);
            if let Ok(mut v) = Volume::open(ram.disk(), false) {
                let (mut seen, mut folders) = (Content::new(), Vec::new());
                let names = walk(&mut v, Some(&mut seen), &mut folders);
                // A file whose own record is not damaged is read as it was, or not at all.
                let whole = |k: &(u64, String)| known.get(k).is_some_and(|n| !bad.contains(n));
                let other = seen
                    .iter()
                    .find(|(k, c)| whole(k) && content.get(k).is_some_and(|was| was != *c));
                let other = other.map(|((f, n), _)| format!("'{n}' in {f} is read otherwise than it was"));
                // A folder is told whole, or not at all; a name may have other letters by now.
                let names: HashSet<_> = names
                    .iter()
                    .flat_map(|((f, n), i)| [(f & RECORD, n.clone(), 0), (f & RECORD, String::new(), i.0 & RECORD)])
                    .collect();
                let hidden = known.iter().find(|((f, n), i)| {
                    folders.contains(f)
                        && !names.contains(&(*f, n.clone(), 0))
                        && !names.contains(&(*f, String::new(), **i))
                });
                told = other.or(hidden.map(|((f, n), _)| format!("the name '{n}' in {f} is hidden")));
                assert!(ram.0.lock().unwrap().now.is_empty(), "it writes though it only reads");
            }
            stage.set("work");
            let ram = Ram::new(start.clone());
            let Ok(mut v) = Volume::open(ram.disk(), true) else {
                seen.set([1, 0, 0, 0, 0, 0]);
                return told;
            };
            let before = walk(&mut v, None, &mut Vec::new());
            let (touched, blind, done) = work(&mut v, &mut dice, &before, &bad, &known);
            stage.set("the check");
            seen.set([1, 1, done, before.len(), 0, 0]);
            let harm = harm(&ram, &p, &touched, blind || lost);
            ram.0.lock().unwrap().reads = 0;
            let after = match Volume::open(ram.disk(), false) {
                Ok(mut v) => walk(&mut v, None, &mut Vec::new()),
                Err(e) => return Some(format!("it does not open any more: {e}")),
            };
            let gone = before.iter().find(|(k, (id, _))| {
                // A name that led to a wrong file has no number of its own.
                let own = known.get(&(k.0 & RECORD, k.1.clone())) == Some(&(id & RECORD));
                let there = after.get(k).is_some_and(|a| !own || a.0 == *id);
                let moved =
                    std::iter::successors(Some(k.0), |f| before.iter().find(|(_, v)| v.0 == *f).map(|(k, _)| k.0));
                !there && !touched.contains(&(id & RECORD)) && !moved.take(50).any(|f| touched.contains(&(f & RECORD)))
            });
            harm.or(told).or(gone
                .filter(|_| !lost)
                .map(|((f, n), _)| format!("the name '{n}' in {} is gone", f & RECORD)))
        }));
        let most = HELD.get().1 >> 20;
        let mut bads = Vec::new();
        match all {
            Err(why) => {
                let why = why
                    .downcast_ref::<String>()
                    .cloned()
                    .or(why.downcast_ref::<&str>().map(|s| s.to_string()));
                bads.push(format!("PANIC in {}: {}", stage.get(), why.unwrap_or_default()));
            }
            Ok(Some(h)) => bads.push(format!("{}: {h}", if lost { "LOST" } else { "HARM" })),
            Ok(None) => {}
        }
        if most > 100 {
            bads.push(format!("MEMORY: {most} MB"));
        }
        let mut t = total.lock().unwrap();
        t.iter_mut().zip(seen.get()).for_each(|(a, b)| *a += b);
        t[4] = t[4].max(most as usize);
        if !bads.is_empty() {
            wrong.lock().unwrap().push((
                seed,
                lost,
                format!(
                    "{seed}: {bads:?} after {:?}",
                    what.iter().map(|w| &w.1).collect::<Vec<_>>()
                ),
            ));
        }
    };
    std::thread::scope(|s| {
        for _ in 0..number("THREADS", 6) {
            s.spawn(|| loop {
                let seed = next.fetch_add(1, Ordering::Relaxed);
                if seed >= first + runs {
                    return;
                }
                let begun = std::time::Instant::now();
                run(seed);
                if begun.elapsed().as_secs() > 20 {
                    wrong
                        .lock()
                        .unwrap()
                        .push((seed, false, format!("{seed}: it took {:?}", begun.elapsed())));
                }
            });
        }
    });
    let mut wrong = wrong.into_inner().unwrap();
    wrong.sort();
    let t = total.into_inner().unwrap();
    println!(
        "disks {}, open for writing {}, done {}, names seen {}, most memory {} MB",
        t[0], t[1], t[2], t[3], t[4]
    );
    wrong.iter().for_each(|w| println!("{}", w.2));
    assert!(wrong.is_empty(), "{} of {runs}", wrong.len());
}

/// Whatever is damaged, the volume gets another size with every file that could be read, or is left as it was.
#[test]
fn a_damaged_disk_gets_another_size_with_its_files_or_not_at_all() {
    let whole = std::env::var("BROKEN").map_or_else(|_| ours(), |f| std::fs::read(f).unwrap());
    let p = places(&Ram::new(Arc::new(whole.clone())));
    let (first, runs) = (number("SEED", 1), number("RUNS", 1000));
    let (next, wrong, total) = (AtomicU64::new(first), Mutex::new(Vec::new()), Mutex::new([0usize; 3]));
    let known: Known = {
        let mut v = Volume::open(Ram::new(Arc::new(whole.clone())).disk(), false).unwrap();
        let names = walk(&mut v, None, &mut Vec::new()).into_iter();
        names.map(|((f, n), (i, _))| ((f & RECORD, n), i & RECORD)).collect()
    };
    let files = |ram: &Ram| {
        let mut seen = Content::new();
        ram.0.lock().unwrap().reads = 0;
        let mut v = Volume::open(ram.disk(), false).map_err(|e| e.to_string())?;
        walk(&mut v, Some(&mut seen), &mut Vec::new());
        Ok::<_, String>(seen)
    };
    let run = |seed: u64| {
        let (mut dice, mut data) = (Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15)), whole.clone());
        // Every fifth one is not damaged at all.
        let what = if seed.is_multiple_of(5) {
            Vec::new()
        } else {
            damage(&mut data, &p, &mut dice)
        };
        let bad: HashSet<u64> = what.iter().filter_map(|w| w.0).collect();
        let (old, larger) = (data.len() as u64, seed.is_multiple_of(2));
        if larger {
            data.resize(data.len() * 3, 0);
        }
        let ram = Ram::new(Arc::new(data));
        let all = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Option<String> {
            let was = files(&ram).ok()?;
            let mut v = Volume::open(ram.disk(), true).ok()?;
            let least = v.room(0).map(|r| r.least);
            let size = if larger {
                old * (1 + dice.next() % 2) + (dice.next() % old) / 4096 * 4096
            } else {
                least.unwrap_or(old / 2)
            };
            let done = v.resize(size, &mut |_, _| true);
            let closed = v.close();
            let mut t = total.lock().unwrap();
            t[0] += 1;
            t[usize::from(done.is_ok() && closed.is_ok()) + 1] += 1;
            drop(t);
            let now = match files(&ram) {
                Ok(now) => now,
                Err(e) => return Some(format!("it does not open any more: {e}")),
            };
            // A file whose own record is damaged may be read from a place of the disk itself, and what is there changes.
            let own = |k: &(u64, String)| known.get(k).is_some_and(|n| !bad.contains(n));
            let lost = |now: &Content, when| {
                let lost = was.iter().find(|(k, c)| own(k) && now.get(k) != Some(c));
                lost.map(|((f, n), _)| format!("the file '{n}' in {} is another one {when}, {done:?}", f & RECORD))
            };
            if done.is_err() || closed.is_err() {
                return lost(&now, "at once");
            }
            // Whatever is free now is free indeed: a new file takes all of it, and the others stay.
            let mut v = Volume::open(ram.disk(), true).ok()?;
            if let Ok(id) = v.create(ROOT, "\u{1}new", false) {
                let (mut at, piece) = (0, vec![0xA5; 1 << 20]);
                while v.write(id, at, &piece).is_ok() {
                    at += piece.len() as u64;
                }
            }
            let _ = v.close();
            lost(&now, "at once").or_else(|| lost(&files(&ram).ok()?, "after a new one"))
        }));
        let bad = match all {
            Err(why) => Some(format!(
                "PANIC: {:?}",
                why.downcast_ref::<String>()
                    .cloned()
                    .or(why.downcast_ref::<&str>().map(|s| s.to_string()))
            )),
            Ok(bad) => bad,
        };
        if what.is_empty() && total.lock().unwrap()[2] == 0 {
            return wrong.lock().unwrap().push(format!("{seed}: a whole disk is refused"));
        }
        if let Some(bad) = bad {
            let what: Vec<_> = what.iter().map(|w| &w.1).collect();
            wrong.lock().unwrap().push(format!("{seed}: {bad} after {what:?}"));
        }
    };
    std::thread::scope(|s| {
        for _ in 0..number("THREADS", 6) {
            s.spawn(|| loop {
                let seed = next.fetch_add(1, Ordering::Relaxed);
                if seed >= first + runs {
                    return;
                }
                run(seed);
            });
        }
    });
    let (wrong, t) = (wrong.into_inner().unwrap(), total.into_inner().unwrap());
    println!("disks {}, refused {}, done {}", t[0], t[1], t[2]);
    wrong.iter().for_each(|w| println!("{w}"));
    assert!(wrong.is_empty(), "{} of {runs}", wrong.len());
    assert!(t[2] * 3 > t[0], "most are refused, that proves little");
}
