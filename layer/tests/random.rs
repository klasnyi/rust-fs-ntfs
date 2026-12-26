//! Random work with files, the power going off anywhere in it, and what the disk holds after that:
//! the files as they were at some moment since the last sync, and nothing broken.
//! RUNS sets how many runs every test makes, SEED the first of them; a failure names its seed.

use fs_ntfs::error::{Error, Kind};
use fs_ntfs::fsck;
use ntfs_layer::disk::{Disk, Raw};
use ntfs_layer::format::format;
use ntfs_layer::volume::{Id, Volume, ROOT};
use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::{Arc, Mutex};

const SIZE: usize = 24 << 20;
const BLOCK: usize = 4096;
/// The log as `format` makes it; our journal lies past its first pages.
const LOG: Range<usize> = 36 * BLOCK..(36 + 944) * BLOCK;
const JOURNAL: Range<usize> = LOG.start + (16 << 10)..LOG.end;
const OPERATIONS: usize = 150;
const SHORT: usize = 20_000;

struct Dice(u64);
impl Dice {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(25_214_903_917).wrapping_add(11) % (1 << 48);
        (self.0 >> 17) as usize % n
    }
    fn pick<T: Clone>(&mut self, all: &[T]) -> T {
        all[self.below(all.len())].clone()
    }
}

struct Memory {
    data: Vec<u8>,
    /// Writes that reached the disk; `None` is a barrier.
    events: Vec<Option<(usize, Vec<u8>)>>,
    /// The first write after so many events fails, a part of it done.
    fail: Option<usize>,
}

#[derive(Clone)]
struct Ram(Arc<Mutex<Memory>>);
impl Raw for Ram {
    fn read(&mut self, at: u64, to: &mut [u8]) -> Result<(), String> {
        to.copy_from_slice(&self.0.lock().unwrap().data[at as usize..][..to.len()]);
        Ok(())
    }
    fn write(&mut self, at: u64, data: &[u8]) -> Result<(), String> {
        let (mut m, at) = (self.0.lock().unwrap(), at as usize);
        let before = m.events.len();
        let fails = m.fail.take_if(|n| *n <= before).is_some();
        let data = &data[..if fails {
            data.len() / 2 / BLOCK * BLOCK
        } else {
            data.len()
        }];
        m.data[at..at + data.len()].copy_from_slice(data);
        m.events.push(Some((at, data.to_vec())));
        (!fails).then_some(()).ok_or("the write failed".into())
    }
    fn barrier(&mut self) -> Result<(), String> {
        self.0.lock().unwrap().events.push(None);
        Ok(())
    }
}
impl Ram {
    fn new(data: Vec<u8>) -> Self {
        let (events, fail) = (Vec::new(), None);
        Ram(Arc::new(Mutex::new(Memory { data, events, fail })))
    }
    fn data(&self) -> Vec<u8> {
        self.0.lock().unwrap().data.clone()
    }
    fn disk(&self, sector: usize) -> Disk<Ram> {
        Disk::new(self.clone(), SIZE as u64, sector as u32).unwrap()
    }
}

/// Attributes, and under names of their own the marks and the place a link leads to.
type Extras = BTreeMap<String, Vec<u8>>;
/// Names, the number of the file, which they may share, and its content; a folder has none.
type Tree = BTreeMap<String, (usize, Option<Arc<Vec<u8>>>, Extras)>;
/// How many events there were, whether everything was synced, and the files.
type Moment = (usize, bool, Tree);

fn place<'a>(v: &mut Volume<Ram>, path: &'a str) -> Result<(Id, &'a str), Error> {
    let (up, name) = path.rsplit_once('/').unwrap();
    Ok((up.split('/').skip(1).try_fold(ROOT, |up, name| v.find(up, name))?, name))
}

/// One operation. `tree` becomes what the files have to be after it, though it may fail.
fn change(v: &mut Volume<Ram>, tree: &mut Tree, dice: &mut Dice, longest: usize) -> Result<(), Error> {
    let (now, n) = (tree.clone(), dice.below(1 << 30));
    let all: Vec<String> = now.keys().cloned().collect();
    let (files, mut folders): (Vec<_>, Vec<_>) = all.iter().cloned().partition(|name| now[name].1.is_some());
    folders.push(String::new());
    // Long names fill file records, and a file goes on in more of them.
    let new = format!("{}/{}{n}", dice.pick(&folders), "длинное ".repeat(dice.below(20)));
    let (to, new_name) = place(v, &new)?;
    let kind = if files.is_empty() { 0 } else { dice.below(24) };
    let marks = |m: usize| Extras::from([("marks".into(), vec![m as u8])]);
    if kind < 4 {
        let folder = dice.below(5) == 0;
        tree.insert(new.clone(), (n, (!folder).then(Arc::default), marks(0)));
        if folder || n % 3 > 0 {
            return v.create(to, new_name, folder).map(drop);
        }
        let place = "place/".repeat(n % 20 + 1);
        let link = tree.get_mut(&new).expect("just made");
        link.2.insert("leads to".into(), place.clone().into());
        return v.link_to(to, new_name, &place).map(drop);
    }
    let path = dice.pick(if kind < 16 { &files } else { &all });
    let (up, name) = place(v, &path)?;
    let (number, content, mut extras) = now[&path].clone();
    if kind < 15 && extras.contains_key("leads to") {
        return Ok(());
    }
    if kind < 15 {
        let (id, mut content, most) = (v.find(up, name)?, content.unwrap().to_vec(), [longest, SHORT][n % 2]);
        let data: Vec<u8> = (0..=dice.below(most)).map(|_| dice.below(256) as u8).collect();
        let anywhere = dice.below(content.len() + 9000);
        let at = dice.pick(&[content.len(), anywhere, anywhere]);
        let size = [content.len().max(at + data.len()), dice.pick(&[0, anywhere])][usize::from(kind > 12)];
        content.resize(size, 0);
        if kind < 13 {
            content[at..at + data.len()].copy_from_slice(&data);
        }
        let (content, names) = (Arc::new(content), tree.values_mut().filter(|f| f.0 == number));
        names.for_each(|f| f.1 = Some(content.clone()));
        if kind < 13 {
            return v.write(id, at as u64, &data);
        }
        return v.set_size(id, size as u64);
    }
    if kind == 15 {
        tree.insert(new.clone(), now[&path].clone());
        return v.link(up, name, to, new_name);
    }
    if kind == 16 {
        tree.remove(&path);
        return v.remove(up, name);
    }
    if kind > 19 {
        let (id, name, long) = (v.find(up, name)?, format!("user.{}", n % 4), dice.pick(&[300, 9000]));
        let value = (n % 3 > 0).then(|| vec![n as u8; n % long]);
        let old = extras.remove(if kind == 23 { "marks" } else { &name });
        match (kind, &value) {
            (23, _) => extras.extend(marks(n % 4)),
            (_, Some(value)) => extras.extend([(name.clone(), value.clone())]),
            _ => {}
        }
        let names = tree.values_mut().filter(|f| f.0 == number);
        names.for_each(|f| f.2 = extras.clone());
        return match kind {
            23 => v.set_marks(id, n as u32 % 4, 3 - n as u32 % 4),
            _ if old.is_none() && value.is_none() => Ok(()),
            _ => v.set_attribute(id, &name, value.as_deref()),
        };
    }
    let target = if dice.below(3) > 0 { new } else { dice.pick(&files) };
    // Two names of one file: such a rename changes nothing.
    if now.get(&target).is_none_or(|f| f.0 != number) {
        let moves = |name: &String| *name == path || name.starts_with(&format!("{path}/"));
        tree.retain(|name, _| !moves(name));
        let moved = now.iter().filter(|(name, _)| moves(name));
        tree.extend(moved.map(|(name, file)| (name.replacen(&path, &target, 1), file.clone())));
    }
    let (to, new_name) = place(v, &target)?;
    v.rename(up, name, to, new_name, true)
}

/// What lies in the first of `folders`, which lies in the others.
fn look(v: &mut Volume<Ram>, folders: &[Id], path: &str) -> Result<Tree, Error> {
    let mut seen = Tree::new();
    for e in v.list(folders[0])? {
        let (path, id) = (format!("{path}/{}", e.name), v.find(folders[0], &e.name)?);
        assert!(!folders.contains(&id), "a folder lies in itself: {path}");
        if e.is_dir {
            seen.append(&mut look(v, &[&[id], folders].concat(), &path)?);
        }
        let (mut data, mut at) = (vec![0; if e.is_dir { 0 } else { v.stat(id)?.size as usize }], 0);
        while at < data.len() {
            at += v.read(id, at as u64, &mut data[at..])?.max(1);
        }
        let marks = vec![v.stat(id)?.file_attributes as u8 & 3];
        let mut extras = Extras::from([("marks".into(), marks)]);
        for name in v.attributes(id)? {
            extras.insert(name.clone(), v.attribute(id, &name)?);
        }
        extras.extend(v.target(id)?.map(|place| ("leads to".into(), place.into())));
        seen.insert(path, (id as usize, (!e.is_dir).then(|| Arc::new(data)), extras));
    }
    Ok(seen)
}

/// The first name by which `seen` is not `tree`. A file may also be made of what it held in
/// `moments`: what does not fit in the journal is written over in its place.
fn differs(seen: &Tree, tree: &Tree, moments: &[Moment]) -> Option<String> {
    let same = |name: &&String| match (seen.get(*name), tree.get(*name)) {
        (Some((_, Some(a), x)), Some((number, Some(b), y))) if a != b && a.len() == b.len() && x == y => {
            let then = |m: &Moment| m.2.values().find(|f| f.0 == *number)?.1.clone();
            let mut all: Vec<_> = moments.iter().filter_map(then).collect();
            all.dedup_by(|a, b| Arc::ptr_eq(a, b));
            (0..a.len()).all(|i| all.iter().any(|c| c.get(i) == Some(&a[i])))
        }
        (a, b) => a.map(|f| (&f.1, &f.2)) == b.map(|f| (&f.1, &f.2)),
    };
    seen.keys().chain(tree.keys()).find(|name| !same(name)).cloned()
}

/// Works with the disk, with one sync in so many operations, and closes it, also in the middle.
fn work(ram: &Ram, tree: &Tree, dice: &mut Dice, [longest, sync, sector]: [usize; 3]) -> Vec<Moment> {
    let open = || (0..2).find_map(|_| Volume::open(ram.disk(sector), true).ok()).unwrap();
    let (mut v, mut tree, mut moments) = (open(), tree.clone(), vec![(0, true, tree.clone())]);
    let fails_later = || ram.0.lock().unwrap().fail.is_some();
    let mut good = fails_later();
    for left in (0..OPERATIONS).rev() {
        let before = tree.clone();
        if let Err(e) = change(&mut v, &mut tree, dice, longest) {
            let kinds = [Kind::NoSpace, Kind::NotEmpty, Kind::NotDirectory, Kind::Invalid];
            let texts = ["exceeds record capacity", "the write failed"];
            let known = kinds.contains(&e.kind()) || texts.iter().any(|t| e.to_string().contains(t));
            assert!(known, "refused: {e}");
            // It is done whole or not at all; the disk may have failed after it was done.
            let seen = look(&mut v, &[ROOT], "").unwrap();
            if differs(&seen, &tree, &[]).is_some() {
                assert_eq!(differs(&seen, &before, &[]), None, "done in part: {e}");
                tree = before;
            }
        }
        let mut synced = dice.below(sync) == 0 && v.sync().is_ok();
        if dice.below(3 * sync) == 0 || left == 0 {
            // After a failure the first call or both say so; a disk called closed has no mark.
            let closed = v.close().or_else(|_| v.close()).is_ok();
            assert!(
                closed || good && !fails_later(),
                "not closed, and the disk has not failed"
            );
            assert!(
                !closed || !fsck::is_dirty_io(&mut ram.disk(sector)).unwrap(),
                "it is marked"
            );
            (v, synced) = (open(), true);
            good = fails_later();
        }
        moments.push((ram.0.lock().unwrap().events.len(), synced, tree.clone()));
    }
    moments
}

/// The disk as the power leaves it: everything up to a barrier is there, and of what was written
/// after it only some pieces. Which events are those; with `near` they come soon after it.
fn cut(ram: &Ram, start: &[u8], near: Option<usize>, tear: usize, dice: &mut Dice) -> (Vec<u8>, Range<usize>) {
    let events = &ram.0.lock().unwrap().events;
    let mut parts = vec![0];
    parts.extend((1..=events.len()).filter(|i| events[i - 1].is_none()));
    let (any, soon) = (dice.below(parts.len()), dice.below(8));
    let part = near.map_or(any, |event| parts.partition_point(|p| *p <= event) - 1 + soon);
    let part = part.min(parts.len() - 1);
    parts.push(events.len());
    let (mut disk, share, part) = (start.to_vec(), dice.below(9), parts[part]..parts[part + 1]);
    for (i, event) in events[..part.end].iter().enumerate() {
        let Some((at, data)) = event else { continue };
        for (k, piece) in data.chunks(tear).enumerate() {
            if i < part.start || dice.below(8) < share {
                disk[at + k * tear..][..piece.len()].copy_from_slice(piece);
            }
        }
    }
    (disk, part)
}

/// Windows makes shorter logs too: of this one 132 blocks are left, and 812 become free. Its record
/// has a copy in the middle of the disk, and the map of used blocks comes right after the log.
fn shorten_log(disk: &mut [u8]) {
    for record in [18 << 10, SIZE / 2 + (2 << 10)] {
        // Its length, its last block, and its only piece: so many blocks from the 36th on.
        for (old, new) in [(0x3B_0000u64, 132u64 << 12), (943, 131), (0x2403_B012, 0x2400_8412)] {
            let words = disk[record..][..1024].chunks_mut(8);
            let those = words.filter(|w| **w == old.to_le_bytes());
            those.for_each(|w| w.copy_from_slice(&new.to_le_bytes()));
        }
    }
    for block in 36 + 132..36 + 944 {
        disk[LOG.end + block / 8] &= !(1 << (block % 8));
    }
}

fn runs(run: impl Fn(Vec<u8>, Dice)) {
    let ram = Ram::new(vec![0; SIZE]);
    format(ram.clone(), SIZE as u64, 512, "").unwrap();
    assert!(ram.data()[LOG].starts_with(b"RSTR"), "the log is not where it was");
    let number = |name, or| std::env::var(name).map_or(or, |s| s.parse().expect(name));
    for seed in (number("SEED", 1)..).take(number("RUNS", 80) as usize) {
        let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(ram.data(), Dice(seed))));
        assert!(done.is_ok(), "see above; SEED={seed} RUNS=1 repeats it");
    }
}

/// Work with the disk, power cuts in it, up to two more while the program puts the disk in
/// order; then more work with a disk that went through this. A short log is for small sectors.
fn comes_back(longest: usize, sync: usize, short_log: bool, one_write_fails: bool) {
    runs(|mut start, mut dice| {
        let (large, mut tree) = (if short_log { 512 } else { BLOCK }, Tree::new());
        let sector = dice.pick(&[512, large]);
        if short_log {
            shorten_log(&mut start);
        }
        for _ in 0..2 {
            let (ram, before) = (Ram::new(start.clone()), start.clone());
            let failure = one_write_fails.then(|| dice.below(300));
            ram.0.lock().unwrap().fail = failure;
            let moments = work(&ram, &tree, &mut dice, [longest, sync, sector]);
            for _ in 0..20 {
                let tear = dice.pick(&[sector, BLOCK]);
                let (mut disk, part) = cut(&ram, &before, failure, tear, &mut dice);
                for _ in 0..dice.below(3) {
                    let again = Ram::new(disk.clone());
                    drop(Volume::open(again.disk(sector), true));
                    disk = cut(&again, &disk, None, tear, &mut dice).0;
                }
                let (ram, why) = (Ram::new(disk), format!("cut in the events {part:?}"));
                let mut v = Volume::open(ram.disk(sector), true).expect(&why);
                let seen = look(&mut v, &[ROOT], "").expect(&why);
                let report = fsck::check_io(&mut ram.disk(sector)).unwrap();
                assert!(!report.dirty && report.findings.is_empty(), "{why}: {report:?}");
                let last = moments.iter().rposition(|m| m.1 && m.0 <= part.start).unwrap();
                let end = moments.iter().position(|m| m.0 >= part.end).unwrap().max(last);
                let may = &moments[last..=end];
                let mixed = if longest > SHORT { may } else { &[] };
                let moment = may.iter().rfind(|m| differs(&seen, &m.2, mixed).is_none());
                let wrong = || differs(&seen, &moments[end].2, mixed);
                assert!(moment.is_some(), "{why}: files of no moment, see {:?}", wrong());
                (start, tree) = (ram.data(), moment.unwrap().2.clone());
                tree.iter_mut().for_each(|(name, f)| f.1 = seen[name].1.clone());
            }
        }
    });
}

#[test]
fn small_writes_are_there_whole_or_not_at_all() {
    comes_back(SHORT, 20, false, false);
}

#[test]
fn large_content_goes_past_the_journal() {
    comes_back(200_000, 20, false, false);
}

#[test]
fn a_batch_does_not_fit_in_a_short_journal() {
    comes_back(60_000, 150, true, false);
}

#[test]
fn a_write_fails_and_the_work_goes_on() {
    comes_back(SHORT, 6, false, true);
}

/// It takes the mark off, works with the disk, closes it, and knows nothing of our journal.
#[test]
fn what_another_program_left_stays_so() {
    let other = |ram: &Ram, dice: &mut Dice| {
        let mut disk = ram.disk(512);
        fsck::clear_dirty_io(&mut disk)?;
        disk.commit()?;
        let mut v = Volume::open(ram.disk(512), true)?;
        // A cut may leave the mark and its copy different; any change writes both.
        v.create(ROOT, "theirs", false)?;
        let mut tree = look(&mut v, &[ROOT], "")?;
        for _ in 0..dice.below(4) {
            let _ = change(&mut v, &mut tree, dice, SHORT);
        }
        v.close()
    };
    let rest = |ram: &Ram| [&ram.data()[..JOURNAL.start], &ram.data()[JOURNAL.end..]].concat();
    runs(|new, mut dice| {
        let (ram, mut tried) = (Ram::new(new.clone()), 0);
        work(&ram, &Tree::new(), &mut dice, [SHORT, 20, 512]);
        for _ in 0..20 {
            let disk = cut(&ram, &new, None, BLOCK, &mut dice).0;
            let ram = Ram::new(disk.clone());
            ram.0.lock().unwrap().data[JOURNAL].fill(0);
            // Without our journal a disk may be too broken to work with.
            if other(&ram, &mut dice).is_ok() {
                ram.0.lock().unwrap().data[JOURNAL].copy_from_slice(&disk[JOURNAL]);
                let left = rest(&ram);
                drop(Volume::open(ram.disk(512), true));
                assert!(rest(&ram) == left, "we changed what another program left");
                tried += 1;
            }
        }
        assert!(tried > 0, "no disk the other program could work with");
    });
}
