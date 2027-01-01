//! The disk under the engines of exFAT and FAT, which have no journal of their own.
//!
//! What an engine writes waits here and goes to the disk together, in steps with a barrier after each:
//!
//!  1. content, into clusters free until now;
//!  2. the mark «not closed»;
//!  3. everything else, written down in our journal (see `journal`);
//!  4. clusters taken into use;
//!  5. folders: first what is added, then what is taken away;
//!  6. clusters given back.
//!
//! So wherever the power goes off, the program finishes the work later, and for a computer that does not know the journal every
//! file that was there is whole. A cluster given back is not taken again before that has reached the disk. An operation the engine
//! could not finish is undone here whole.

mod commit;

use super::shape::{Format, Shape, LAST};
use crate::disk::Raw;
use crate::journal::{check, Change, Journal};
use std::collections::{BTreeMap, HashMap};

type Result<T> = std::result::Result<T, String>;

const WAITING_LIMIT: usize = 8 << 20;
const CACHE_LIMIT: usize = 8 << 20;
const BLOCK: usize = 4096;
/// Content written in pieces this large does not wait.
const LARGE: usize = 64 << 10;
const WRITE_LIMIT: usize = 1 << 20;

#[derive(Clone)]
struct Waiting {
    data: Vec<u8>,
    /// It lies in a cluster that is free on the disk: nothing leads there yet.
    content: bool,
}

pub struct Gather<R> {
    pub raw: R,
    pub journal: Option<Journal>,
    shape: Option<Shape>,
    /// A bit for every cluster in use on the disk.
    used: Vec<u64>,
    size: u64,
    sector: usize,
    waiting: BTreeMap<u64, Waiting>,
    /// How many of them are not content.
    notes: usize,
    before: Option<HashMap<u64, Option<Waiting>>>,
    /// The operation that is going on has written something.
    pub touched: bool,
    /// It needs a cluster that was given back and is not free on the disk yet.
    pub commit_first: bool,
    /// Nothing is taken from the engine: it is being let go.
    pub deaf: bool,
    /// The disk is marked as not closed.
    pub marked: bool,
    /// Only one of its two marks says so.
    pub half_marked: bool,
    unordered: bool,
    /// The disk has refused something: what has gone past the queue may be lost, so nothing is written any more, and the mark stays.
    broken: bool,
    /// exFAT keeps in its first sector how full it is, in hundredths: as the engine has told it last.
    full: Option<u8>,
    cache: HashMap<u64, Vec<u8>>,
}

fn bit(set: &[u64], n: u64) -> bool {
    set.get((n / 64) as usize).is_some_and(|w| w >> (n % 64) & 1 == 1)
}

impl<R: Raw> Gather<R> {
    pub fn new(raw: R, size: u64, sector: u32) -> Result<Self> {
        if !sector.is_power_of_two() || !(512..=4096).contains(&sector) || !size.is_multiple_of(u64::from(sector)) {
            return Err(format!("sector size {sector}, disk size {size}"));
        }
        Ok(Gather {
            raw,
            journal: None,
            shape: None,
            used: vec![],
            size,
            sector: sector as usize,
            waiting: BTreeMap::new(),
            notes: 0,
            before: None,
            touched: false,
            commit_first: false,
            deaf: false,
            marked: false,
            half_marked: false,
            unordered: false,
            broken: false,
            full: None,
            cache: HashMap::new(),
        })
    }

    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn sector(&self) -> usize {
        self.sector
    }

    /// Now it is known what the places mean. `used` is read from the disk.
    pub fn learn(&mut self, shape: Shape) -> Result<()> {
        self.used = vec![0; (shape.count as usize + 2).div_ceil(64)];
        let places = match shape.format {
            Format::ExFat => shape.bits.clone(),
            _ => vec![(shape.fat, shape.fat + (shape.count + 2) * shape.width())],
        };
        let mut b = vec![0; WRITE_LIMIT];
        self.shape = Some(shape);
        for (from, to) in places {
            let mut at = from;
            while at < to {
                let n = (to - at).min(b.len() as u64) as usize;
                self.read_disk(at, &mut b[..n])?;
                self.count_in(at, &b[..n]);
                at += n as u64;
            }
        }
        Ok(())
    }

    pub fn knows(&self) -> bool {
        self.shape.is_some()
    }

    pub fn is_used(&self, cluster: u64) -> bool {
        bit(&self.used, cluster)
    }

    /// The part of the table, or of the bits, from `at`: the number of its first cluster.
    fn first_in(&self, at: u64) -> Option<u64> {
        let s = self.shape.as_ref()?;
        if s.format != Format::ExFat {
            let inside = (s.fat..s.fat + s.fat_length * s.fats).contains(&at);
            return inside.then(|| (at - s.fat) % s.fat_length / s.width());
        }
        let mut bytes = 0;
        for &(from, to) in &s.bits {
            if (from..to).contains(&at) {
                return Some((bytes + at - from) * 8 + 2);
            }
            bytes += to - from;
        }
        None
    }

    /// Calls `f` with every cluster this part of the table tells of and whether it is in use.
    fn each(&self, at: u64, b: &[u8], mut f: impl FnMut(u64, bool)) {
        let (Some(s), Some(first)) = (&self.shape, self.first_in(at)) else {
            return;
        };
        if s.format == Format::ExFat {
            (0..b.len() as u64 * 8).for_each(|i| f(first + i, b[(i / 8) as usize] >> (i % 8) & 1 == 1));
        } else {
            let all = b.chunks_exact(s.width() as usize).zip(first..);
            all.for_each(|(e, n)| f(n, s.link(e) != 0));
        }
    }

    fn count_in(&mut self, at: u64, b: &[u8]) {
        let mut used = std::mem::take(&mut self.used);
        self.each(at, b, |n, is| {
            if let Some(w) = used.get_mut((n / 64) as usize) {
                *w = *w & !(1 << (n % 64)) | u64::from(is) << (n % 64);
            }
        });
        self.used = used;
    }

    fn inside(&self, at: u64, len: usize) -> Result<()> {
        match at.checked_add(len as u64) {
            Some(end) if end <= self.size => Ok(()),
            _ => Err(format!("{len} bytes at {at} do not fit in a disk of {}", self.size)),
        }
    }

    pub fn forget(&mut self) {
        self.cache.clear();
    }

    /// The disk as it is now, whatever waits here.
    pub fn read_disk(&mut self, at: u64, buf: &mut [u8]) -> Result<()> {
        self.inside(at, buf.len())?;
        let whole = at.is_multiple_of(self.sector as u64) && buf.len().is_multiple_of(self.sector);
        if buf.len() >= LARGE && whole {
            return self.raw.read(at, buf);
        }
        let block = self.sector.max(BLOCK) as u64;
        let end = at + buf.len() as u64;
        let mut from = at / block * block;
        while from < end {
            if !self.cache.contains_key(&from) {
                let mut d = vec![0; block.min(self.size - from) as usize];
                self.raw.read(from, &mut d)?;
                if self.cache.len() * block as usize >= CACHE_LIMIT {
                    self.cache.clear();
                }
                self.cache.insert(from, d);
            }
            let d = &self.cache[&from];
            let (a, b) = (from.max(at), (from + d.len() as u64).min(end));
            buf[(a - at) as usize..(b - at) as usize].copy_from_slice(&d[(a - from) as usize..(b - from) as usize]);
            from += block;
        }
        Ok(())
    }

    fn write_disk(&mut self, at: u64, data: &[u8]) -> Result<()> {
        let block = self.sector.max(BLOCK) as u64;
        let mut from = at / block * block;
        while from < at + data.len() as u64 {
            self.cache.remove(&from);
            from += block;
        }
        self.hear(|raw| raw.write(at, data))
    }

    /// A failure of the disk is remembered.
    pub fn hear<T>(&mut self, act: impl FnOnce(&mut R) -> Result<T>) -> Result<T> {
        if self.broken {
            return Err("the disk has failed".into());
        }
        let done = act(&mut self.raw);
        self.broken = done.is_err();
        done
    }
    pub fn barrier(&mut self) -> Result<()> {
        self.hear(R::barrier)
    }

    /// The disk as the engine left it, but always closed: the marks are made here.
    pub fn read(&mut self, at: u64, buf: &mut [u8]) -> Result<()> {
        self.read_disk(at, buf)?;
        let (sector, end) = (self.sector as u64, at + buf.len() as u64);
        for (&from, w) in self.waiting.range(at / sector * sector..end) {
            let (a, b) = (from.max(at), (from + sector).min(end));
            buf[(a - at) as usize..(b - at) as usize]
                .copy_from_slice(&w.data[(a - from) as usize..(b - from) as usize]);
        }
        if let Some(s) = &self.shape {
            let mut set = |place: u64, mask: u8, on: bool| {
                if let Some(b) = place.checked_sub(at).and_then(|i| buf.get_mut(i as usize)) {
                    *b = if on { *b | mask } else { *b & !mask };
                }
            };
            // And so is what the disk has told of its own errors: whoever has opened the volume knows it.
            set(s.mark().0 as u64, s.mark().1 | s.mark().1 << 1, false);
            if let Some((place, mask)) = s.second_mark() {
                (0..s.fats).for_each(|i| set(place + i * s.fat_length, mask | mask >> 1, true));
            }
        }
        Ok(())
    }

    fn wait(&mut self, at: u64, w: Option<Waiting>) {
        let counts = |w: &Waiting| usize::from(!w.content);
        self.notes += w.as_ref().map_or(0, counts);
        let old = match w {
            Some(w) => self.waiting.insert(at, w),
            None => self.waiting.remove(&at),
        };
        self.notes -= old.as_ref().map_or(0, counts);
        if let Some(before) = &mut self.before {
            before.entry(at).or_insert(old);
        }
    }

    pub fn write(&mut self, at: u64, data: &[u8]) -> Result<()> {
        if self.deaf || self.broken {
            return Err("nothing is written any more".into());
        }
        self.inside(at, data.len())?;
        self.touched = true;
        let (sector, end) = (self.sector as u64, at + data.len() as u64);
        let mut from = at;
        while from < end {
            let part = |to: u64| &data[(from - at) as usize..(to - at) as usize];
            let cluster = self.shape.as_ref().and_then(|s| Some((s.cluster_at(from)?, s.cluster)));
            // A run of free clusters at once.
            if let Some((mut n, size)) = cluster.filter(|c| !self.is_used(c.0)) {
                let shape = self.shape.as_ref().expect("it has told the cluster");
                let mut to = (shape.place(n) + size).min(end);
                while to < end && to - from < WRITE_LIMIT as u64 && shape.is_cluster(n + 1) && !self.is_used(n + 1) {
                    n += 1;
                    to = (to + size).min(end);
                }
                let to = to.min(from + WRITE_LIMIT as u64);
                if to - from >= LARGE as u64 && from % sector == 0 && to % sector == 0 {
                    self.write_disk(from, part(to))?;
                    self.unordered = true;
                    let old: Vec<u64> = self.waiting.range(from..to).map(|(&k, _)| k).collect();
                    old.into_iter().for_each(|k| self.wait(k, None));
                    from = to;
                    continue;
                }
            }
            let to = (from / sector * sector + sector).min(end);
            let content = cluster.is_some_and(|c| !self.is_used(c.0));
            self.put(from, part(to), content)?;
            from = to;
        }
        Ok(())
    }

    fn put(&mut self, at: u64, part: &[u8], content: bool) -> Result<()> {
        let sector = self.sector as u64;
        let place = at / sector * sector;
        let skip = (at - place) as usize;
        let mut data = vec![0; self.sector];
        self.read(place, &mut data)?;
        if self.first_in(place).is_some() {
            let mut was = vec![];
            self.each(place, &data, |_, is| was.push(is));
            data[skip..skip + part.len()].copy_from_slice(part);
            let (mut i, mut again) = (0, false);
            self.each(place, &data, |n, is| {
                again |= is && !was[i] && self.is_used(n);
                i += 1;
            });
            if again {
                self.commit_first = true;
                return Err("given back and not on the disk yet".into());
            }
        } else {
            data[skip..skip + part.len()].copy_from_slice(part);
        }
        if place == 0 {
            self.full = Some(data[112]);
        }
        self.wait(place, Some(Waiting { data, content }));
        Ok(())
    }

    /// An operation starts.
    pub fn begin(&mut self) {
        self.before = Some(HashMap::new());
        (self.commit_first, self.touched) = (false, false);
    }
    pub fn keep(&mut self) {
        self.before = None;
    }
    pub fn undo(&mut self) {
        for (at, w) in self.before.take().into_iter().flatten() {
            self.wait(at, w);
        }
    }

    /// Enough waits: memory is short, or the journal, where one more operation has to fit too.
    pub fn is_full(&self) -> bool {
        let room = self.journal.as_ref().map_or(usize::MAX, |j| j.room() / 2);
        self.waiting.len() * self.sector >= WAITING_LIMIT || self.notes >= room
    }
}
