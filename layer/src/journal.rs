//! What is about to change on the disk, written down before it changes: after a power cut the
//! program finishes the work, and the disk is whole without `chkdsk`.
//!
//! The journal lies inside `$LogFile`, the log of Windows, past its first pages. Windows starts
//! from those pages, refuses a disk where they are not its own, and changes them whenever it
//! works with the disk; what follows them it does not mind (seen on Windows, 24.12.2026). Their
//! content is a part of the checksum here, so once Windows has worked with the disk after us our
//! records are no longer valid, and nothing old is written over its changes.
//!
//! There are two places for records, taken in turn: while one is written, the other is whole.
//!
//! Some programs leave the log of Windows empty, all 0xFF. Windows makes a new one there, but with anything of ours in it asks for a
//! full repair (seen on Windows, 28.12.2026). So in such a log every place is made empty again.

use crate::disk::Raw;
use sha2::{Digest, Sha256};
use std::ops::Range;

type Result<T> = std::result::Result<T, String>;

/// What Windows starts from; never written here.
pub const HEAD: usize = 16 << 10;
const MAGIC: &[u8; 8] = b"DISKLOG1";
/// Magic, checksum, number of the record, number of sectors.
const FIXED: usize = 8 + 32 + 8 + 4;
/// For every sector: its place, and checks of what may be there before the change is made.
const ENTRY: usize = 8 + 2 * 4;
/// More than this never waits for one commit.
const PLACE_LIMIT: u64 = 16 << 20;

pub struct Journal {
    /// The log on the disk: offsets and lengths.
    log: Vec<(u64, u64)>,
    sector: usize,
    /// The length of each of the two places.
    place: u64,
    /// The number of the next record.
    next: u64,
    /// The log is an empty one, and so much of each place may hold something of ours.
    empty: Option<[u64; 2]>,
}

const EMPTY: u8 = 0xFF;

/// One sector: where it is, and what it will hold.
pub struct Change {
    pub at: u64,
    pub new: Vec<u8>,
    pub before: Before,
}

/// Checks of what the disk may hold until then: what is there now, and what is written there on
/// the way.
pub type Before = [[u8; 4]; 2];

/// Anything: the place may be written over before the next record.
pub const ANY: Before = [[0; 4]; 2];

pub fn check(sector: &[u8]) -> [u8; 4] {
    Sha256::digest(sector)[..4].try_into().expect("four bytes")
}

fn number<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    b[at..at + N].try_into().expect("inside the record")
}

/// Calls `f` for every piece of the log from `from` on, with its place on the disk.
pub fn pieces(
    log: &[(u64, u64)],
    from: u64,
    len: usize,
    mut f: impl FnMut(u64, Range<usize>) -> Result<()>,
) -> Result<()> {
    let (mut skip, mut done) = (from, 0);
    for &(at, size) in log {
        if skip >= size {
            skip -= size;
            continue;
        }
        let n = ((size - skip) as usize).min(len - done);
        f(at + skip, done..done + n)?;
        (skip, done) = (0, done + n);
        if done == len {
            return Ok(());
        }
    }
    Err("past the end of the log".into())
}

impl Journal {
    /// `None` for a log too small to hold anything of use. `head`: its first pages.
    pub fn new(log: Vec<(u64, u64)>, sector: usize, head: &[u8]) -> Option<Self> {
        let size: u64 = log.iter().map(|r| r.1).sum();
        let place = (size.saturating_sub(HEAD as u64) / 2).min(PLACE_LIMIT) / sector as u64 * sector as u64;
        let whole = log.iter().all(|r| r.0 % sector as u64 == 0 && r.1 % sector as u64 == 0);
        (whole && place >= 256 << 10).then_some(Journal {
            log,
            sector,
            place,
            next: 1,
            empty: head.iter().all(|&b| b == EMPTY).then_some([place; 2]),
        })
    }

    fn header(&self, sectors: usize) -> usize {
        (FIXED + sectors * ENTRY).next_multiple_of(self.sector)
    }

    /// How many sectors one record holds.
    pub fn room(&self) -> usize {
        (self.place as usize - self.sector) / (self.sector + ENTRY)
    }

    fn pieces(&self, from: u64, len: usize, f: impl FnMut(u64, Range<usize>) -> Result<()>) -> Result<()> {
        pieces(&self.log, from, len, f)
    }

    fn read<R: Raw>(&self, raw: &mut R, from: u64, len: usize) -> Result<Vec<u8>> {
        let mut buf = vec![0; len];
        self.pieces(from, len, |at, r| raw.read(at, &mut buf[r]))?;
        Ok(buf)
    }

    fn start(&self, record: u64) -> u64 {
        HEAD as u64 + record % 2 * self.place
    }

    fn sum<R: Raw>(&self, raw: &mut R, record: &[u8]) -> Result<[u8; 32]> {
        let mut h = Sha256::new();
        h.update(self.read(raw, 0, HEAD)?);
        h.update(&record[40..]);
        Ok(h.finalize().into())
    }

    /// Write the changes down. The caller asks for a barrier before it makes them.
    pub fn write<R: Raw>(&mut self, raw: &mut R, changes: &[Change]) -> Result<()> {
        let header = self.header(changes.len());
        let mut b = vec![0; header];
        b[..8].copy_from_slice(MAGIC);
        b[40..48].copy_from_slice(&self.next.to_le_bytes());
        b[48..52].copy_from_slice(&(changes.len() as u32).to_le_bytes());
        for (c, e) in changes.iter().zip(b[FIXED..].chunks_exact_mut(ENTRY)) {
            e[..8].copy_from_slice(&c.at.to_le_bytes());
            e[8..].copy_from_slice(c.before.as_flattened());
        }
        changes.iter().for_each(|c| b.extend_from_slice(&c.new));
        let sum = self.sum(raw, &b)?;
        b[8..40].copy_from_slice(&sum);
        if let Some(used) = &mut self.empty {
            let used = &mut used[(self.next % 2) as usize];
            *used = (*used).max(b.len() as u64);
        }
        self.pieces(self.start(self.next), b.len(), |at, r| raw.write(at, &b[r]))?;
        self.next += 1;
        Ok(())
    }

    fn record<R: Raw>(&self, raw: &mut R, place: u64) -> Result<Option<(u64, Vec<Change>)>> {
        let first = self.read(raw, self.start(place), self.sector)?;
        let sectors = u32::from_le_bytes(number(&first, 48)) as usize;
        if !first.starts_with(MAGIC) || sectors > self.room() {
            return Ok(None);
        }
        let header = self.header(sectors);
        let b = self.read(raw, self.start(place), header + sectors * self.sector)?;
        if self.sum(raw, &b)? != number(&b, 8) {
            return Ok(None);
        }
        let entries = b[FIXED..header].chunks_exact(ENTRY).take(sectors);
        let changes = entries
            .zip(b[header..].chunks_exact(self.sector))
            .map(|(e, new)| Change {
                at: u64::from_le_bytes(number(e, 0)),
                new: new.to_vec(),
                before: [number(e, 8), number(e, 12)],
            });
        Ok(Some((u64::from_le_bytes(number(&b, 40)), changes.collect())))
    }

    /// The last changes written down, if every sector still holds what it held before them or
    /// holds them already; otherwise somebody else has worked with the disk. The first sector of
    /// a volume never changes.
    pub fn last<R: Raw>(&mut self, raw: &mut R, size: u64) -> Result<Option<Vec<Change>>> {
        let (a, b) = (self.record(raw, 0)?, self.record(raw, 1)?);
        let Some((number, changes)) = [a, b].into_iter().flatten().max_by_key(|r| r.0) else {
            return Ok(None);
        };
        let sector = self.sector as u64;
        if changes
            .iter()
            .any(|c| c.at == 0 || c.at % sector != 0 || c.at > size - sector)
        {
            return Ok(None);
        }
        for c in changes.iter().filter(|c| c.before != ANY) {
            let mut now = vec![0; self.sector];
            raw.read(c.at, &mut now)?;
            if now != c.new && !c.before.contains(&check(&now)) {
                return Ok(None);
            }
        }
        self.next = number + 1;
        Ok(Some(changes))
    }

    /// Nothing is written down any more.
    pub fn erase<R: Raw>(&mut self, raw: &mut R) -> Result<()> {
        // The beginning of a record is all of it, but not in an empty log.
        let (fill, used) = self.empty.map_or((0, [self.sector as u64; 2]), |used| (EMPTY, used));
        let block = vec![fill; 1 << 20];
        for place in 0..2 {
            let mut done = 0;
            while done < used[place as usize] {
                let n = (used[place as usize] - done).min(block.len() as u64);
                self.pieces(self.start(place) + done, n as usize, |at, r| raw.write(at, &block[r]))?;
                done += n;
            }
        }
        raw.barrier()?;
        self.empty = self.empty.map(|_| [0; 2]);
        Ok(())
    }

    /// Something of ours is still in an empty log: the disk has failed while it was thrown away.
    pub fn has_left(&self) -> bool {
        self.empty.is_some_and(|used| used != [0; 2])
    }

    /// Nobody else works in an empty log: what a power cut has left there goes. `all`: the log is empty as a whole.
    pub fn tidy<R: Raw>(&mut self, raw: &mut R, all: bool) -> Result<()> {
        match self.empty {
            Some(_) if all => self.empty = Some([0; 2]),
            Some(_) => self.erase(raw)?,
            None => {}
        }
        Ok(())
    }
}
