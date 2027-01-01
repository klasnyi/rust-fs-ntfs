//! What waits goes to the disk: the journal and the steps, as `disk` tells.

use super::{sum, Disk, Raw, Step, Waiting, ORDER, WRITE_LIMIT};
use crate::journal::{check, Change, Journal, ANY};
use fs_ntfs::block_io::BlockIo;
use std::collections::BTreeMap;

impl<R: Raw> Disk<R> {
    /// Everything the engine changed is on the disk when this returns. After an error it all
    /// still waits: the disk may hold a part of it, and every step can be repeated.
    pub fn commit(&mut self) -> Result<(), String> {
        let mut waiting = std::mem::take(&mut self.waiting);
        let done = self.write_out(&mut waiting);
        match done {
            Ok(()) => self.changes = 0,
            Err(_) => {
                self.changes = waiting.values().filter(|w| w.step != Step::Content).count();
                self.waiting = waiting;
                // Some of it may be there: a barrier comes before the journal is written again.
                self.unordered = true;
            }
        }
        done
    }

    /// Whether the cluster at `at` was in use before these changes, and whether it is after them.
    fn in_use(&mut self, at: u64, waiting: &BTreeMap<u64, Waiting>) -> Result<(bool, bool), String> {
        let bit = at / self.map.cluster;
        let mut byte = bit / 8;
        for i in 0..self.map.clusters.len() {
            let (from, to) = self.map.clusters[i];
            if byte >= to - from {
                byte -= to - from;
                continue;
            }
            let place = from + byte;
            let sector = place / self.sector as u64 * self.sector as u64;
            let skip = (place - sector) as usize;
            let (was, is) = match waiting.get(&sector) {
                Some(w) if w.step == Step::Bits => (w.was[skip], w.data[skip]),
                _ => {
                    let mut b = [0];
                    self.read_on_disk(place, &mut b)?;
                    (b[0], b[0])
                }
            };
            return Ok((was >> (bit % 8) & 1 == 1, is >> (bit % 8) & 1 == 1));
        }
        Ok((true, true))
    }

    /// Tells content of places used before from the rest, and drops what lies in places given
    /// back: nothing will lead there. Places marked free all along are not in the journal, for
    /// something else may be written there before the next record.
    fn sort_out(&mut self, waiting: &mut BTreeMap<u64, Waiting>) -> Result<(), String> {
        if self.map.clusters.is_empty() {
            return Ok(());
        }
        let (mut cluster, mut used) = (u64::MAX, (true, true));
        let all: Vec<u64> = waiting
            .iter()
            .filter(|(_, w)| w.step != Step::Bits)
            .map(|(&at, _)| at)
            .collect();
        for at in all {
            if at / self.map.cluster != cluster {
                cluster = at / self.map.cluster;
                used = self.in_use(at, waiting)?;
            }
            let w = waiting.get_mut(&at).expect("just listed");
            match used {
                (true, false) => drop(waiting.remove(&at)),
                (false, false) => w.step = Step::Content,
                (true, true) if w.step == Step::Content => w.step = Step::Again,
                _ => {}
            }
        }
        // Content in a used place may stay out of a journal too short for it: then it is on the
        // disk before the journal tells of the files it belongs to.
        let room = self.journal.as_ref().map_or(0, Journal::room);
        if waiting.values().filter(|w| w.step != Step::Content).count() > room {
            let again = waiting.values_mut().filter(|w| w.step == Step::Again);
            again.for_each(|w| w.step = Step::Content);
        }
        Ok(())
    }

    /// Content first is in its place, now everything else is written down.
    fn write_down(&mut self, waiting: &BTreeMap<u64, Waiting>) -> Result<(), String> {
        let Some(mut journal) = self.journal.take() else {
            return Ok(());
        };
        let done = self.write_to(&mut journal, waiting);
        self.journal = Some(journal);
        done
    }

    fn write_to(&mut self, journal: &mut Journal, waiting: &BTreeMap<u64, Waiting>) -> Result<(), String> {
        let count = waiting.values().filter(|w| w.step != Step::Content).count();
        if count > journal.room() {
            return journal.erase(&mut self.raw);
        }
        if count > 0 {
            let mut changes = Vec::new();
            for (&at, w) in waiting.iter().filter(|(_, w)| w.step != Step::Content) {
                // Large content goes past the queue and may be there before the next record.
                let mut before = ANY;
                if w.step != Step::Again {
                    let mut old = vec![0; self.sector];
                    self.read_disk(at, &mut old)?;
                    // The bits taken into use are there before the ones given back are cleared.
                    let between = w.was.iter().zip(&w.data).map(|(o, n)| o | n).collect::<Vec<_>>();
                    before = [check(&old), check(&between)];
                }
                changes.push(Change {
                    at,
                    new: w.data.clone(),
                    before,
                });
            }
            journal.write(&mut self.raw, &changes)?;
            self.raw.barrier()?;
        }
        Ok(())
    }

    /// Changes found in the journal after a power cut wait again; `commit` finishes them.
    pub fn take_up(&mut self, changes: Vec<Change>) {
        for c in changes {
            let step = Step::Again;
            self.wait(
                c.at,
                Some(Waiting {
                    step,
                    data: c.new,
                    was: Vec::new(),
                }),
            );
        }
    }

    /// A disk may say it has written what it has not.
    fn see_copies(&mut self) -> Result<(), String> {
        let mut b = Vec::new();
        for &(at, n, right) in &self.copies {
            b.resize(n, 0);
            self.raw.read(at, &mut b)?;
            if sum(&b) != right {
                self.spoiled = true;
                return Err(format!("the disk does not keep what was written at {at}"));
            }
        }
        self.copies.clear();
        self.copies_before = 0;
        Ok(())
    }

    fn write_out(&mut self, waiting: &mut BTreeMap<u64, Waiting>) -> Result<(), String> {
        self.sort_out(waiting)?;
        let waiting = &*waiting;
        for step in ORDER {
            if step == Step::Again {
                self.write_down(waiting)?;
            }
            let mut run: Vec<u8> = Vec::new();
            let (mut start, mut wrote) = (0, false);
            for (&at, w) in waiting {
                let mut data = std::borrow::Cow::Borrowed(&w.data);
                match (w.step, step) {
                    (Step::Bits, Step::Again) => data.to_mut().iter_mut().zip(&w.was).for_each(|(n, o)| *n |= o),
                    (Step::Bits, Step::Bits) if w.was.iter().zip(&w.data).all(|(o, n)| o & !n == 0) => continue,
                    (a, b) if a == b => {}
                    _ => continue,
                }
                if !run.is_empty() && (at != start + run.len() as u64 || run.len() >= WRITE_LIMIT) {
                    self.write_disk(start, &run)?;
                    run.clear();
                }
                if run.is_empty() {
                    start = at;
                }
                run.extend_from_slice(&data);
                wrote = true;
            }
            if wrote {
                self.write_disk(start, &run)?;
            }
            if wrote || (step == Step::Content && self.unordered) {
                self.raw.barrier()?;
                self.unordered = false;
            }
            if step == Step::Content {
                self.see_copies()?;
            }
        }
        Ok(())
    }

    /// Content goes to the disk at once: nothing leads to it yet, or it is the file's own place.
    pub(super) fn write_content(&mut self, at: u64, data: &[u8]) -> Result<(), String> {
        self.write_disk(at, data)?;
        self.unordered = true;
        let old: Vec<u64> = self
            .waiting
            .range(at..at + data.len() as u64)
            .map(|(&k, _)| k)
            .collect();
        old.into_iter().for_each(|k| self.wait(k, None));
        Ok(())
    }

    /// One long operation must not fill the memory with content.
    pub(super) fn spill_content(&mut self) -> Result<(), String> {
        let all: Vec<(u64, Vec<u8>)> = self
            .waiting
            .iter()
            .filter(|(_, w)| w.step == Step::Content)
            .map(|(&at, w)| (at, w.data.clone()))
            .collect();
        let mut run: (u64, Vec<u8>) = (0, Vec::new());
        for (at, data) in all {
            if at != run.0 + run.1.len() as u64 || run.1.len() >= WRITE_LIMIT {
                if !run.1.is_empty() {
                    self.write_content(run.0, &run.1)?;
                }
                run = (at, Vec::new());
            }
            run.1.extend_from_slice(&data);
        }
        if run.1.is_empty() {
            Ok(())
        } else {
            self.write_content(run.0, &run.1)
        }
    }
}
