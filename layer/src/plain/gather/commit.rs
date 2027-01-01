//! What waits goes to the disk: the journal and the steps, as `gather` tells.

use super::{check, Change, Format, Gather, Raw, Result, Waiting, LAST, WRITE_LIMIT};
use std::collections::BTreeMap;

impl<R: Raw> Gather<R> {
    fn write_runs<'a>(&mut self, all: impl Iterator<Item = (u64, &'a [u8])>) -> Result<()> {
        let mut run: (u64, Vec<u8>) = (0, vec![]);
        for (at, data) in all {
            if at != run.0 + run.1.len() as u64 || run.1.len() >= WRITE_LIMIT {
                if !run.1.is_empty() {
                    self.write_disk(run.0, &run.1)?;
                }
                run = (at, vec![]);
            }
            run.1.extend_from_slice(data);
        }
        match run.1.is_empty() {
            true => Ok(()),
            false => self.write_disk(run.0, &run.1),
        }
    }

    /// A part of the table with what is taken into use and without what is given back: between the two nothing leads to a cluster
    /// that is free, and no chain is shorter than its file.
    fn taken(&self, at: u64, old: &[u8], new: &[u8]) -> Option<Vec<u8>> {
        let s = self.shape.as_ref()?;
        if !(s.fat..s.fat + s.fat_length * s.fats).contains(&at) {
            self.first_in(at)?;
            return Some(old.iter().zip(new).map(|(a, b)| a | b).collect());
        }
        let width = s.width() as usize;
        let both = old.chunks_exact(width).zip(new.chunks_exact(width));
        let first = (at - s.fat) % s.fat_length / s.width();
        let one = both.zip(first..).flat_map(|((a, b), n)| {
            let (was, is) = (s.link(a), s.link(b));
            // What the table of exFAT tells of a free cluster is of the past.
            let less = self.is_used(n) && (is == 0 || is >= LAST && was != 0 && was < LAST);
            (if less { a } else { b }).to_vec()
        });
        Some(one.collect())
    }

    /// A part of the table where every cluster that is taken into use, or given back, is a chain of its own; on exFAT nothing leads to it
    /// yet, or any more. Without the journal this is a step between: half of a chain would lead to a cluster that is free, and to such
    /// a volume the engine does not write.
    fn alone(&self, at: u64, old: &[u8], new: &[u8], back: bool) -> Option<Vec<u8>> {
        let s = self.shape.as_ref()?;
        let width = s.width() as usize;
        if s.format == Format::ExFat {
            if !(s.fat..s.fat + s.fat_length * s.fats).contains(&at) {
                self.first_in(at).filter(|_| !back)?;
                return Some(old.iter().zip(new).map(|(a, b)| a | b).collect());
            }
            let both = old.chunks_exact(width).zip(new.chunks_exact(width));
            let first = (at - s.fat) % s.fat_length / s.width();
            let one = both.zip(first..).flat_map(|((a, b), n)| {
                let is_ready = if back { s.link(b) != 0 } else { !self.is_used(n) };
                if is_ready {
                    b
                } else {
                    a
                }
            });
            return Some(one.copied().collect());
        }
        self.first_in(at)?;
        let end = &0x0FFF_FFFFu32.to_le_bytes()[..width];
        let both = old.chunks_exact(width).zip(new.chunks_exact(width));
        let changes =
            |a: &[u8], b: &[u8]| (s.link(if back { b } else { a }) == 0) && (s.link(if back { a } else { b }) != 0);
        let mut b: Vec<u8> = both
            .flat_map(|(a, b)| {
                if changes(a, b) {
                    end
                } else if back {
                    b
                } else {
                    a
                }
            })
            .copied()
            .collect();
        self.stamp(at, &mut b, true);
        Some(b)
    }

    /// A part of the table of FAT where the clusters that are taken into use are linked, and nothing leads to them yet.
    fn linked(&self, at: u64, old: &[u8], new: &[u8]) -> Option<Vec<u8>> {
        let s = self.shape.as_ref().filter(|s| s.format != Format::ExFat)?;
        let width = s.width() as usize;
        let first = self.first_in(at)?;
        let both = old.chunks_exact(width).zip(new.chunks_exact(width)).zip(first..);
        let one = both.flat_map(|((a, b), n)| if self.is_used(n) { a } else { b });
        let mut b: Vec<u8> = one.copied().collect();
        self.stamp(at, &mut b, true);
        Some(b)
    }

    /// How many names more a part of a folder has than before.
    fn grows(&self, old: &[u8], new: &[u8]) -> i64 {
        let ex = self.shape.as_ref().is_some_and(|s| s.format == Format::ExFat);
        let count = |b: &[u8]| {
            let is = |e: &&[u8]| {
                if ex {
                    e[0] & 0x80 != 0
                } else {
                    e[0] != 0 && e[0] != 0xE5
                }
            };
            b.chunks_exact(32).filter(is).count() as i64
        };
        count(new) - count(old)
    }

    /// Everything so far is on the disk when this returns. After an error nothing is written any more: a drive that has lost its cache
    /// has lost content that does not wait here.
    pub fn commit(&mut self) -> Result<()> {
        let waiting = std::mem::take(&mut self.waiting);
        match self.write_out(&waiting) {
            Ok(()) => self.notes = 0,
            Err(e) => {
                self.waiting = waiting;
                return Err(e);
            }
        }
        Ok(())
    }

    fn write_out(&mut self, waiting: &BTreeMap<u64, Waiting>) -> Result<()> {
        let content = waiting.iter().filter(|(_, w)| w.content);
        self.unordered |= content.clone().next().is_some();
        self.write_runs(content.map(|(&at, w)| (at, &w.data[..])))?;
        if self.unordered {
            self.barrier()?;
            self.unordered = false;
        }
        let mut notes = vec![];
        // The first sector goes with the marks.
        for (&at, w) in waiting.iter().filter(|(&at, w)| !w.content && at != 0) {
            let mut old = vec![0; self.sector];
            self.read_disk(at, &mut old)?;
            let mut new = w.data.clone();
            self.stamp(at, &mut new, true);
            if old != new {
                let mut between = self.taken(at, &old, &new);
                if let Some(b) = &mut between {
                    self.stamp(at, b, true);
                }
                notes.push((at, old, between, new));
            }
        }
        if notes.is_empty() {
            return Ok(());
        }
        self.mark(true)?;
        let mut written = false;
        if let Some(mut j) = self.journal.take() {
            // The mark has just changed a part of the table.
            let changes: Vec<Change> = notes
                .iter()
                .map(|(at, old, between, new)| {
                    let mut old = old.clone();
                    self.stamp(*at, &mut old, true);
                    let way = between.as_ref().map_or(check(&old), |b| check(b));
                    Change {
                        at: *at,
                        new: new.clone(),
                        before: [check(&old), way],
                    }
                })
                .collect();
            written = changes.len() <= j.room();
            let done = self.hear(|raw| if written { j.write(raw, &changes) } else { j.erase(raw) });
            self.journal = Some(j);
            done?;
            self.barrier()?;
        }
        if !written {
            let alone = |n: &(u64, Vec<u8>, Option<Vec<u8>>, Vec<u8>)| Some((n.0, self.alone(n.0, &n.1, &n.3, false)?));
            let alone: Vec<_> = notes.iter().filter_map(alone).collect();
            // Then the new ones are linked, and only after that something leads to them: the root may grow for our very name.
            let linked = |n: &(u64, Vec<u8>, Option<Vec<u8>>, Vec<u8>)| Some((n.0, self.linked(n.0, &n.1, &n.3)?));
            let linked: Vec<_> = notes.iter().filter_map(linked).collect();
            for some in [alone, linked] {
                if !some.is_empty() {
                    self.write_runs(some.iter().map(|n| (n.0, &n.1[..])))?;
                    self.barrier()?;
                }
            }
        }
        let table = notes.iter().filter_map(|n| Some((n.0, n.2.as_deref()?)));
        self.write_runs(table)?;
        self.barrier()?;
        let (mut more, mut less): (Vec<_>, Vec<_>) = notes
            .iter()
            .filter(|n| n.2.is_none())
            .partition(|n| self.grows(&n.1, &n.3) > 0);
        // A name may lie in two sectors. On exFAT nobody sees its second half behind the end of a folder; on FAT nobody sees the first
        // one alone, but the second alone is a file with a short name.
        let apart = !written && self.shape.as_ref().is_some_and(|s| s.format != Format::ExFat);
        if self.shape.as_ref().is_some_and(|s| s.format == Format::ExFat) {
            more.reverse();
        } else if apart {
            less.reverse();
        }
        let is_half = |b: &[u8]| {
            let last = &b[b.len() - 32..];
            last[11] == 0x0F && last[0] != 0 && last[0] != 0xE5
        };
        for (some, comes) in [(more, true), (less, false)] {
            let mut part = vec![];
            for (at, old, _, new) in some {
                if apart && !comes && is_half(old) {
                    self.write_runs(part.drain(..))?;
                    self.barrier()?;
                }
                part.push((*at, &new[..]));
            }
            if !part.is_empty() {
                self.write_runs(part.into_iter())?;
                self.barrier()?;
            }
        }
        if !written {
            let alone = notes
                .iter()
                .filter_map(|n| Some((n.0, self.alone(n.0, n.2.as_deref()?, &n.3, true)?)));
            let alone: Vec<_> = alone.collect();
            if !alone.is_empty() {
                self.write_runs(alone.iter().map(|n| (n.0, &n.1[..])))?;
                self.barrier()?;
            }
        }
        let back = notes.iter().filter(|n| n.2.as_ref().is_some_and(|b| *b != n.3));
        self.write_runs(back.map(|n| (n.0, &n.3[..])))?;
        self.barrier()?;
        for (at, _, _, new) in notes.iter().filter(|n| n.2.is_some()) {
            self.count_in(*at, new);
        }
        Ok(())
    }

    /// The mark in the table, for a part of it that is about to be written.
    fn stamp(&self, at: u64, b: &mut [u8], open: bool) {
        let Some(s) = &self.shape else { return };
        let Some((place, mask)) = s.second_mark() else { return };
        for i in 0..s.fats {
            let byte = (place + i * s.fat_length)
                .checked_sub(at)
                .and_then(|n| b.get_mut(n as usize));
            if let Some(byte) = byte {
                *byte = if open { *byte & !mask } else { *byte | mask };
            }
        }
    }

    /// Marks the disk as not closed, or as closed.
    fn mark(&mut self, open: bool) -> Result<()> {
        if self.marked == open && !self.half_marked {
            return Ok(());
        }
        let shape = self.shape.clone().ok_or("the format is not known")?;
        let mut first = vec![0; self.sector];
        self.read_disk(0, &mut first)?;
        if let (Some(full), Format::ExFat) = (self.full, shape.format) {
            first[112] = full;
        }
        let (byte, mask) = shape.mark();
        first[byte] = if open { first[byte] | mask } else { first[byte] & !mask };
        let second = |g: &mut Self| {
            for i in 0..shape.second_mark().map_or(0, |_| shape.fats) {
                let sector = g.sector as u64;
                let at = (shape.fat + i * shape.fat_length) / sector * sector;
                let mut b = vec![0; g.sector];
                g.read_disk(at, &mut b)?;
                g.stamp(at, &mut b, open);
                g.write_disk(at, &b)?;
            }
            g.barrier()
        };
        if !open {
            second(self)?;
        }
        self.write_disk(0, &first)?;
        self.barrier()?;
        if open {
            second(self)?;
        }
        (self.marked, self.half_marked) = (open, false);
        Ok(())
    }

    /// Everything is on the disk, and it is marked as closed until something changes.
    pub fn close(&mut self) -> Result<()> {
        self.commit()?;
        if let Some(mut j) = self.journal.take_if(|_| self.marked) {
            // What is written down is done. Another computer may change the same places now, and it must not be made again over that.
            let done = self.hear(|raw| j.erase(raw));
            self.journal = Some(j);
            done?;
        }
        self.mark(false)
    }
}
