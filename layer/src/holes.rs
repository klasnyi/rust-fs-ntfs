//! Free places of a volume, for whoever has to put files into them in the same order twice.

use std::collections::BTreeSet;

/// So many of the largest are at hand; the rest is looked for again when these are gone.
const KEPT: usize = 1 << 16;

pub struct Holes {
    /// One bit for a cluster, 1 is used.
    map: Vec<u8>,
    all: u64,
    /// By length, then by place.
    some: BTreeSet<(u64, u64)>,
    /// There are more than `some`.
    more: bool,
}

/// Runs of the same bits, `(start, length)`, of those that are 0.
fn free(map: &[u8], all: u64, mut f: impl FnMut(u64, u64)) {
    let (mut at, mut start) = (0, None);
    while at < all {
        let byte = map[(at / 8) as usize];
        // Whole bytes of one kind are most of the map.
        if at % 8 == 0 && at + 8 <= all && (byte == 0xFF || byte == 0) {
            match (byte, start) {
                (0, None) => start = Some(at),
                (0xFF, Some(s)) => {
                    f(s, at - s);
                    start = None;
                }
                _ => {}
            }
            at += 8;
            continue;
        }
        match (byte >> (at % 8) & 1, start) {
            (0, None) => start = Some(at),
            (1, Some(s)) => {
                f(s, at - s);
                start = None;
            }
            _ => {}
        }
        at += 1;
    }
    if let Some(s) = start {
        f(s, all - s);
    }
}

impl Holes {
    /// `map`: of the whole volume; only what is before `all` counts.
    pub fn new(map: &[u8], all: u64) -> Self {
        let mut h = Holes {
            map: map[..all.div_ceil(8) as usize].to_vec(),
            all,
            some: BTreeSet::new(),
            more: false,
        };
        h.look();
        h
    }

    pub fn used(map: &[u8], all: u64) -> u64 {
        let mut count = all;
        free(map, all, |_, n| count -= n);
        count
    }

    /// Clears the bits of a place, and tells whether every one of them was there.
    pub fn strike(map: &mut [u8], at: u64, count: u64) -> bool {
        let (mut c, end) = (at, at + count);
        while c < end {
            let byte = &mut map[(c / 8) as usize];
            let (bits, n) = if c % 8 == 0 && c + 8 <= end {
                (0xFF, 8)
            } else {
                (1 << (c % 8), 1)
            };
            if *byte & bits != bits {
                return false;
            }
            *byte &= !bits;
            c += n;
        }
        true
    }

    fn look(&mut self) {
        let (some, more) = (&mut self.some, &mut self.more);
        some.clear();
        *more = false;
        free(&self.map, self.all, |at, n| {
            some.insert((n, at));
            if some.len() > KEPT {
                some.pop_first();
                *more = true;
            }
        });
    }

    fn mark(&mut self, at: u64, count: u64) {
        (at..at + count).for_each(|c| self.map[(c / 8) as usize] |= 1 << (c % 8));
    }

    /// One place of this length: the smallest that is enough.
    pub fn one(&mut self, count: u64) -> Option<u64> {
        let (n, at) = *self.some.range((count, 0)..).next()?;
        self.some.remove(&(n, at));
        if n > count {
            self.some.insert((n - count, at + count));
        }
        self.mark(at, count);
        Some(at)
    }

    /// As few places as there can be, `(start, length)`, the largest first. Fewer clusters than asked for if there are no more, or if they
    /// would take more than `most` places.
    pub fn take(&mut self, mut count: u64, most: usize) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        while count > 0 && out.len() < most {
            if let Some(at) = self.one(count) {
                out.push((at, count));
                break;
            }
            if self.some.is_empty() && self.more {
                self.look();
                continue;
            }
            let Some((n, at)) = self.some.pop_last() else {
                break;
            };
            self.mark(at, n);
            out.push((at, n));
            count -= n;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_smallest_place_that_is_enough_and_then_the_largest_ones() {
        // Free: 3 at 0, 10 at 8, 5 at 30.
        let mut map = vec![0xFFu8; 8];
        for c in (0..3).chain(8..18).chain(30..35) {
            map[c / 8] &= !(1 << (c % 8));
        }
        assert_eq!(Holes::used(&map, 64), 64 - 18);
        assert_eq!(Holes::used(&map, 33), 33 - 16);
        let mut h = Holes::new(&map, 64);
        assert_eq!(h.one(4), Some(30));
        assert_eq!(h.take(12, 9), [(8, 10), (0, 2)]);
        assert_eq!(h.take(3, 9), [(34, 1), (2, 1)]);
        assert_eq!(h.take(3, 9), []);
        assert_eq!(Holes::new(&map, 64).take(18, 2), [(8, 10), (30, 5)]);
        // What is past the end does not count.
        assert_eq!(Holes::new(&map, 12).take(8, 9), [(8, 4), (0, 3)]);
    }

    #[test]
    fn a_place_is_struck_out_once() {
        let mut map = vec![0xFFu8; 4];
        map[3] = 0x0F;
        assert!(Holes::strike(&mut map, 5, 20));
        assert_eq!(map, [0x1F, 0, 0, 0x0E]);
        assert!(!Holes::strike(&mut map, 4, 2) && !Holes::strike(&mut map, 24, 1) && !Holes::strike(&mut map, 27, 2));
    }

    #[test]
    fn the_last_piece_is_not_longer_than_what_is_left() {
        // 3 free and 1 used, as many times as are kept; behind them 2 free and 2 used.
        let mut map = vec![0x88u8; KEPT / 2];
        map.extend([0xCC; 500]);
        let mut h = Holes::new(&map, map.len() as u64 * 8);
        assert_eq!(h.take(3 * KEPT as u64, usize::MAX).len(), KEPT);
        assert_eq!(h.take(1, 9).len(), 1);
        assert_eq!(h.take(1999, usize::MAX).iter().map(|p| p.1).sum::<u64>(), 1999);
        assert!(h.take(1, 9).is_empty());
    }

    #[test]
    fn more_places_than_are_kept_at_hand() {
        let map = vec![0x55u8; KEPT];
        let mut h = Holes::new(&map, KEPT as u64 * 8);
        assert_eq!(h.take(KEPT as u64 * 4, usize::MAX).len(), KEPT * 4);
        assert!(h.take(1, 9).is_empty());
    }
}
