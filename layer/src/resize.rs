//! The volume gets another size, and every file stays.
//!
//! Smaller: whatever lies past the new end goes to free places before it, one file after another; then the first sector tells of
//! the new size, and then the map of used places becomes shorter. Larger: the map becomes longer, then the first sector tells of it.
//! So wherever the power goes off, the map is never too short: Windows does not open such a disk (seen 30.12.2026). A map that
//! was left too long is cut when the volume is opened (`settle`).
//!
//! A new place is marked as used in the same change that leads to it: Windows, mending a disk, writes over what is marked as free.
//!
//! The beginning of the table of files, the log and what Windows keeps of earlier states of files stay where they are.

use crate::disk::{Disk, Raw};
use crate::holes::Holes;
use crate::volume::{Result, Volume};
use fs_ntfs::attr_io::{self, AttrType};
use fs_ntfs::bad_clusters::path_of_io;
use fs_ntfs::block_io::BlockIo;
use fs_ntfs::data_runs::DataRun;
use fs_ntfs::error::Error;
use fs_ntfs::{bitmap, mft_io};

mod parts;
mod survey;
use parts::*;
use survey::{clusters, map_bytes, Survey};

const MB: u64 = 1 << 20;
/// Clusters of a volume.
const MOST: u64 = u32::MAX as u64;

/// What does not let the volume be smaller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wall {
    Files = 1,
    System = 2,
    Snapshots = 3,
}

/// Lengths of the partition, in bytes.
#[derive(Clone, Copy, Debug)]
pub struct Room {
    pub least: u64,
    pub now: u64,
    /// Windows takes no volume with more blocks.
    pub most: u64,
    pub wall: Wall,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resized {
    /// How many bytes have moved.
    Done(u64),
    /// The size is what it was: `told` has stopped it.
    Stopped,
    /// The same, because a place of this file cannot be read.
    Unread(String),
    /// The same, because the disk does not keep what is written to it.
    Spoiled,
}

/// The map and the list of bad places are as long as a volume of `all` clusters needs; `more`: free places the map takes for that.
fn fit_map<R: Raw>(d: &mut Disk<R>, all: u64, more: &[(u64, u64)]) -> Result<()> {
    let boot = mft_io::read_boot_params_io(d)?;
    let cluster = boot.cluster_size;
    let map = bitmap::locate_bitmap_io(d)?;
    let (_, r) = mft_io::read_mft_record_io(d, MAP)?;
    let is_map = |r: &[u8], a: &attr_io::AttrLocation| {
        !a.is_resident && a.type_code == AttrType::Data as u32 && attr_io::attr_name_equals(r, a, "")
    };
    let nth = attr_io::iter_attributes(&r)
        .position(|a| is_map(&r, &a))
        .ok_or_else(|| Error::io("no map of used places"))?;
    let old = parts_in(MAP, &r, boot.cluster_size)?
        .into_iter()
        .find(|p| p.nth == nth)
        .expect("just found")
        .runs;
    let before = map.total_bits;
    for &(at, n) in more {
        bitmap::allocate_io(d, &map, at, n)?;
    }
    let mut runs = old.clone();
    for &(at, n) in more {
        let vcn = length(&runs);
        match runs.last_mut() {
            Some(l) if l.lcn.map(|lcn| lcn + l.length) == Some(at) => l.length += n,
            _ => runs.push(DataRun {
                starting_vcn: vcn,
                length: n,
                lcn: Some(at),
            }),
        }
    }
    let (bytes, need) = (map_bytes(all), map_bytes(all).div_ceil(cluster));
    let runs = cut(&runs, need);
    if length(&runs) != need {
        return Err(Error::no_space("the map of used places"));
    }

    // Places the map had no bits for are free, and what is past the end is marked as used.
    let place = |byte: u64| {
        let r = runs
            .iter()
            .rev()
            .find(|r| r.starting_vcn <= byte / cluster)
            .expect("the first one starts at 0");
        (r.lcn.unwrap_or(0) + byte / cluster - r.starting_vcn) * cluster + byte % cluster
    };
    let (known, had) = (
        clusters(&boot, boot.total_sectors).min(all),
        length(&old).min(need) * cluster,
    );
    let mut at = known / 64 * 8;
    while at < bytes.max(had.min(bytes.next_multiple_of(cluster))) {
        // To the end of the cluster; what the map has just taken holds nothing yet.
        let n = (cluster - at % cluster) as usize;
        let mut b = vec![0; n];
        if at < had {
            d.read_exact_at(place(at), &mut b)?;
        }
        for (byte, b) in (at..).zip(b.iter_mut()) {
            for bit in 0..8 {
                let c = byte * 8 + bit;
                let is_used = c >= all && byte < bytes || c < known && *b >> bit & 1 == 1;
                *b = *b & !(1 << bit) | u8::from(is_used) << bit;
            }
        }
        d.write_all_at(place(at), &b)?;
        at += n as u64;
    }
    mft_io::update_mft_record_io(d, MAP, |r| put(r, nth, &runs, Some([need * cluster, bytes, bytes])))?;
    let is_bad = |r: &[u8], a: &attr_io::AttrLocation| !a.is_resident && attr_io::attr_name_equals(r, a, "$Bad");
    mft_io::update_mft_record_io(d, BAD, |r| {
        let nth = attr_io::iter_attributes(r)
            .position(|a| is_bad(r, &a))
            .ok_or_else(|| Error::io("no list of bad places"))?;
        let mut runs = cut(
            &parts_in(BAD, r, cluster)?
                .into_iter()
                .find(|p| p.nth == nth)
                .expect("just found")
                .runs,
            all,
        );
        let missing = all - length(&runs);
        let vcn = length(&runs);
        match runs.last_mut() {
            Some(l) if l.lcn.is_none() => l.length += missing,
            _ if missing > 0 => runs.push(DataRun {
                starting_vcn: vcn,
                length: missing,
                lcn: None,
            }),
            _ => {}
        }
        put(r, nth, &runs, Some([all * cluster, all * cluster, 0]))
    })?;

    // What the map does not need any more, unless it lies past the end.
    let map = bitmap::locate_bitmap_io(d)?;
    for r in old.iter().filter(|r| r.starting_vcn + r.length > need && before > 0) {
        let skip = need.saturating_sub(r.starting_vcn);
        let (from, to) = (r.lcn.unwrap_or(0) + skip, (r.lcn.unwrap_or(0) + r.length).min(all));
        if from < to {
            bitmap::free_io(d, &map, from, to - from)?;
        }
    }
    Ok(())
}

impl<R: Raw> Volume<R> {
    /// How small the volume may become, but not smaller than `wanted`, and how large it is now. Not every size above the smallest one can be
    /// made: what does not move may lie anywhere.
    pub fn room(&mut self, wanted: u64) -> Result<Room> {
        self.can_change()?;
        let s = Survey::of(&mut self.disk)?;
        let sector = u64::from(s.boot.bytes_per_sector);
        let now = (s.boot.total_sectors + 1) * sector;
        let most = MOST * s.boot.cluster_size + sector;
        let mut hard: Vec<Part> = Vec::new();
        let size = |all: u64| (all * s.boot.cluster_size + sector).next_multiple_of(MB).min(now);
        // An NTFS volume full to the last place cannot be worked with.
        let files = s.used + s.used / 50 + 4 * MB / s.boot.cluster_size;
        let why = |all: u64| match s.wall(all) {
            wall if wall <= all => Wall::Files,
            wall if wall == s.snapshots => Wall::Snapshots,
            _ => Wall::System,
        };
        let mut wall = why(files);
        let wanted = clusters(&s.boot, (wanted / sector).saturating_sub(1));
        let mut all = files.max(s.wall(files)).max(wanted).min(s.all);
        loop {
            let least = size(all);
            if least >= now {
                return Ok(Room {
                    least: now,
                    now,
                    most,
                    wall,
                });
            }
            let there = clusters(&s.boot, least / sector - 1);
            // To go through the whole table takes long on a large disk: first those that did not fit before.
            let mut fits = true;
            for p in &hard {
                fits = fits
                    && p.steps(&mut Holes::new(&s.map, there), there, s.boot.cluster_size)?
                        .is_some();
            }
            if fits {
                match s.far(&mut self.disk, there)? {
                    Ok(_) => return Ok(Room { least, now, most, wall }),
                    Err(not) => hard.extend(not),
                }
            }
            wall = why(there);
            all = (all + ((s.all - all) / 4).max(MB / s.boot.cluster_size).max(1)).min(s.all);
        }
    }

    /// Without a journal nothing would finish the work after a power cut.
    fn can_change(&self) -> Result<()> {
        match self.disk.journal {
            Some(_) => Ok(()),
            None => Err(Error::refused("the disk has no journal, or an unusual one")),
        }
    }

    /// `size`: that of the partition from now on, of the one the volume lies in at most. `told` hears how many bytes of how many have
    /// moved; its `false` stops the work. Whatever fails, every file is whole.
    pub fn resize(&mut self, size: u64, told: &mut dyn FnMut(u64, u64) -> bool) -> Result<Resized> {
        self.can_change()?;
        let boot = mft_io::read_boot_params_io(&mut self.disk)?;
        let sector = u64::from(boot.bytes_per_sector);
        if size > self.disk.size() || size % sector != 0 || size < MB {
            return Err(Error::refused("such a size cannot be made"));
        }
        let total = size / sector - 1;
        if clusters(&boot, total) > MOST {
            return Err(Error::refused("Windows takes no volume with so many blocks"));
        }
        let moved = if total < boot.total_sectors {
            match self.shrink(total, told) {
                Err(_) if self.disk.spoiled => Resized::Spoiled,
                done => done?,
            }
        } else {
            self.grow(total)?;
            Resized::Done(0)
        };
        // What was counted before is of another map.
        self.free = None;
        self.disk.taken = 0;
        Ok(moved)
    }

    /// The first sector, where it tells of the volume and of its table.
    fn set_first(&mut self, at: usize, value: u64) -> Result<()> {
        let done = self
            .disk
            .change_first(|b| b[at..at + 8].copy_from_slice(&value.to_le_bytes()));
        self.broken |= done.is_err();
        Ok(done?)
    }

    fn shrink(&mut self, total: u64, told: &mut dyn FnMut(u64, u64) -> bool) -> Result<Resized> {
        let s = Survey::of(&mut self.disk)?;
        let all = clusters(&s.boot, total);
        let Ok((far, count)) = s.far(&mut self.disk, all)? else {
            return Err(Error::no_space("the files do not fit"));
        };
        // The same places in the same order as `far` has found them.
        let mut holes = Holes::new(&s.map, all);
        if end(&s.copy) > all {
            let to = holes
                .one(length(&s.copy))
                .ok_or_else(|| Error::no_space("the copy of the table"))?;
            self.move_copy(&s, to)?;
        }
        let cluster = s.boot.cluster_size;
        let (mut done, mut unsaved) = (0, 0);
        for number in far {
            let (_, r) = mft_io::read_mft_record_io(&mut self.disk, number)?;
            for p in parts_in(number, &r, cluster)?
                .into_iter()
                .filter(|p| p.moves() && end(&p.runs) > all)
            {
                let (steps, _) = p
                    .steps(&mut holes, all, cluster)?
                    .ok_or_else(|| Error::no_space("the files do not fit"))?;
                let mut runs = p.runs.clone();
                let is_table = p.file == TABLE;
                for step in steps {
                    if is_table {
                        // Nothing else waits: records changed by now would be copied together with their changes.
                        self.sync()?;
                    }
                    if !told(done * cluster, count * cluster) {
                        self.sync()?;
                        return Ok(Resized::Stopped);
                    }
                    runs = moved(&runs, &step);
                    let step_done = self.change(|d| {
                        let map = bitmap::locate_bitmap_io(d)?;
                        step.iter()
                            .try_for_each(|m| bitmap::allocate_io(d, &map, m.to, m.length))?;
                        step.iter()
                            .try_for_each(|m| d.copy(m.from * cluster, m.to * cluster, m.length * cluster))?;
                        mft_io::update_mft_record_io(d, p.record, |r| put(r, p.nth, &runs, None))?;
                        // Anew: until now these places may have been those of the disk itself.
                        let map = bitmap::locate_bitmap_io(d)?;
                        step.iter().try_for_each(|m| bitmap::free_io(d, &map, m.from, m.length))
                    });
                    if step_done.is_err() && self.disk.unread {
                        self.sync()?;
                        let path = path_of_io(&mut self.disk, p.file);
                        return Ok(Resized::Unread(path.unwrap_or_else(|_| format!("№ {}", p.file))));
                    }
                    step_done?;
                    let n: u64 = step.iter().map(|m| m.length).sum();
                    done += n;
                    unsaved += n * cluster;
                    if unsaved >= STEP || is_table {
                        self.sync()?;
                        unsaved = 0;
                    }
                }
            }
        }
        let goes_on = told(count * cluster, count * cluster);
        self.sync()?;
        if !goes_on {
            return Ok(Resized::Stopped);
        }
        self.set_first(0x28, total)?;
        self.change(|d| fit_map(d, all, &[]))?;
        self.sync()?;
        Ok(Resized::Done(count * cluster))
    }

    /// The copy of the first records of the table goes to `to`. Until the first sector tells of the new place, both are the same.
    fn move_copy(&mut self, s: &Survey, to: u64) -> Result<()> {
        let (count, cluster, old) = (length(&s.copy), s.boot.cluster_size, s.boot.mft_mirror_lcn);
        self.change(|d| {
            let map = bitmap::locate_bitmap_io(d)?;
            bitmap::allocate_io(d, &map, to, count)?;
            let run = DataRun {
                starting_vcn: 0,
                length: count,
                lcn: Some(to),
            };
            let nth = parts_in(COPY, &mft_io::read_mft_record_io(d, COPY)?.1, cluster)?
                .first()
                .map_or(0, |p| p.nth);
            mft_io::update_mft_record_io(d, COPY, |r| put(r, nth, &[run], None))?;
            // From the table itself: the engine keeps the copy up to date where the record leads, and that is the new place by now.
            let boot = mft_io::read_boot_params_io(d)?;
            let mut b = vec![0; (count * cluster) as usize];
            d.read_exact_at(old * cluster, &mut b)?;
            for (number, r) in
                (0..mft_io::mirror_records_bound(&boot)).zip(b.chunks_exact_mut(boot.file_record_size as usize))
            {
                let at = mft_io::mft_record_offset_io(d, &boot, number)?;
                d.read_exact_at(at, r)?;
            }
            d.write_all_at(to * cluster, &b)?;
            // The old one still counts: record by record, a large piece would go past the journal.
            for (at, r) in (old * cluster..)
                .step_by(boot.file_record_size as usize)
                .zip(b.chunks(boot.file_record_size as usize))
            {
                d.write_all_at(at, r)?;
            }
            Ok(())
        })?;
        self.sync()?;
        self.lead_to_copy(old, to, count)
    }

    fn lead_to_copy(&mut self, old: u64, to: u64, count: u64) -> Result<()> {
        self.set_first(0x38, to)?;
        self.change(|d| {
            let map = bitmap::locate_bitmap_io(d)?;
            bitmap::free_io(d, &map, old, count)
        })?;
        self.sync()
    }

    fn grow(&mut self, target: u64) -> Result<()> {
        // The map may have to take free places, and on a damaged disk a file may lie there.
        Survey::of(&mut self.disk)?;
        loop {
            let boot = mft_io::read_boot_params_io(&mut self.disk)?;
            if boot.total_sectors == target {
                return Ok(());
            }
            let now = clusters(&boot, boot.total_sectors);
            let map = bitmap::locate_bitmap_io(&mut self.disk)?;
            let (_, r) = mft_io::read_mft_record_io(&mut self.disk, MAP)?;
            let parts = parts_in(MAP, &r, boot.cluster_size)?;
            let own = parts
                .iter()
                .find(|p| !p.named)
                .ok_or_else(|| Error::io("no map of used places"))?;
            let have = length(&own.runs);
            let need = map_bytes(clusters(&boot, target)).div_ceil(boot.cluster_size).max(have);
            let bits = bitmap::read_range_io(&mut self.disk, &map, 0, now)?;
            // On a full disk the map grows as far as it can, and then there are free places for the rest of it.
            let free = now - Holes::used(&bits, now);
            // Its record has room for so many pieces, and for one more next time: a piece takes 11 bytes at most.
            let most = ((own.room - own.list) / 12).saturating_sub(1).max(1);
            let more = Holes::new(&bits, now).take(need.min(have + free) - have, most);
            let can = have + more.iter().map(|p| p.1).sum::<u64>();
            let total = if can == need {
                target
            } else {
                can * boot.cluster_size * 8 * boot.sectors_per_cluster
            };
            if total <= boot.total_sectors {
                return Err(Error::no_space("the map of used places cannot grow"));
            }
            let all = clusters(&boot, total);
            self.change(|d| fit_map(d, all, &more))?;
            self.sync()?;
            self.set_first(0x28, total)?;
        }
    }

    /// Finishes what a power cut has left half done: the first sector is what counts. On a damaged disk there is nothing to finish.
    pub(crate) fn settle(&mut self) -> Result<()> {
        if let Some(all) = self.map_too_long() {
            self.change(|d| fit_map(d, all, &[]))?;
            self.sync()?;
        }
        if let Some((old, to, count)) = self.other_copy() {
            self.lead_to_copy(old, to, count)?;
        }
        Ok(())
    }

    /// The map and the list of bad places both tell of the same longer volume. Gives the clusters there really are.
    fn map_too_long(&mut self) -> Option<u64> {
        let d = &mut self.disk;
        let boot = mft_io::read_boot_params_io(d).ok()?;
        let all = clusters(&boot, boot.total_sectors);
        // Whoever has changed the size has changed it in the copy of the first sector too. Otherwise it is damaged, and the map is right.
        let mut copy = [0; 512];
        d.read_exact_at(boot.total_sectors.checked_mul(512)?, &mut copy).ok()?;
        if u64_at(&copy, 0x28) != boot.total_sectors {
            return None;
        }
        let bad = parts_in(BAD, &mft_io::read_mft_record_io(d, BAD).ok()?.1, boot.cluster_size).ok()?;
        let longer = bad.iter().map(|p| length(&p.runs)).max()?;
        // The engine counts no more of it than the first sector tells of.
        let map = mft_io::read_mft_record_io(d, MAP).ok()?.1;
        let bytes = attr_io::find_attribute(&map, AttrType::Data, None)?.non_resident_value_length?;
        (longer > all && bytes == map_bytes(longer)).then_some(all)
    }

    /// The first sector still leads to the old copy of the table, and the new one is right: the old place, the new one, how long they are.
    fn other_copy(&mut self) -> Option<(u64, u64, u64)> {
        let d = &mut self.disk;
        let boot = mft_io::read_boot_params_io(d).ok()?;
        let parts = parts_in(COPY, &mft_io::read_mft_record_io(d, COPY).ok()?.1, boot.cluster_size).ok()?;
        let [run] = parts.first()?.runs[..] else {
            return None;
        };
        let (old, to, count) = (boot.mft_mirror_lcn, run.lcn?, run.length);
        let bytes = count.checked_mul(boot.cluster_size).filter(|&n| n <= MB)?;
        if old == to {
            return None;
        }
        let size = boot.file_record_size as usize;
        let [mut before, mut now] = [vec![0; bytes as usize], vec![0; bytes as usize]];
        d.read_exact_at(old.checked_mul(boot.cluster_size)?, &mut before).ok()?;
        d.read_exact_at(to.checked_mul(boot.cluster_size)?, &mut now).ok()?;
        for (n, (before, now)) in before
            .chunks_exact(size)
            .zip(now.chunks_exact(size))
            .take(4)
            .enumerate()
        {
            let mut right = vec![0; size];
            let at = mft_io::mft_record_offset_io(d, &boot, n as u64).ok()?;
            d.read_exact_at(at, &mut right).ok()?;
            // The old place is given back: nothing but these very records may be there.
            if now != right || !before.starts_with(b"FILE") || u32_at(before, 0x2C) != n {
                return None;
            }
        }
        Some((old, to, count))
    }
}
