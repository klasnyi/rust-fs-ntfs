//! The whole disk before its size changes: every place of every file, what does not move, and what has to.

use super::parts::*;
use crate::disk::{Disk, Raw};
use crate::holes::Holes;
use crate::volume::Result;
use fs_ntfs::bitmap;
use fs_ntfs::data_runs::DataRun;
use fs_ntfs::error::Error;
use fs_ntfs::mft_io::{self, BootParams};
use std::collections::HashSet;

pub(super) struct Survey {
    pub(super) boot: BootParams,
    /// Clusters now, and how many of them are used.
    pub(super) all: u64,
    pub(super) used: u64,
    pub(super) map: Vec<u8>,
    /// Where what never moves ends.
    pub(super) system: u64,
    pub(super) snapshots: u64,
    /// The places of the map itself: how much of it is needed depends on the size.
    pub(super) own: Vec<DataRun>,
    pub(super) copy: Vec<DataRun>,
}

pub(super) fn clusters(boot: &BootParams, sectors: u64) -> u64 {
    sectors / boot.sectors_per_cluster
}

/// The bits of the map for so many clusters go in words of 8 bytes.
pub(super) fn map_bytes(all: u64) -> u64 {
    all.div_ceil(64) * 8
}

impl Survey {
    pub(super) fn of<R: Raw>(d: &mut Disk<R>) -> Result<Self> {
        let boot = mft_io::read_boot_params_io(d)?;
        if d.sector() != 512 || boot.bytes_per_sector != 512 {
            return Err(Error::refused("sectors of another size"));
        }
        let all = clusters(&boot, boot.total_sectors);
        let map = bitmap::locate_bitmap_io(d)?;
        let bits = bitmap::read_range_io(d, &map, 0, all)?;
        let used = Holes::used(&bits, all);
        // What nobody has told of yet.
        let mut left = bits.clone();
        let mut names = HashSet::new();
        let mut s = Survey {
            boot,
            all,
            used,
            map: bits,
            system: 0,
            snapshots: 0,
            own: Vec::new(),
            copy: Vec::new(),
        };
        each_record(d, &mut |number, r| {
            if holds_snapshots(r) {
                names.insert(owner(number, r).0);
            }
            for p in parts_in(number, r, s.boot.cluster_size)? {
                s.note(p, &mut left)?;
            }
            Ok(true)
        })?;
        // The name may be told in another record than the places, and after them.
        if !names.is_empty() {
            each_record(d, &mut |number, r| {
                if names.contains(&owner(number, r).0) {
                    let ends = parts_in(number, r, s.boot.cluster_size)?
                        .into_iter()
                        .map(|p| end(&p.runs));
                    s.snapshots = ends.fold(s.snapshots, u64::max);
                }
                Ok(true)
            })?;
        }
        Ok(s)
    }

    fn note(&mut self, p: Part, left: &mut [u8]) -> Result<()> {
        let end = end(&p.runs);
        // Whatever is moved goes to places marked as free: nothing may lie there. And what it leaves becomes free: it has to be of one file.
        let mut used = p.runs.iter().filter_map(|r| Some((r.lcn?, r.length)));
        if end > self.all || !used.all(|(at, n)| Holes::strike(left, at, n)) {
            return Err(Error::refused(format!(
                "the places of record {} are not marked as used, or are those of another file too",
                p.record
            )));
        }
        match p.file {
            BAD if end > 0 => return Err(Error::refused("the disk has bad places")),
            MAP | COPY | BAD if p.is_more => return Err(Error::refused("the map is told of in several records")),
            // The first sector tells where the table begins; it tells of the rest itself.
            TABLE if !p.is_more => self.system = self.system.max(p.first_of_table()),
            TABLE | LOG | BOOT => self.system = self.system.max(end),
            MAP if !p.named => self.own = p.runs,
            MAP => self.system = self.system.max(end),
            COPY if p.runs.len() != 1 || p.runs[0].lcn != Some(self.boot.mft_mirror_lcn) => {
                return Err(Error::refused(
                    "the copy of the table is not where the first sector says",
                ))
            }
            COPY => self.copy = p.runs,
            _ => {}
        }
        Ok(())
    }

    /// The end of what never moves, for a volume of so many clusters.
    pub(super) fn wall(&self, all: u64) -> u64 {
        let own = cut(&self.own, map_bytes(all).div_ceil(self.boot.cluster_size));
        self.system.max(self.snapshots).max(end(&own))
    }

    /// The files that lie past `all`, by their records, and how many clusters of them. If they do not fit before it, the first that does not.
    #[allow(clippy::type_complexity)]
    pub(super) fn far<R: Raw>(
        &self,
        d: &mut Disk<R>,
        all: u64,
    ) -> Result<std::result::Result<(Vec<u64>, u64), Option<Part>>> {
        let mut holes = Holes::new(&self.map, all);
        if self.wall(all) > all || end(&self.copy) > all && holes.one(length(&self.copy)).is_none() {
            return Ok(Err(None));
        }
        let (mut some, mut count, mut not) = (Vec::new(), 0, None);
        each_record(d, &mut |number, r| {
            // One record has room for the longer lists of all its parts together.
            let mut longer = 0;
            for mut p in parts_in(number, r, self.boot.cluster_size)?
                .into_iter()
                .filter(|p| p.moves() && end(&p.runs) > all)
            {
                let room = p.room;
                p.room = room.saturating_sub(longer);
                let Some((steps, list)) = p.steps(&mut holes, all, self.boot.cluster_size)? else {
                    not = Some(Part { room, ..p });
                    return Ok(false);
                };
                count += steps.iter().flatten().map(|m| m.length).sum::<u64>();
                longer += list.saturating_sub(p.list);
                if some.last() != Some(&number) {
                    some.push(number);
                }
            }
            Ok(true)
        })?;
        Ok(match not {
            Some(p) => Err(Some(p)),
            None => Ok((some, count)),
        })
    }
}
