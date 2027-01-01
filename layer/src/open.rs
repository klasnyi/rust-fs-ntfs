//! Opening a volume: what the power has left half done is finished, and a damaged disk is not written to.

use crate::disk::{Disk, Map, Raw};
use crate::journal::{pieces, Journal, HEAD};
use crate::volume::{Result, Volume};
use fs_ntfs::attr_io::{self, AttrType};
use fs_ntfs::block_io::BlockIo;
use fs_ntfs::data_runs::{self, DataRun};
use fs_ntfs::error::Error;
use fs_ntfs::logfile::{CleanBecause, LogfileState};
use fs_ntfs::{bitmap, fsck, logfile, mft_bitmap, mft_io, read};
use std::collections::{HashMap, HashSet};

/// Where the "in use" bits are now; the bits of the records move as the volume fills.
pub fn map<R: Raw>(disk: &mut Disk<R>) -> Result<Map> {
    let clusters = bitmap::locate_bitmap_io(disk)?;
    let records = mft_bitmap::locate_io(disk)?;
    let cluster = clusters.params.cluster_size;
    // A damaged length would lead past the end of numbers.
    let places = |runs: &[DataRun]| -> Result<Vec<_>> {
        let used = runs.iter().filter_map(|r| r.lcn.map(|l| (l, l.checked_add(r.length))));
        let bytes = used.map(|(a, b)| Some((a.checked_mul(cluster)?, b?.checked_mul(cluster)?)));
        let all: Option<Vec<_>> = bytes.collect();
        all.ok_or_else(|| Error::io("the map of used places lies past the end of the disk"))
    };
    let mut bitmaps = places(&clusters.runs)?;
    if let mft_bitmap::MftBitmapLayout::NonResident { runs, .. } = &records.layout {
        bitmaps.extend(places(runs)?);
    }
    Ok(Map {
        record_size: clusters.params.file_record_size as usize,
        index_block: clusters.params.index_block_size as usize,
        bitmaps,
        clusters: places(&clusters.runs)?,
        cluster,
        table: clusters.params.mft_lcn * cluster,
    })
}

/// The first record tells where all the others are, and the disk keeps a copy of it. If they differ in that, a new record may be
/// written over anything.
fn table_is_sure<R: Raw>(disk: &mut Disk<R>) -> Result<()> {
    let (boot, table) = mft_io::read_mft_record_io(disk, 0)?;
    let mut copy = vec![0; table.len()];
    // Where the engine keeps it up to date.
    let Ok((at, _)) = read::nonresident_contiguous_disk_range(disk, 1, AttrType::Data, None) else {
        return Ok(());
    };
    disk.read_exact_at(at, &mut copy)?;
    if mft_io::apply_fixup_on_read(&mut copy, boot.bytes_per_sector).is_err() {
        return Ok(()); // it is the copy that is damaged
    }
    let places = |r: &[u8], kind| {
        let a = attr_io::find_attribute(r, kind, None)?;
        let from = a.attr_offset + usize::from(a.non_resident_mapping_pairs_offset?);
        data_runs::decode_runs(r.get(from..a.attr_offset + a.attr_length)?).ok()
    };
    for kind in [AttrType::Data, AttrType::Bitmap] {
        if places(&table, kind) != places(&copy, kind) {
            return Err(Error::refused("the file table and its copy tell of different places"));
        }
    }
    Ok(())
}

/// What the disk itself needs is marked as used, or the next file would lie over it.
fn own_is_in_use<R: Raw>(disk: &mut Disk<R>) -> Result<()> {
    let map = bitmap::locate_bitmap_io(disk)?;
    let mut own = map.other_protected.clone();
    own.push((map.params.mft_lcn, map.params.mft_lcn + map.mft_clusters));
    let cluster = map.params.cluster_size;
    own.extend(disk.raw.own().iter().map(|(a, b)| (a / cluster, b.div_ceil(cluster))));
    for (from, to) in own.into_iter().filter(|(from, to)| from < to) {
        let used = bitmap::read_range_io(disk, &map, from, to - from)?;
        // The bytes begin with the one that has the bit of `from` in it.
        if (from % 8..from % 8 + to - from).any(|i| used[(i / 8) as usize] >> (i % 8) & 1 == 0) {
            return Err(Error::refused("what the disk itself needs is marked as free"));
        }
    }
    Ok(())
}

/// Where the log of Windows lies, or `None` where it is not as Windows and we make it.
fn log_places<R: Raw>(disk: &mut Disk<R>) -> Result<Option<Vec<(u64, u64)>>> {
    const LOG: u64 = 2;
    let (params, record) = mft_io::read_mft_record_io(disk, LOG)?;
    let Some(data) = attr_io::find_attribute(&record, AttrType::Data, None).filter(|a| !a.is_resident) else {
        return Ok(None);
    };
    let from = data.attr_offset + usize::from(data.non_resident_mapping_pairs_offset.unwrap_or(0));
    let runs = data_runs::decode_runs(&record[from..data.attr_offset + data.attr_length])?;
    // No further than the log itself: a damaged length would lead over the files behind it.
    let mut left = data.non_resident_value_length.unwrap_or(0);
    let place = |r: &DataRun| {
        let length = r.length.checked_mul(params.cluster_size)?.min(left);
        left -= length;
        Some((r.lcn?.checked_mul(params.cluster_size)?, length))
    };
    let log: Option<Vec<_>> = runs.iter().map(place).collect();
    Ok(log.filter(|l| left == 0 && l.first().is_some_and(|r| r.1 >= HEAD as u64)))
}

/// What the log holds, for whoever is going to believe the lists of the disk. A log in several pieces is read too, and a place that cannot
/// be read is not its end.
fn log_to_read<R: Raw>(disk: &mut Disk<R>) -> Result<LogfileState> {
    let Some(places) = log_places(disk)? else {
        return Ok(fsck::logfile_state_io(disk)?);
    };
    let end: u64 = places.iter().map(|p| p.1).sum();
    let mut read = |from: u64, len: usize| {
        let mut b = vec![0; len];
        pieces(&places, from, len, |at, r| disk.read_exact_at(at, &mut b[r])).map(|()| b)
    };
    let (mut at, mut is_empty) = (0, true);
    while at < end && is_empty {
        let n = (end - at).min(1 << 16);
        is_empty = read(at, n as usize)?.iter().all(|&b| b == 0xFF);
        at += n;
    }
    if is_empty {
        return Ok(LogfileState::Empty);
    }
    let mut failed = None;
    let state = logfile::state_of_nonempty(&mut |from, len| {
        if from.checked_add(len as u64)? > end {
            return None;
        }
        read(from, len).map_err(|e| failed = Some(e)).ok()
    });
    match failed {
        Some(e) => Err(Error::io(e)),
        None => Ok(state),
    }
}

/// Our journal inside `$LogFile`.
fn journal<R: Raw>(disk: &mut Disk<R>) -> Result<Option<Journal>> {
    let Some(log) = log_places(disk)? else {
        return Ok(None);
    };
    let mut head = vec![0; HEAD];
    disk.read_exact_at(log[0].0, &mut head)?;
    Ok(Journal::new(log, disk.sector(), &head))
}

/// Why a disk is only read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnlyRead {
    /// By Windows or by us.
    NotClosed = 1,
    /// Windows will come back to what it remembers of the disk.
    Asleep = 2,
    Damaged = 3,
    /// One sector holds blocks of several files.
    SmallBlocks = 4,
    /// The copies of what BitLocker keeps on the disk differ.
    LockDamaged = 5,
}

/// Windows has the log open, but all it had to do is done. The disk was taken out while nothing went on, or that computer sleeps and will
/// come back to what it remembers of the disk.
fn is_open(log: &LogfileState) -> bool {
    matches!(log, LogfileState::Clean(CleanBecause::CheckpointOnly))
}

/// Why the disk must not be written to; without `writing`, why some of its files may not be seen. `None`: there is no such reason.
fn reason<R: Raw>(disk: &mut Disk<R>, writing: bool) -> Result<Option<OnlyRead>> {
    let small = writing && (mft_io::read_boot_params_io(disk)?.cluster_size as usize) < disk.sector();
    let asleep = fsck::hibernation_io(disk);
    let sound = is_sound(disk).is_ok();
    let log = if writing {
        fsck::logfile_state_io(disk)
    } else {
        log_to_read(disk)
    };
    Ok(match (asleep, log, fsck::is_dirty_io(disk)) {
        _ if small => Some(OnlyRead::SmallBlocks),
        (Ok(Some(_)), ..) => Some(OnlyRead::Asleep),
        (Ok(None), Ok(log), Ok(dirty)) if sound => {
            (dirty || matches!(log, LogfileState::Pending(_)) || writing && is_open(&log))
                .then_some(OnlyRead::NotClosed)
        }
        _ => Some(OnlyRead::Damaged),
    })
}

/// Nothing may be written to a disk without this.
fn is_sound<R: Raw>(disk: &mut Disk<R>) -> Result<()> {
    table_is_sure(disk)?;
    own_is_in_use(disk)
}

impl<R: Raw> Volume<R> {
    /// For writing, or, where that cannot be, for reading, and why.
    pub fn open_as_it_may(disk: impl Fn() -> Result<Disk<R>>) -> Result<(Self, Option<OnlyRead>)> {
        let why = match Self::open(disk()?, true) {
            Ok(volume) => return Ok((volume, None)),
            Err(e) => e,
        };
        let Ok(volume) = Self::open(disk()?, false) else {
            return Err(why);
        };
        match reason(&mut disk()?, true)? {
            // It fails now and then: the files are worth more than the reason.
            None => Ok(Self::open(disk()?, true).map_or((volume, Some(OnlyRead::Damaged)), |v| (v, None))),
            why => Ok((volume, why)),
        }
    }

    /// For reading, and why some files may not be seen: Windows keeps the last ones only in its log, if it had no time to do more.
    pub fn open_to_read(disk: impl Fn() -> Result<Disk<R>>) -> Result<(Self, Option<OnlyRead>)> {
        Ok((Self::open(disk()?, false)?, reason(&mut disk()?, false)?))
    }

    /// Refused for writing, and only what our journal had begun is written: a volume not closed properly, by us or by
    /// Windows, and one that a sleeping Windows will come back to.
    pub fn open(mut disk: Disk<R>, writable: bool) -> Result<Self> {
        // Nothing else may be needed before the journal is read: the power may have torn it.
        let boot = mft_io::read_boot_params_io(&mut disk)?;
        if writable && (boot.cluster_size as usize) < disk.sector() {
            // Windows makes no such volumes; one sector would hold blocks of several files.
            let why = format!("blocks of {} bytes on larger sectors", boot.cluster_size);
            return Err(Error::refused(why));
        }
        // A log that cannot be read is no reason to keep files from being read.
        let mut journal = journal(&mut disk).unwrap_or(None);
        let size = disk.size();
        let last = match journal.as_mut().map(|j| j.last(&mut disk.raw, size)) {
            Some(Err(_)) => {
                journal = None;
                None
            }
            last => last.transpose()?.flatten(),
        };
        // Without the mark somebody else has closed the disk since then, unless the mark itself was
        // being changed.
        let (mark, sector) = (mft_io::mft_record_offset(&boot, 3), disk.sector() as u64);
        let mark = mark / sector * sector..mark.saturating_add(boot.file_record_size);
        let open = fsck::is_dirty_io(&mut disk).unwrap_or(true);
        let last = last.filter(|all| open || all.iter().any(|c| mark.contains(&c.at)));
        if let Some(changes) = last {
            // Read only, they stay in memory and the disk is left as it is.
            disk.take_up(changes);
            if writable {
                disk.commit()?;
                disk.journal = journal.take();
                disk.map = map(&mut disk)?;
                // A damaged disk keeps the mark, and Windows offers to check it.
                is_sound(&mut disk)?;
                fsck::clear_dirty_io(&mut disk)?;
                disk.commit()?;
                journal = disk.journal.take();
                journal.iter_mut().try_for_each(|j| j.erase(&mut disk.raw))?;
            }
        }
        disk.journal = journal;
        read::read_volume_info(&mut disk)?;
        if writable {
            is_sound(&mut disk)?;
            let log = fsck::logfile_state_io(&mut disk);
            if let Some(j) = &mut disk.journal {
                j.tidy(&mut disk.raw, matches!(log, Ok(LogfileState::Empty)))?;
                disk.forget();
            }
            if log.is_ok_and(|l| is_open(&l)) {
                return Err(Error::refused("Windows has not closed the disk"));
            }
            fsck::prepare_rw_mount_io(&mut disk)?;
        }
        let mut volume = Volume {
            disk,
            writable,
            marked: false,
            broken: false,
            free: None,
            items: HashMap::new(),
            whole: HashSet::new(),
        };
        if writable {
            volume.settle()?;
        }
        Ok(volume)
    }
}
