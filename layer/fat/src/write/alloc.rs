//! The FAT as the writer uses it: reading entries, following chains,
//! counting and allocating free clusters, and keeping the FAT32 FSInfo hints.

use super::dir::{self, DirId};
use super::WriteVolume;
use crate::boot::{BootSector, FatKind};
use crate::primitives::{classify_fat_value, FatValue};
use crate::volume::Volume;
use crate::{Error, Result};
use fs_core::{BlockDevice, BlockRead};

/// Entries read from the FAT in one go while scanning.
const SCAN_ENTRIES: u32 = 16_384;
/// Entries read in one go while several copies of the FAT are compared.
const COMPARE_ENTRIES: u32 = 262_144;
/// The most copies of the FAT compared with the active one. A volume has one;
/// a damaged boot sector can claim hundreds.
const COMPARED_COPIES: usize = 3;
/// Bytes of the FAT held while following a chain.
const WINDOW: u64 = 8192;

/// The FSInfo sector of a FAT32 volume and what was last written to it.
pub(crate) struct FsInfo {
    /// Byte offset of the sector in the volume.
    pub offset: u64,
    pub written_free: u32,
    pub written_next: u32,
}

/// How often each cluster is used: by an entry that leads to it, or by a file
/// or folder that starts at it. Two bits for each, so that a damaged table
/// takes no more memory than a sound one; 3 stands for any number above 2.
pub(crate) struct Uses {
    low: Vec<u8>,
    high: Vec<u8>,
    /// Whether any was ever used more than once.
    shared: bool,
}

impl Uses {
    pub(crate) fn none(bytes: usize) -> Self {
        Self {
            low: vec![0; bytes],
            high: vec![0; bytes],
            shared: false,
        }
    }

    fn of(&self, cluster: u32) -> u8 {
        let at = cluster as usize / 8;
        let bit = |bits: &[u8]| bits[at] >> (cluster % 8) & 1;
        bit(&self.low) + 2 * bit(&self.high)
    }

    fn set(&mut self, cluster: u32, uses: u8) {
        let (at, bit) = (cluster as usize / 8, 1 << (cluster % 8));
        for (bits, on) in [(&mut self.low, uses & 1), (&mut self.high, uses & 2)] {
            bits[at] = if on == 0 {
                bits[at] & !bit
            } else {
                bits[at] | bit
            };
        }
    }

    /// Counts one more.
    fn add(&mut self, cluster: u32) {
        let uses = self.of(cluster) + 1;
        self.shared |= uses > 1;
        self.set(cluster, uses.min(3));
    }

    /// Counts one less. What was 3 may have been more, and stays.
    fn remove(&mut self, cluster: u32) {
        let uses = self.of(cluster);
        if uses < 3 {
            self.set(cluster, uses.saturating_sub(1));
        }
    }
}

/// What the active FAT says of the volume's clusters.
pub(crate) struct FatScan {
    /// How many are free.
    pub free: u32,
    /// The first free one that an entry leads to all the same.
    pub leads_to_free: Option<u32>,
    /// A bit for each, set when it is free.
    pub is_free: Vec<u8>,
    pub uses: Uses,
    /// A bit for each, set when the copies of the FAT disagree about it; empty
    /// when they agree.
    pub disagree: Vec<u8>,
}

impl FatScan {
    /// Counts what the entries of a folder in `bytes` start at, and adds the
    /// folders among them to `folders`, each once. False when one starts at a
    /// free cluster.
    fn add_starts(&mut self, boot: &BootSector, bytes: &[u8], folders: &mut Folders) -> bool {
        for entry in dir::parse(bytes) {
            let first = entry.first_cluster(boot.kind);
            let valid = (2..boot.cluster_count + 2).contains(&first);
            if entry.is_dot() || entry.attributes() & 0x08 != 0 || !valid {
                continue;
            }
            if self.is_free[first as usize / 8] & (1 << (first % 8)) != 0 {
                return false;
            }
            self.uses.add(first);
            if entry.is_dir() && mark(&mut folders.queued, first) {
                folders.list.push(first);
            }
        }
        true
    }
}

/// The folders still to be read, and a bit for each that ever was listed.
struct Folders {
    list: Vec<u32>,
    queued: Vec<u8>,
}

/// Sets the bit of `cluster`. Says whether it was not set before.
fn mark(bits: &mut [u8], cluster: u32) -> bool {
    let (at, bit) = (cluster as usize / 8, 1 << (cluster % 8));
    let new = bits[at] & bit == 0;
    bits[at] |= bit;
    new
}

/// A piece of the active FAT kept while a chain is followed.
struct Window {
    start: u64,
    bytes: Vec<u8>,
}

pub(crate) fn entry_span(kind: FatKind, cluster: u32) -> (u64, u64) {
    match kind {
        FatKind::Fat12 => (u64::from(cluster) * 3 / 2, 2),
        FatKind::Fat16 => (u64::from(cluster) * 2, 2),
        FatKind::Fat32 => (u64::from(cluster) * 4, 4),
    }
}

fn decode(kind: FatKind, bytes: &[u8], at: usize, cluster: u32) -> u32 {
    match kind {
        FatKind::Fat12 => {
            let word = u16::from_le_bytes([bytes[at], bytes[at + 1]]);
            if cluster & 1 == 0 {
                u32::from(word & 0x0FFF)
            } else {
                u32::from(word >> 4)
            }
        }
        FatKind::Fat16 => u32::from(u16::from_le_bytes([bytes[at], bytes[at + 1]])),
        FatKind::Fat32 => {
            u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
                & 0x0FFF_FFFF
        }
    }
}

impl<Device: BlockRead> Volume<Device> {
    pub(crate) fn active_fat_offset(&self) -> u64 {
        self.fat_offset(self.boot().active_fat)
    }

    fn fat_offset(&self, copy: u8) -> u64 {
        let boot = self.boot();
        (u64::from(boot.reserved_sectors) + u64::from(copy) * u64::from(boot.sectors_per_fat))
            * u64::from(boot.bytes_per_sector)
    }

    /// The bytes that hold `count` consecutive FAT entries from `first`, at
    /// least one, in the copy at `base`.
    fn fat_bytes(&self, base: u64, first: u32, count: u32) -> Result<Vec<u8>> {
        let (start, _) = entry_span(self.boot().kind, first);
        let (end, length) = entry_span(self.boot().kind, first + count - 1);
        let mut bytes = vec![0u8; (end + length - start) as usize];
        self.read_bytes(base + start, &mut bytes)?;
        Ok(bytes)
    }

    /// `count` consecutive FAT entries from `first`, from the active FAT.
    pub(crate) fn fat_entries(&self, first: u32, count: u32) -> Result<Vec<u32>> {
        let boot = self.boot();
        let kind = boot.kind;
        if count == 0 {
            return Ok(Vec::new());
        }
        let last = first + count - 1;
        if last >= boot.cluster_count + 2 {
            return Err(Error::Bounds);
        }
        let (start, _) = entry_span(kind, first);
        let bytes = self.fat_bytes(self.active_fat_offset(), first, count)?;
        Ok((first..=last)
            .map(|cluster| {
                let (at, _) = entry_span(kind, cluster);
                decode(kind, &bytes, (at - start) as usize, cluster)
            })
            .collect())
    }

    /// Reads the whole active FAT, and compares the copies in `others` with it.
    /// A copy that cannot be read is compared as far as it was read.
    pub(crate) fn scan_fat(&self, others: &[u8]) -> Result<FatScan> {
        let boot = self.boot();
        let end = boot.cluster_count + 2;
        let bytes = end as usize / 8 + 1;
        let mut scan = FatScan {
            free: 0,
            leads_to_free: None,
            is_free: vec![0u8; bytes],
            uses: Uses::none(bytes),
            disagree: Vec::new(),
        };
        let piece = if others.is_empty() {
            SCAN_ENTRIES
        } else {
            COMPARE_ENTRIES
        };
        let mut others = others.to_vec();
        let mut first = 2u32;
        while first < end {
            let count = piece.min(end - first);
            let table = self.fat_bytes(self.active_fat_offset(), first, count)?;
            let (start, _) = entry_span(boot.kind, first);
            // `first` is even, so it starts at a whole byte.
            let value = |table: &[u8], cluster| {
                let at = (entry_span(boot.kind, cluster).0 - start) as usize;
                classify_fat_value(boot.kind, decode(boot.kind, table, at, cluster), end - 1)
            };
            for cluster in first..first + count {
                match value(&table, cluster) {
                    FatValue::Free => {
                        scan.free += 1;
                        scan.is_free[cluster as usize / 8] |= 1 << (cluster % 8);
                    }
                    FatValue::Next(next) => scan.uses.add(next),
                    _ => {}
                }
            }
            others.retain(|copy| {
                let Ok(other) = self.fat_bytes(self.fat_offset(*copy), first, count) else {
                    return false;
                };
                if other == table {
                    return true;
                }
                for cluster in first..first + count {
                    let theirs = value(&other, cluster);
                    if value(&table, cluster) != theirs {
                        // And where the other copy goes on: the chain there may
                        // be the rest of this one.
                        let next = match theirs {
                            FatValue::Next(next) => Some(next),
                            _ => None,
                        };
                        scan.disagree.resize(bytes, 0);
                        for cluster in std::iter::once(cluster).chain(next) {
                            scan.disagree[cluster as usize / 8] |= 1 << (cluster % 8);
                        }
                    }
                }
                true
            });
            first += count;
        }
        let used = scan.uses.low.iter().zip(&scan.uses.high);
        let both = scan.is_free.iter().zip(used);
        let both = both.map(|(free, (low, high))| free & (low | high));
        scan.leads_to_free = (0u32..)
            .zip(both)
            .find(|(_, bits)| *bits != 0)
            .map(|(at, bits)| at * 8 + bits.trailing_zeros());
        Ok(scan)
    }

    fn fat_value_in(&self, window: &mut Window, cluster: u32) -> Result<u32> {
        let boot = self.boot();
        let kind = boot.kind;
        let (at, length) = entry_span(kind, cluster);
        let fat_bytes = u64::from(boot.sectors_per_fat) * u64::from(boot.bytes_per_sector);
        if at + length > fat_bytes {
            return Err(Error::Bounds);
        }
        if at < window.start || at + length > window.start + window.bytes.len() as u64 {
            let start = at / 4096 * 4096;
            let size = WINDOW.min(fat_bytes - start);
            window.bytes = vec![0u8; size as usize];
            window.start = start;
            self.read_bytes(self.active_fat_offset() + start, &mut window.bytes)?;
        }
        Ok(decode(
            kind,
            &window.bytes,
            (at - window.start) as usize,
            cluster,
        ))
    }

    /// The chain starting at `first` as far as it can be followed, and what
    /// stopped it if that was not a proper end: a chain that leaves the data
    /// area, runs into a free, reserved or bad entry, or loops. Only a device
    /// error is an `Err`.
    fn follow_chain(&self, first: u32) -> Result<(Vec<u32>, Option<Error>)> {
        let boot = self.boot();
        let mut chain = Vec::new();
        if first == 0 {
            return Ok((chain, None));
        }
        let mut window = Window {
            start: 0,
            bytes: Vec::new(),
        };
        let mut current = first;
        loop {
            if current < 2 || current >= boot.cluster_count + 2 {
                return Ok((
                    chain,
                    Some(Error::Invalid("cluster chain leaves the data area")),
                ));
            }
            if chain.len() as u64 >= u64::from(boot.cluster_count) {
                // Each cluster once: they are freed, and counted, from this.
                let mut seen = vec![0u8; boot.cluster_count as usize / 8 + 1];
                let repeat = chain.iter().position(|cluster: &u32| {
                    let (at, bit) = ((cluster - 2) as usize / 8, 1 << ((cluster - 2) % 8));
                    let again = seen[at] & bit != 0;
                    seen[at] |= bit;
                    again
                });
                chain.truncate(repeat.unwrap_or(chain.len()));
                return Ok((chain, Some(Error::Invalid("cluster chain loops"))));
            }
            chain.push(current);
            let raw = self.fat_value_in(&mut window, current)?;
            match classify_fat_value(boot.kind, raw, boot.cluster_count + 1) {
                FatValue::Next(next) => current = next,
                FatValue::EndOfChain => return Ok((chain, None)),
                _ => return Ok((chain, Some(Error::Invalid("cluster chain is broken")))),
            }
        }
    }

    /// The whole chain starting at `first`, in order; empty for cluster 0. A
    /// damaged chain is an error.
    pub(crate) fn chain(&self, first: u32) -> Result<Vec<u32>> {
        match self.follow_chain(first)? {
            (chain, None) => Ok(chain),
            (_, Some(error)) => Err(error),
        }
    }

    /// The chain as far as it can be followed, each cluster once, for removing
    /// a file whose chain is damaged: what is sound is still freed.
    ///
    /// A cluster that is marked bad, or free already, is not freed.
    pub(crate) fn chain_prefix(&self, first: u32) -> Result<Vec<u32>> {
        let (mut chain, stopped) = self.follow_chain(first)?;
        if let (Some(_), Some(last)) = (stopped, chain.last()) {
            if matches!(self.fat_value(*last)?, FatValue::Bad | FatValue::Free) {
                chain.pop();
            }
        }
        Ok(chain)
    }

    /// Why nothing may be written: a file or folder leads to a free cluster, or
    /// starts at one. The cluster could be given to another file, and writing
    /// through either would then change both. Nor where a folder cannot be
    /// read, because what is in it is not known. Adds where files and folders
    /// start to what `scan` knows of clusters used more than once.
    pub(crate) fn free_clusters_in_use(&self, scan: &mut FatScan) -> Result<Option<&'static str>> {
        if scan.leads_to_free.is_some() {
            return Ok(Some(
                "a file or folder leads to a free cluster; check and repair the volume before writing",
            ));
        }
        self.starts_at_a_free_cluster(scan)
    }

    /// Says so when a file or folder starts at a free cluster, or a folder
    /// cannot be read. Folders of a damaged volume may share clusters, so each
    /// cluster is followed once and read once: the work has the size of the
    /// volume, whatever the damage.
    fn starts_at_a_free_cluster(&self, scan: &mut FatScan) -> Result<Option<&'static str>> {
        const STARTS_FREE: &str =
            "a file or folder starts at a free cluster; check and repair the volume before writing";
        let boot = self.boot();
        let mut folders = Folders {
            list: Vec::new(),
            queued: vec![0u8; scan.is_free.len()],
        };
        if boot.kind == FatKind::Fat32 {
            scan.uses.add(boot.root_cluster);
            mark(&mut folders.queued, boot.root_cluster);
            folders.list.push(boot.root_cluster);
        } else {
            let root = self.load_dir(self.root_id())?;
            if !scan.add_starts(boot, &root.bytes, &mut folders) {
                return Ok(Some(STARTS_FREE));
            }
        }
        let mut followed = vec![0u8; scan.is_free.len()];
        let mut read = vec![0u8; scan.is_free.len()];
        let mut bytes = vec![0u8; self.cluster_bytes()];
        let mut window = Window {
            start: 0,
            bytes: Vec::new(),
        };
        while let Some(first) = folders.list.pop() {
            let mut own = Vec::new();
            let mut ended = false;
            let mut current = first;
            loop {
                // What comes after a cluster that was read was read with it, or
                // is after the end marker.
                if !ended && mark(&mut read, current) {
                    self.read_bytes(self.cluster_offset(current)?, &mut bytes)?;
                    if !scan.add_starts(boot, &bytes, &mut folders) {
                        return Ok(Some(STARTS_FREE));
                    }
                    ended = bytes.chunks_exact(32).any(|slot| slot[0] == 0);
                } else {
                    ended = true;
                }
                let first_time = mark(&mut followed, current);
                if first_time {
                    own.push(current);
                }
                // What was followed before came to a proper end, unless it is
                // of this folder: then the chain loops.
                let sound = if ended && !first_time {
                    !own.contains(&current)
                } else {
                    let raw = self.fat_value_in(&mut window, current)?;
                    match classify_fat_value(boot.kind, raw, boot.cluster_count + 1) {
                        FatValue::Next(next) => {
                            current = next;
                            continue;
                        }
                        end => end == FatValue::EndOfChain,
                    }
                };
                if !sound {
                    return Ok(Some(
                        "a folder cannot be read; check and repair the volume before writing",
                    ));
                }
                break;
            }
        }
        Ok(None)
    }
}

impl<Device: BlockDevice> WriteVolume<Device> {
    /// The end-of-chain mark for the variant.
    pub(crate) fn end_mark(&self) -> u32 {
        match self.volume.boot().kind {
            FatKind::Fat12 => 0xFFF,
            FatKind::Fat16 => 0xFFFF,
            FatKind::Fat32 => 0x0FFF_FFFF,
        }
    }

    /// Counts the free clusters of the active FAT, or refuses a volume that
    /// [`Volume::free_clusters_in_use`] has something to say of. Also notes the
    /// clusters used more than once.
    pub(crate) fn scan_free(&mut self) -> Result<()> {
        let active = self.volume.boot().active_fat;
        let mut others = self.fat_copies.clone();
        others.retain(|copy| *copy != active);
        others.truncate(COMPARED_COPIES);
        let mut scan = self.volume.scan_fat(&others)?;
        if let Some(why) = self.volume.free_clusters_in_use(&mut scan)? {
            return Err(Error::Dirty(why));
        }
        let held = scan.is_free.iter().zip(&scan.disagree);
        let held: u32 = held.map(|(free, other)| (free & other).count_ones()).sum();
        self.free = scan.free - held;
        self.disagree = scan.disagree;
        self.uses = scan.uses;
        Ok(())
    }

    /// Refuses the `chain` of a file or folder when something else uses one of
    /// its clusters too: changing or freeing it would harm the other. Two
    /// chains that share clusters meet at one that is used more than once. And
    /// refuses it when the copies of the FAT disagree about one of its clusters,
    /// because the rest of the chain may be another file's, or where another
    /// copy leads into it, because it may be the rest of another file.
    pub(crate) fn unshared(&self, chain: &[u32]) -> Result<()> {
        if !self.disagree.is_empty() && chain.iter().any(|cluster| self.is_held(*cluster)) {
            return Err(Error::Invalid(
                "the copies of the table disagree about its clusters; check and repair the volume",
            ));
        }
        let Some(last) = chain.last().filter(|_| self.uses.shared) else {
            return Ok(());
        };
        // A chain that loops uses the cluster it goes back to twice itself.
        let back = self.fat_value(*last)?;
        for cluster in chain {
            let own = 1 + u8::from(back == FatValue::Next(*cluster));
            if self.uses.of(*cluster) > own {
                return Err(Error::Invalid(
                    "its clusters are used by another file or folder too; check and repair the volume",
                ));
            }
        }
        Ok(())
    }

    /// Whether the copies of the FAT disagree about the cluster. The active
    /// copy may be the wrong one, so such a cluster is not taken or changed.
    fn is_held(&self, cluster: u32) -> bool {
        let bits = self.disagree.get(cluster as usize / 8);
        bits.is_some_and(|bits| bits & (1 << (cluster % 8)) != 0)
    }

    /// Whether a cluster whose FAT entry is `entry` may be given to a file: it
    /// is free, every copy agrees, and nothing leads to it all the same.
    fn is_available(&self, cluster: u32, entry: u32) -> bool {
        entry == 0 && !self.is_held(cluster) && self.uses.of(cluster) == 0
    }

    /// How many of `clusters` are available.
    pub(crate) fn count_available(&self, clusters: &[u32]) -> Result<u32> {
        let mut count = 0;
        for cluster in clusters.iter().filter(|cluster| **cluster >= 2) {
            let entry = self.fat_entries(*cluster, 1)?[0];
            count += u32::from(self.is_available(*cluster, entry));
        }
        Ok(count)
    }

    /// The cluster that the FAT value `entry` leads to.
    pub(crate) fn leads_to(&self, entry: u32) -> Option<u32> {
        let boot = self.volume.boot();
        match classify_fat_value(boot.kind, entry, boot.cluster_count + 1) {
            FatValue::Next(next) => Some(next),
            _ => None,
        }
    }

    /// Notes that the entry of `cluster` was `old` and is now `new`, in every
    /// copy that is kept in step.
    pub(crate) fn entry_changed(&mut self, cluster: u32, old: u32, new: u32) {
        if let Some(next) = self.leads_to(old) {
            self.uses.remove(next);
        }
        if let Some(next) = self.leads_to(new) {
            self.uses.add(next);
        }
        if let Some(bits) = self.disagree.get_mut(cluster as usize / 8) {
            *bits &= !(1 << (cluster % 8));
        }
    }

    /// [`unshared`](Self::unshared) for a folder that is not loaded.
    pub(crate) fn unshared_dir(&self, id: DirId) -> Result<()> {
        if !self.uses.shared && self.disagree.is_empty() {
            return Ok(());
        }
        // The fixed root has no chain.
        self.unshared(&self.chain(id.0)?)
    }

    /// Finds `count` free clusters, searching on from the last allocation and
    /// wrapping round. The FAT is not changed: link them with
    /// [`link_chain`](Self::link_chain).
    pub(crate) fn allocate(&mut self, count: u32) -> Result<Vec<u32>> {
        if count == 0 {
            return Ok(Vec::new());
        }
        if count > self.free {
            return Err(Error::VolumeFull);
        }
        let end = self.volume.boot().cluster_count + 2;
        let start = if (2..end).contains(&self.next_free) {
            self.next_free
        } else {
            2
        };
        let mut found = Vec::with_capacity(count as usize);
        for (from, to) in [(start, end), (2, start)] {
            let mut cluster = from;
            while cluster < to && (found.len() as u32) < count {
                let span = SCAN_ENTRIES.min(to - cluster);
                for (index, entry) in self.fat_entries(cluster, span)?.into_iter().enumerate() {
                    if self.is_available(cluster + index as u32, entry) {
                        found.push(cluster + index as u32);
                        if found.len() as u32 == count {
                            break;
                        }
                    }
                }
                cluster += span;
            }
        }
        if (found.len() as u32) < count {
            return Err(Error::Invalid(
                "the free cluster count disagrees with the FAT",
            ));
        }
        self.free -= count;
        let last = *found.last().expect("at least one cluster");
        self.next_free = if last + 1 >= end { 2 } else { last + 1 };
        Ok(found)
    }

    /// Links `new` clusters into one chain ending the file, after `previous`
    /// when the file already has clusters.
    pub(crate) fn link_chain(&mut self, previous: Option<u32>, new: &[u32]) -> Result<()> {
        if new.is_empty() {
            return Ok(());
        }
        let mut updates = Vec::with_capacity(new.len());
        for pair in new.windows(2) {
            updates.push((pair[0], pair[1]));
        }
        updates.push((*new.last().expect("not empty"), self.end_mark()));
        // The new clusters' own entries are complete in every FAT copy before
        // anything links to them: a stop in between must not leave a chain
        // that leads to a free cluster.
        self.write_fat_entries(&updates)?;
        for cluster in new {
            self.uses.set(*cluster, 1);
        }
        match previous {
            Some(previous) => self.write_fat_entries(&[(previous, new[0])]),
            None => Ok(()),
        }
    }

    /// Frees `clusters`, which must be the tail (or all) of a chain.
    pub(crate) fn free_clusters_of(&mut self, clusters: &[u32]) -> Result<()> {
        let last = clusters
            .last()
            .map(|last| self.fat_value(*last))
            .transpose()?;
        let updates: Vec<(u32, u32)> = clusters.iter().map(|cluster| (*cluster, 0)).collect();
        self.write_fat_entries(&updates)?;
        // A loop may go back to a cluster that is kept.
        if let Some(FatValue::Next(back)) = last {
            self.uses.remove(back);
            if !clusters.contains(&back) {
                self.free += self.count_available(&[back])?;
            }
        }
        for cluster in clusters {
            self.uses.set(*cluster, 0);
        }
        self.free += clusters.len() as u32;
        Ok(())
    }

    /// Frees the whole `chain` of a file or folder that started at `first`. A
    /// first cluster that is not in the chain (free or bad already) is no
    /// longer used by it either.
    pub(crate) fn free_file_chain(&mut self, first: u32, chain: &[u32]) -> Result<()> {
        let end = self.volume.boot().cluster_count + 2;
        if chain.first() != Some(&first) && (2..end).contains(&first) {
            self.uses.remove(first);
            self.free += self.count_available(&[first])?;
        }
        self.free_clusters_of(chain)
    }

    /// Cuts a chain to its first `keep` clusters (at least one) and frees the
    /// rest, ending the kept part in every FAT copy before anything is freed.
    pub(crate) fn shrink_chain(&mut self, chain: &[u32], keep: usize) -> Result<()> {
        if keep >= chain.len() {
            return Ok(());
        }
        self.write_fat_entries(&[(chain[keep - 1], self.end_mark())])?;
        self.free_clusters_of(&chain[keep..])
    }

    /// Writes the FAT32 FSInfo free count and next-free hint when they changed.
    pub(crate) fn write_fsinfo(&mut self) -> Result<()> {
        let end = self.volume.boot().cluster_count + 2;
        let next = if (2..end).contains(&self.next_free) {
            self.next_free
        } else {
            0xFFFF_FFFF
        };
        let free = self.free;
        let Some(info) = self.fsinfo.as_ref() else {
            return Ok(());
        };
        if info.written_free == free && info.written_next == next {
            return Ok(());
        }
        let offset = info.offset + 488;
        let mut bytes = [0u8; 8];
        bytes[..4].copy_from_slice(&free.to_le_bytes());
        bytes[4..].copy_from_slice(&next.to_le_bytes());
        self.write_volume(offset, &bytes)?;
        if let Some(info) = self.fsinfo.as_mut() {
            info.written_free = free;
            info.written_next = next;
        }
        Ok(())
    }
}
