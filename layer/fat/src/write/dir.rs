//! Directories as the writer sees them: the whole directory read into memory
//! as one stream of 32-byte entries, parsed into entries with their long
//! names, searched for names and for room, and written back in pieces.

use std::collections::HashSet;
use super::names;
use super::WriteVolume;
use crate::boot::FatKind;
use crate::directory::{short_checksum, short_name};
use crate::volume::Volume;
use crate::{Error, Result};
use fs_core::{BlockDevice, BlockRead};

/// A directory's entries are limited to 65536 (2 MiB).
const MAX_ENTRIES: usize = 65_536;

/// Which directory: 0 is the fixed root of FAT12 and FAT16, any other number
/// is the first cluster of the directory (for FAT32, the root's too).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct DirId(pub u32);

pub(crate) struct DirStream {
    pub id: DirId,
    pub bytes: Vec<u8>,
    /// The clusters of the directory, empty for a fixed root.
    pub clusters: Vec<u32>,
}

/// A directory entry with the long-name entries before it.
#[derive(Clone, Debug)]
pub(crate) struct Entry {
    /// Offset in the stream of the first long-name entry, or of the short
    /// entry when it has none.
    pub first_slot: usize,
    /// Offset of the short entry.
    pub slot: usize,
    pub raw: [u8; 32],
    pub long: Option<String>,
}

impl Entry {
    pub fn attributes(&self) -> u8 {
        self.raw[11]
    }

    pub fn is_dir(&self) -> bool {
        self.raw[11] & 0x10 != 0
    }

    pub fn size(&self) -> u32 {
        u32::from_le_bytes(self.raw[28..32].try_into().expect("four bytes"))
    }

    pub fn first_cluster(&self, kind: FatKind) -> u32 {
        let high = if kind == FatKind::Fat32 {
            u32::from(u16::from_le_bytes([self.raw[20], self.raw[21]])) & 0x0FFF
        } else {
            0
        };
        (high << 16) | u32::from(u16::from_le_bytes([self.raw[26], self.raw[27]]))
    }

    pub fn short_display(&self) -> String {
        short_name(&self.raw, false)
    }

    /// The name to show: the long name when there is one.
    pub fn display(&self) -> String {
        self.long.clone().unwrap_or_else(|| self.short_display())
    }

    pub fn is_dot(&self) -> bool {
        self.raw[0] == b'.' && (self.raw[1] == b' ' || (self.raw[1] == b'.' && self.raw[2] == b' '))
    }

    pub fn matches(&self, name: &str) -> bool {
        !self.is_dot()
            && (self
                .long
                .as_deref()
                .is_some_and(|long| names::same_name(long, name))
                || names::same_name(&self.short_display(), name))
    }
}

/// Room for entries: where, and how many clusters the directory must grow.
pub(crate) struct Placement {
    pub offset: usize,
    pub extend: u32,
}

const LFN_POSITIONS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];

/// The slot of the end marker, or the number of slots when there is none.
fn end_marker(bytes: &[u8]) -> usize {
    bytes
        .chunks_exact(32)
        .position(|slot| slot[0] == 0)
        .unwrap_or(bytes.len() / 32)
}

/// The live entries of a directory stream, up to its end marker.
pub(crate) fn parse(bytes: &[u8]) -> Vec<Entry> {
    let mut entries = Vec::new();
    scan(bytes, |first_slot, slot, raw, words| {
        let long = words
            .and_then(|words| String::from_utf16(words).ok())
            .filter(|name| !name.is_empty());
        entries.push(Entry {
            first_slot: if long.is_some() { first_slot } else { slot },
            slot,
            raw: *raw,
            long,
        });
        true
    });
    entries
}

/// The same without making anything of the names: `each` is given the first slot, the slot and the bytes of the short entry, and the
/// units of the long name, and ends the scan with `false`.
fn scan(bytes: &[u8], mut each: impl FnMut(usize, usize, &[u8; 32], Option<&[u16]>) -> bool) {
    let mut words: Vec<u16> = Vec::new();
    let mut expected = 0u8;
    let mut check = 0u8;
    let mut first_slot = 0usize;
    for (index, chunk) in bytes.chunks_exact(32).enumerate() {
        let raw: [u8; 32] = chunk.try_into().expect("32 bytes");
        let offset = index * 32;
        if raw[0] == 0 {
            break;
        }
        if raw[0] == 0xE5 {
            expected = 0;
            continue;
        }
        if raw[11] == 0x0F {
            let sequence = raw[0] & 0x1F;
            if sequence == 0 || sequence > 20 || raw[12] != 0 || raw[26] != 0 || raw[27] != 0 {
                expected = 0;
                continue;
            }
            if raw[0] & 0x40 != 0 {
                words = vec![0xFFFF; usize::from(sequence) * 13];
                expected = sequence;
                check = raw[13];
                first_slot = offset;
            }
            if expected == 0 || sequence != expected || raw[13] != check {
                expected = 0;
                continue;
            }
            let base = usize::from(sequence - 1) * 13;
            for (slot, position) in LFN_POSITIONS.iter().enumerate() {
                words[base + slot] = u16::from_le_bytes([raw[*position], raw[*position + 1]]);
            }
            expected -= 1;
            continue;
        }
        let has_long = expected == 0 && !words.is_empty() && check == short_checksum(&raw[..11]);
        let end = words.iter().position(|w| *w == 0).unwrap_or(words.len());
        let long = has_long.then_some(&words[..end]);
        if raw[11] & 0x08 == 0 && !each(first_slot, offset, &raw, long) {
            return;
        }
        words.clear();
        expected = 0;
    }
}

impl<Device: BlockRead> Volume<Device> {
    pub(crate) fn root_id(&self) -> DirId {
        match self.boot().kind {
            FatKind::Fat32 => DirId(self.boot().root_cluster),
            _ => DirId(0),
        }
    }

    pub(crate) fn cluster_bytes(&self) -> usize {
        self.boot().cluster_size() as usize
    }

    pub(crate) fn fixed_root_offset(&self) -> u64 {
        let boot = self.boot();
        (u64::from(boot.reserved_sectors)
            + u64::from(boot.fat_count) * u64::from(boot.sectors_per_fat))
            * u64::from(boot.bytes_per_sector)
    }

    pub(crate) fn load_dir(&self, id: DirId) -> Result<DirStream> {
        if id.0 == 0 {
            let boot = self.boot();
            let length = u64::from(boot.root_dir_sectors) * u64::from(boot.bytes_per_sector);
            let mut bytes = vec![0u8; length as usize];
            self.read_bytes(self.fixed_root_offset(), &mut bytes)?;
            return Ok(DirStream {
                id,
                bytes,
                clusters: Vec::new(),
            });
        }
        let clusters = self.chain(id.0)?;
        let size = self.cluster_bytes();
        let mut bytes = vec![0u8; clusters.len() * size];
        for (index, cluster) in clusters.iter().enumerate() {
            let offset = self.cluster_offset(*cluster)?;
            self.read_bytes(offset, &mut bytes[index * size..(index + 1) * size])?;
        }
        Ok(DirStream {
            id,
            bytes,
            clusters,
        })
    }
}

impl<Device: BlockDevice> WriteVolume<Device> {
    /// Writes `data` at `offset` in the directory stream, in pieces that stay
    /// inside one cluster each. The stream's copy is updated too. The piece
    /// over the end marker, when there is one, goes last: until then nothing
    /// after the marker shows, neither the other pieces nor old entries.
    pub(crate) fn write_dir_bytes(
        &mut self,
        stream: &mut DirStream,
        offset: usize,
        data: &[u8],
    ) -> Result<()> {
        if offset + data.len() > stream.bytes.len() {
            return Err(Error::Bounds);
        }
        if stream.id.0 == 0 {
            let base = self.fixed_root_offset();
            self.write_volume(base + offset as u64, data)?;
        } else {
            let size = self.cluster_bytes();
            let marker = end_marker(&stream.bytes) * 32 / size;
            let mut pieces = Vec::new();
            let mut done = 0;
            while done < data.len() {
                let at = offset + done;
                let within = at % size;
                let piece = (size - within).min(data.len() - done);
                let device = self.volume.cluster_offset(stream.clusters[at / size])?;
                pieces.push((at / size == marker, device + within as u64, done, piece));
                done += piece;
            }
            pieces.sort_by_key(|(last, ..)| *last);
            for (_, device, from, length) in pieces {
                self.write_volume(device, &data[from..from + length])?;
            }
        }
        stream.bytes[offset..offset + data.len()].copy_from_slice(data);
        Ok(())
    }

    pub(crate) fn find_entry(&self, stream: &DirStream, name: &str) -> Option<Entry> {
        // Only what it is is made an entry of.
        let lower: Vec<char> = name.chars().flat_map(char::to_lowercase).collect();
        let is_short = name.chars().count() <= 12;
        let mut found = None;
        scan(&stream.bytes, |first_slot, slot, raw, words| {
            let long = words.is_some_and(|words| {
                let chars = char::decode_utf16(words.iter().copied());
                let chars = chars.map(|c| c.unwrap_or('\0'));
                chars.flat_map(char::to_lowercase).eq(lower.iter().copied())
            });
            if !long && !is_short {
                return true;
            }
            let long = words
                .and_then(|words| String::from_utf16(words).ok())
                .filter(|name| !name.is_empty());
            let entry = Entry {
                first_slot: if long.is_some() { first_slot } else { slot },
                slot,
                raw: *raw,
                long,
            };
            found = entry.matches(name).then_some(entry);
            found.is_none()
        });
        found
    }

    /// The short names of a directory, but for that of one entry.
    pub(crate) fn shorts(&self, stream: &DirStream, except: Option<usize>) -> HashSet<[u8; 11]> {
        let mut all = HashSet::new();
        scan(&stream.bytes, |_, slot, raw, _| {
            if Some(slot) != except {
                all.insert(raw[..11].try_into().expect("eleven bytes"));
            }
            true
        });
        all
    }

    /// Finds room for `count` consecutive entries, or says how far the
    /// directory has to grow, or that it cannot.
    pub(crate) fn plan_insert(&self, stream: &DirStream, count: usize) -> Result<Placement> {
        let total = stream.bytes.len() / 32;
        let end = end_marker(&stream.bytes);
        let mut run = 0usize;
        let mut start = 0usize;
        for index in 0..total {
            // Everything from the end marker on is free, whatever it holds.
            if index >= end || stream.bytes[index * 32] == 0xE5 {
                if run == 0 {
                    start = index;
                }
                run += 1;
                if run == count {
                    return Ok(Placement {
                        offset: start * 32,
                        extend: 0,
                    });
                }
            } else {
                run = 0;
            }
        }
        if stream.id.0 == 0 {
            return Err(Error::RootDirectoryFull);
        }
        let per_cluster = self.cluster_bytes() / 32;
        let extend = (count - run).div_ceil(per_cluster);
        if total + extend * per_cluster > MAX_ENTRIES {
            return Err(Error::DirectoryFull);
        }
        Ok(Placement {
            offset: (total - run) * 32,
            extend: extend as u32,
        })
    }

    /// Writes `entries` where [`plan_insert`](Self::plan_insert) said, growing
    /// the directory first if it asked to. The caller has checked there are
    /// enough free clusters. New clusters are zeroed before they are linked.
    pub(crate) fn insert_entries(
        &mut self,
        stream: &mut DirStream,
        placement: &Placement,
        entries: &[[u8; 32]],
    ) -> Result<()> {
        if placement.extend > 0 {
            let new = self.allocate(placement.extend)?;
            let zeros = vec![0u8; self.cluster_bytes()];
            for cluster in &new {
                let offset = self.volume.cluster_offset(*cluster)?;
                self.write_volume(offset, &zeros)?;
            }
            let last = stream.clusters.last().copied();
            self.link_chain(last, &new)?;
            stream
                .bytes
                .resize(stream.bytes.len() + new.len() * zeros.len(), 0);
            stream.clusters.extend(new);
        }
        let data: Vec<u8> = entries.iter().flatten().copied().collect();
        // Entries over the end marker move it. The new one is written first,
        // so that old entries left after it never show.
        let after = placement.offset + data.len();
        if after < stream.bytes.len()
            && after > end_marker(&stream.bytes) * 32
            && stream.bytes[after] != 0
        {
            self.write_dir_bytes(stream, after, &[0])?;
        }
        self.write_dir_bytes(stream, placement.offset, &data)
    }

    /// Marks an entry and its long-name entries deleted.
    pub(crate) fn delete_entry(&mut self, stream: &mut DirStream, entry: &Entry) -> Result<()> {
        let end = entry.slot + 32;
        let mut data = stream.bytes[entry.first_slot..end].to_vec();
        for chunk in data.chunks_exact_mut(32) {
            chunk[0] = 0xE5;
        }
        self.write_dir_bytes(stream, entry.first_slot, &data)
    }
}
