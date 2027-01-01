use crate::directory::{parse_directory, DirectoryEntry};
use crate::volume::Volume;
use crate::{Error, Result};
use fs_core::BlockRead;

/// The file layer this crate had before `fs_core::layers`.
///
/// Superseded by `fs_core::layers::FileAPI`, which [`Volume`] now also
/// implements, with nodes and paths. This trait stays for one release as a
/// thin wrapper over the same reads.
#[deprecated(
    since = "0.2.0",
    note = "use fs_core::layers::FileAPI, implemented by fs_fat32::Volume; removed in the next release"
)]
pub trait FileAPI {
    fn root_directory(&self) -> Result<Vec<DirectoryEntry>>;
    fn open_file(&self, entry: &DirectoryEntry) -> Result<File<'_, Self::Device>>
    where
        Self: Sized;
    type Device: BlockRead;
}

#[allow(deprecated)]
impl<Device: BlockRead> FileAPI for Volume<Device> {
    type Device = Device;

    fn root_directory(&self) -> Result<Vec<DirectoryEntry>> {
        let boot = self.boot();
        if boot.kind == crate::FatKind::Fat32 {
            // What is sound of a damaged root, as the layers' `read_dir` lists.
            let (cluster, _) = self.read_directory_prefix(boot.root_cluster)?;
            Ok(parse_directory(&cluster, boot.kind)?
                .into_iter()
                .filter(|entry| !entry.deleted)
                .collect())
        } else {
            let start = (u64::from(boot.reserved_sectors)
                + u64::from(boot.fat_count) * u64::from(boot.sectors_per_fat))
                * u64::from(boot.bytes_per_sector);
            let length = u64::from(boot.root_dir_sectors) * u64::from(boot.bytes_per_sector);
            let mut bytes = vec![0; usize::try_from(length).map_err(|_| Error::Bounds)?];
            self.read_bytes(start, &mut bytes)?;
            Ok(parse_directory(&bytes, boot.kind)?
                .into_iter()
                .filter(|entry| !entry.deleted)
                .collect())
        }
    }

    fn open_file(&self, entry: &DirectoryEntry) -> Result<File<'_, Device>> {
        if entry.deleted {
            return Err(Error::Invalid("entry has been deleted"));
        }
        if entry.attributes & 0x10 != 0 {
            return Err(Error::Invalid("entry is a directory"));
        }
        let needed = (u64::from(entry.size).div_ceil(self.boot().cluster_size())) as usize;
        if needed == 0 {
            return Ok(File {
                volume: self,
                clusters: Vec::new(),
                length: 0,
            });
        }
        let candidates = self.chain_candidates(entry.first_cluster, needed)?;
        if candidates.len() < needed {
            return Err(Error::Invalid("file chain ends before file size"));
        }
        Ok(File {
            volume: self,
            clusters: candidates[..needed].to_vec(),
            length: u64::from(entry.size),
        })
    }
}

pub struct File<'volume, Device: BlockRead> {
    volume: &'volume Volume<Device>,
    clusters: Vec<u32>,
    length: u64,
}

impl<Device: BlockRead> File<'_, Device> {
    pub fn len(&self) -> u64 {
        self.length
    }

    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    pub fn read_at(&self, offset: u64, output: &mut [u8]) -> Result<usize> {
        if offset >= self.length || output.is_empty() {
            return Ok(0);
        }
        let count = (self.length - offset).min(output.len() as u64) as usize;
        let cluster_size = self.volume.boot().cluster_size();
        let mut copied = 0;
        while copied < count {
            let position = offset + copied as u64;
            let index = (position / cluster_size) as usize;
            let within = position % cluster_size;
            let chunk = (cluster_size - within).min((count - copied) as u64) as usize;
            let cluster = *self
                .clusters
                .get(index)
                .ok_or(Error::Invalid("short file chain"))?;
            self.volume.read_bytes(
                self.volume.cluster_offset(cluster)? + within,
                &mut output[copied..copied + chunk],
            )?;
            copied += chunk;
        }
        Ok(count)
    }
}

// These tests exercise the superseded surface, which still has to work.
#[allow(deprecated)]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::volume::VolumeAPI;
    use fs_core::test_support::FileVolume;

    /// A volume of `sectors` sectors on disk, reading as zeros until written.
    fn volume_of(sectors: u64) -> FileVolume {
        FileVolume::new("fat-file-unit", sectors * 512)
    }

    /// A directory entry for a file of `size` bytes from `first`.
    fn entry(name: &[u8; 11], first: u16, size: u32) -> [u8; 32] {
        let mut raw = [0u8; 32];
        raw[..11].copy_from_slice(name);
        raw[11] = 0x20;
        raw[26..28].copy_from_slice(&first.to_le_bytes());
        raw[28..32].copy_from_slice(&size.to_le_bytes());
        raw
    }

    #[test]
    fn file_api_lists_and_reads_a_fat12_root_file() {
        let mut boot = [0u8; 512];
        boot[11..13].copy_from_slice(&512u16.to_le_bytes());
        boot[13] = 1;
        boot[14..16].copy_from_slice(&1u16.to_le_bytes());
        boot[16] = 2;
        boot[17..19].copy_from_slice(&224u16.to_le_bytes());
        boot[19..21].copy_from_slice(&4000u16.to_le_bytes());
        boot[22..24].copy_from_slice(&12u16.to_le_bytes());
        boot[510..512].copy_from_slice(&[0x55, 0xAA]);
        let image = volume_of(4000);
        image.write(0, &boot);
        image.write(512, &[0xF8, 0xFF, 0xFF, 0xFF, 0x0F]);
        image.write(25 * 512, &entry(b"HELLO   TXT", 2, 5));
        image.write(39 * 512, b"hello");

        let volume = Volume::open(image.read_only()).unwrap();
        let root = volume.root_directory().unwrap();
        assert_eq!(root[0].name, "HELLO.TXT");
        let file = volume.open_file(&root[0]).unwrap();
        let mut content = [0; 5];
        assert_eq!(file.read_at(0, &mut content).unwrap(), 5);
        assert_eq!(&content, b"hello");
    }

    #[test]
    fn file_api_reads_fat16_fixed_root_and_fat32_cluster_root() {
        let mut boot = [0u8; 512];
        boot[11..13].copy_from_slice(&512u16.to_le_bytes());
        boot[13] = 1;
        boot[14..16].copy_from_slice(&1u16.to_le_bytes());
        boot[16] = 2;
        boot[17..19].copy_from_slice(&512u16.to_le_bytes());
        boot[19..21].copy_from_slice(&5000u16.to_le_bytes());
        boot[22..24].copy_from_slice(&20u16.to_le_bytes());
        boot[510..512].copy_from_slice(&[0x55, 0xAA]);
        let fat16 = volume_of(5000);
        fat16.write(0, &boot);
        fat16.write(516, &0xFFFFu16.to_le_bytes());
        fat16.write(41 * 512, &entry(b"FAT16   TXT", 2, 5));
        fat16.write(73 * 512, b"sixteen");

        let volume = Volume::open(fat16.read_only()).unwrap();
        assert_eq!(volume.boot().kind, crate::FatKind::Fat16);
        let entry16 = volume.root_directory().unwrap().remove(0);
        let file = volume.open_file(&entry16).unwrap();
        let mut content = [0; 5];
        file.read_at(0, &mut content).unwrap();
        assert_eq!(&content, b"sixte");

        let mut boot = [0u8; 512];
        boot[11..13].copy_from_slice(&512u16.to_le_bytes());
        boot[13] = 1;
        boot[14..16].copy_from_slice(&32u16.to_le_bytes());
        boot[16] = 2;
        boot[32..36].copy_from_slice(&67_000u32.to_le_bytes());
        boot[36..40].copy_from_slice(&520u32.to_le_bytes());
        boot[44..48].copy_from_slice(&2u32.to_le_bytes());
        boot[510..512].copy_from_slice(&[0x55, 0xAA]);
        let fat_start = 32 * 512;
        let root_sector = 32 + 2 * 520;
        let fat32 = volume_of(67_000);
        fat32.write(0, &boot);
        fat32.write(fat_start + 8, &0x0FFF_FFFFu32.to_le_bytes());
        fat32.write(fat_start + 12, &0x0FFF_FFFFu32.to_le_bytes());
        fat32.write(root_sector * 512, &entry(b"FAT32   TXT", 3, 5));
        fat32.write((root_sector + 1) * 512, b"thirty");

        let volume = Volume::open(fat32.read_only()).unwrap();
        assert_eq!(volume.boot().kind, crate::FatKind::Fat32);
        let entry32 = volume.root_directory().unwrap().remove(0);
        let file = volume.open_file(&entry32).unwrap();
        let mut content = [0; 5];
        file.read_at(0, &mut content).unwrap();
        assert_eq!(&content, b"thirt");
    }

    #[test]
    fn raw_volume_api_reads_bytes_without_a_valid_boot_sector() {
        let image = volume_of(1);
        image.write(0, &[0xA5; 512]);

        let raw = crate::RawVolume::open(image.read_only());
        let mut bytes = [0; 4];
        raw.read_volume_bytes(10, &mut bytes).unwrap();
        assert_eq!(bytes, [0xA5; 4]);
        assert!(raw.read_volume_bytes(510, &mut bytes).is_err());
    }
}
