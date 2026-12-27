//! What a file has besides its content: extended attributes, marks, the place a link leads to; and
//! the label of the volume.

use crate::disk::Raw;
use crate::names::{from_disk, to_disk};
use crate::volume::{Id, Result, Volume, ROOT};
use fs_ntfs::attr_io::AttrType;
use fs_ntfs::error::Error;
use fs_ntfs::read;
use fs_ntfs::record_build::reparse_tag;
use fs_ntfs::write::{self, FileAttributesChange};

impl<R: Raw> Volume<R> {
    /// Extended attributes, Finder tags among them, are named streams, as macOS reads them.
    pub fn attributes(&mut self, id: Id) -> Result<Vec<String>> {
        let path = self.path_of(id)?;
        let all = write::list_named_streams_io(&mut self.disk, &path)?;
        Ok(all.iter().map(|n| from_disk(n)).collect())
    }

    pub fn attribute(&mut self, id: Id, name: &str) -> Result<Vec<u8>> {
        let record = self.record(id)?;
        let value =
            read::read_attribute_value_if_present(&mut self.disk, record, AttrType::Data, Some(&to_disk(name)))?;
        value.ok_or_else(|| Error::not_found(format!("the attribute '{name}'")))
    }

    /// No more of it than there is room for: the length on a damaged disk may be anything.
    pub fn read_attribute(&mut self, id: Id, name: &str, to: &mut [u8]) -> Result<usize> {
        let (record, name) = (self.record(id)?, to_disk(name));
        let (kind, name) = (AttrType::Data, Some(&name[..]));
        let data = read::read_attribute_range(&mut self.disk, record, kind, name, 0, to.len())?;
        to[..data.len()].copy_from_slice(&data);
        Ok(data.len())
    }

    /// `None` takes the attribute away.
    pub fn set_attribute(&mut self, id: Id, name: &str, value: Option<&[u8]>) -> Result<()> {
        let (path, stream) = (self.path_of(id)?, to_disk(name));
        self.change(|d| match value {
            Some(value) => write::write_named_stream_io(d, &path, &stream, value),
            None => write::delete_named_stream_io(d, &path, &stream),
        })
    }

    /// Marks of Windows, `write::file_attr`: hidden, read only.
    pub fn set_marks(&mut self, id: Id, add: u32, remove: u32) -> Result<()> {
        let (path, change) = (self.path_of(id)?, FileAttributesChange { add, remove });
        self.change(|d| match id {
            // No folder has a name for it.
            ROOT => write::set_file_attributes_by_record_number_io(d, ROOT, change),
            _ => write::set_file_attributes_io(d, &path, change),
        })
    }

    pub fn set_label(&mut self, label: &str) -> Result<()> {
        self.change(|d| write::set_volume_label_io(d, label))
    }

    /// A symbolic link, as Windows makes one.
    pub fn link_to(&mut self, folder: Id, name: &str, target: &str) -> Result<Id> {
        let name = self.new_name(folder, name)?;
        let path = self.path(folder, &name)?;
        let parent = &path[..path.len() - name.len()];
        let target = target.split('/').map(to_disk).collect::<Vec<_>>().join("/");
        let record = self.change(|d| write::create_symlink_io(d, parent, &name, &target, true))?;
        self.known(record, folder, name)
    }

    /// Where a symbolic link leads, `None` for anything else.
    pub fn target(&mut self, id: Id) -> Result<Option<String>> {
        let path = self.path_of(id)?;
        let point = write::read_reparse_point_io(&mut self.disk, &path)?;
        let Some(d) = point.filter(|p| p.reparse_tag == reparse_tag::SYMLINK).map(|p| p.data) else {
            return Ok(None);
        };
        // The place and the length of the name to show, then, past 12 bytes, the names themselves.
        let number = |at: usize| d.get(at..at + 2).map(|b| usize::from(u16::from_le_bytes([b[0], b[1]])));
        let name = number(4)
            .zip(number(6))
            .and_then(|(at, len)| d.get(12 + at..12 + at + len));
        let name = name.ok_or_else(|| Error::io("a damaged symbolic link"))?;
        let units: Vec<u16> = name.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
        let name = String::from_utf16_lossy(&units);
        Ok(Some(name.split('\\').map(from_disk).collect::<Vec<_>>().join("/")))
    }
}
