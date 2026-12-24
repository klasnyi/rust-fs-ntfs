//! The unnamed `$DATA` of a file that lies in more pieces than its base record can list.
//!
//! It grows, shrinks and is written in place, and only the records that map the changed part are
//! touched: the file itself is never read or copied.
//!
//! The base record is written last and switches the file over. Until then the old file is whole:
//! a record the disk leads to is not changed, a new one takes its place.

use super::{free_space, reserve_attribute_id, starting_vcn, Found, ListedFile, Segment};
use crate::attr_io::{self, attr_off, AttrType};
use crate::block_io::BlockIo;
use crate::data_runs::DataRun;
use crate::error::{Error, Kind};
use crate::mft_io::BootParams;
use crate::record_build::build_nonresident_attribute;
use crate::write::{self, encode_extent};

/// A non-resident attribute's header, which an unnamed one's mapping pairs follow.
const HEADER: usize = 64;
/// How many bytes of mapping pairs the first extent keeps in the base record once the file has
/// more extents: the rest of that record is for the names and the list.
const FIRST_EXTENT: usize = 64;

/// The unnamed `$DATA` as it lies on the disk.
pub(crate) struct Pieces {
    pub(crate) runs: Vec<DataRun>,
    /// The record that keeps the sizes.
    pub(crate) sizes_in: u64,
    pub(crate) size: u64,
    pub(crate) initialized: u64,
}

/// Give the stream the size `size` makes of the old one, and return it as it is then. `None`, with
/// nothing written, for a stream this does not change in parts: a resident, compressed, encrypted
/// or sparse one.
pub(crate) fn resize_io<T: BlockIo + ?Sized>(
    io: &mut T,
    rec: u64,
    size: impl Fn(u64) -> u64,
) -> Result<Option<Pieces>, Error> {
    let mut file = ListedFile::open(io, rec)?;
    let Some(old) = file.pieces()? else {
        return Ok(None);
    };
    let size = size(old.size);
    if size == old.size {
        return Ok(Some(old));
    }
    let done = file.resize(io, &old, size).and_then(|freed| {
        // Before the caller is told which record keeps the sizes: it may get a new number.
        file.renew_changed(io)?;
        Ok((freed, file.pieces()?))
    });
    match done {
        Ok((freed, now)) => {
            file.commit(io)?;
            write::free_old_runs_io(io, "the unnamed $DATA", "cut short", freed)?;
            Ok(now)
        }
        Err(e) => Err(file.abandon(io, e)),
    }
}

/// Whether the disk itself holds the record in use, whatever waits in memory.
pub(super) fn in_use_on_disk<T: BlockIo + ?Sized>(
    io: &mut T,
    params: &BootParams,
    number: u64,
) -> Result<bool, Error> {
    let mut head = [0; 0x18];
    let at = crate::mft_io::mft_record_offset_io(io, params, number)?;
    io.read_on_disk(at, &mut head)?;
    Ok(head.starts_with(b"FILE") && head[0x16] & 1 == 1)
}

/// How many of `runs` one extent of `room` bytes of mapping pairs holds.
fn fit(runs: &[DataRun], room: usize) -> Result<usize, Error> {
    // A run takes at least two bytes.
    let (mut lo, mut hi) = (0, runs.len().min(room / 2));
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if encode_extent(&runs[..mid], runs[0].starting_vcn)?.len() <= room {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    Ok(lo)
}

/// An extent that maps `runs`; the sizes are only in the first one, and `like` has them.
fn extent(runs: &[DataRun], like: Option<&[u8]>) -> Result<Vec<u8>, Error> {
    let lowest = runs.first().map_or(0, |r| r.starting_vcn);
    let next = runs.last().map_or(0, |r| r.starting_vcn + r.length);
    let mapping = encode_extent(runs, lowest)?;
    let mut attr = build_nonresident_attribute(
        AttrType::Data as u32,
        None,
        0,
        0,
        0,
        0,
        next as i64 - 1,
        &mapping,
    )?;
    attr[attr_off::NONRES_FIRST_VCN..attr_off::NONRES_FIRST_VCN + 8]
        .copy_from_slice(&lowest.to_le_bytes());
    if let Some(like) = like.filter(|_| lowest == 0) {
        attr[attr_off::NONRES_ALLOCATED_LENGTH..HEADER]
            .copy_from_slice(&like[attr_off::NONRES_ALLOCATED_LENGTH..HEADER]);
    }
    Ok(attr)
}

/// Add `new` after `runs`, longer by one run where they touch.
pub(crate) fn join(runs: &[DataRun], new: &[(u64, u64)]) -> Vec<DataRun> {
    let mut all = runs.to_vec();
    for &(lcn, length) in new {
        let next = all.last().map_or(0, |r| r.starting_vcn + r.length);
        match all.last_mut() {
            Some(r) if r.lcn.map(|l| l + r.length) == Some(lcn) => r.length += length,
            _ => all.push(DataRun {
                starting_vcn: next,
                length,
                lcn: Some(lcn),
            }),
        }
    }
    all
}

impl ListedFile {
    fn pieces(&self) -> Result<Option<Pieces>, Error> {
        let extents = self.extents(AttrType::Data, "")?;
        let first = extents
            .first()
            .ok_or_else(|| Error::not_found("unnamed $DATA attribute not found"))?;
        let attr = self.attribute_bytes(first);
        let flags = u16::from_le_bytes([attr[attr_off::FLAGS], attr[attr_off::FLAGS + 1]]);
        if flags & attr_io::attr_flags::TRANSFORMED != 0 {
            return Ok(None);
        }
        let Some(runs) = write::reusable_runs(self, &extents)? else {
            return Ok(None);
        };
        let size = super::u64_at(attr, attr_off::NONRES_DATA_LENGTH);
        Ok(Some(Pieces {
            runs,
            sizes_in: self.segments[first.segment].number,
            size,
            initialized: super::u64_at(attr, attr_off::NONRES_INITIALIZED_LENGTH).min(size),
        }))
    }

    /// Returns the clusters to give back once the change is on the disk.
    fn resize<T: BlockIo + ?Sized>(
        &mut self,
        io: &mut T,
        old: &Pieces,
        size: u64,
    ) -> Result<Vec<(u64, u64)>, Error> {
        let cluster = self.params.cluster_size;
        let have: u64 = old.runs.iter().map(|r| r.length).sum();
        let want = size.div_ceil(cluster);
        let mut freed = Vec::new();
        let mut allocated = have;
        if size > old.size && want > have {
            let bitmap = crate::bitmap::locate_bitmap_io(io)?;
            let after = old.runs.last().and_then(|r| r.lcn.map(|l| l + r.length));
            let hint = after.unwrap_or(self.params.mft_lcn);
            let new = write::take_clusters_io(io, &bitmap, &self.params, want - have, hint)?;
            new.iter().for_each(|&(lcn, n)| self.adopt_clusters(lcn, n));
            self.lengthen(io, &new)?;
            allocated = want;
        } else if size < old.size && want < have {
            freed = write::split_runs_for_shrink(&old.runs, want.checked_sub(1)).1;
            self.shorten(want)?;
            allocated = want;
        }
        let first = self.extents(AttrType::Data, "")?.swap_remove(0);
        let segment = &mut self.segments[first.segment];
        for (field, value) in [
            (attr_off::NONRES_ALLOCATED_LENGTH, allocated * cluster),
            (attr_off::NONRES_DATA_LENGTH, size),
            (
                attr_off::NONRES_INITIALIZED_LENGTH,
                old.initialized.min(size),
            ),
        ] {
            let at = first.loc.attr_offset + field;
            segment.bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        segment.dirty = true;
        Ok(freed)
    }

    /// Map the clusters `new` after those the stream has.
    fn lengthen<T: BlockIo + ?Sized>(
        &mut self,
        io: &mut T,
        new: &[(u64, u64)],
    ) -> Result<(), Error> {
        let extents = self.extents(AttrType::Data, "")?;
        let last = &extents[extents.len() - 1];
        let old = self.extent_runs(last)?;
        let place = free_space(&self.segments[last.segment].bytes) + last.loc.attr_length - HEADER;
        let all = join(&old, new);
        let mut n = fit(&all, place)?;
        if n < all.len() && extents.len() == 1 && last.segment == 0 {
            // The base record needs room for the list now.
            n = n.min(fit(&all, FIRST_EXTENT)?);
        }
        if n == 0 {
            return Err(Error::no_space(
                "the file's record has no room for one more piece",
            ));
        }
        let (kept, mut rest) = all.split_at(n);
        if kept != old {
            let attr = extent(kept, Some(self.attribute_bytes(last)))?;
            self.put_extent(last, attr)?;
        }
        if rest.is_empty() {
            return Ok(());
        }
        let id = match extents.len() {
            1 => {
                if self.list == super::List::Absent {
                    self.convert(io)?;
                }
                self.split_instance(AttrType::Data, "")?
            }
            _ => extents[0].loc.attribute_id,
        };
        let room = self.max_attribute_len() - HEADER;
        while !rest.is_empty() {
            let n = fit(rest, room)?.max(1);
            let target = self.new_extension(io)?;
            reserve_attribute_id(&mut self.segments[target].bytes, id)?;
            self.insert(target, &mut extent(&rest[..n], None)?, id, true)?;
            rest = &rest[n..];
        }
        Ok(())
    }

    /// Leave the first `want` clusters of the stream.
    fn shorten(&mut self, want: u64) -> Result<(), Error> {
        loop {
            let mut extents = self.extents(AttrType::Data, "")?;
            let last = extents.pop().ok_or(Error::io("a stream without extents"))?;
            let runs = self.extent_runs(&last)?;
            if runs
                .last()
                .is_none_or(|r| r.starting_vcn + r.length <= want)
            {
                return Ok(());
            }
            if !extents.is_empty() && runs[0].starting_vcn >= want {
                self.drop_attribute(&last)?;
                continue;
            }
            let (kept, _) = write::split_runs_for_shrink(&runs, want.checked_sub(1));
            let attr = extent(&kept, Some(self.attribute_bytes(&last)))?;
            return self.put_extent(&last, attr);
        }
    }

    fn extent_runs(&self, found: &Found) -> Result<Vec<DataRun>, Error> {
        let first = starting_vcn(&self.segments[found.segment].bytes, &found.loc);
        let mut next = first;
        let runs = self.runs(found)?.into_iter().map(|(lcn, length)| {
            next += length;
            DataRun {
                starting_vcn: next - length,
                length,
                lcn: Some(lcn),
            }
        });
        Ok(runs.collect())
    }

    /// Put `attr` in place of the extent `found`; its record has the room.
    fn put_extent(&mut self, found: &Found, mut attr: Vec<u8>) -> Result<(), Error> {
        super::set_attribute_id(&mut attr, found.loc.attribute_id);
        let segment = &mut self.segments[found.segment];
        segment.dirty = true;
        crate::attr_resize::replace_attribute(&mut segment.bytes, found.loc.attr_offset, &attr)
    }

    fn drop_attribute(&mut self, found: &Found) -> Result<(), Error> {
        let segment = &mut self.segments[found.segment];
        write::remove_listed_attribute_at(
            &mut segment.bytes,
            found.loc.attr_offset,
            found.loc.attr_length,
        )?;
        segment.dirty = true;
        let number = segment.number;
        self.entries.retain(|e| {
            (e.record_number(), e.type_code, e.attribute_id)
                != (number, found.loc.type_code, found.loc.attribute_id)
        });
        Ok(())
    }

    /// Gives a new place to every changed record that the disk leads to, so that the old file is
    /// whole until the base record is written. `true` when the list has to be settled again.
    ///
    /// On a disk with no room for one more record it is changed where it is.
    pub(super) fn renew_changed<T: BlockIo + ?Sized>(&mut self, io: &mut T) -> Result<bool, Error> {
        let mut renewed = false;
        for old in 1..self.segments.len() {
            let Segment {
                number,
                fresh,
                dirty,
                ..
            } = self.segments[old];
            if fresh
                || !dirty
                || self.segments[old].is_empty()
                || !in_use_on_disk(io, &self.params, number)?
            {
                continue;
            }
            let new = match self.new_extension(io) {
                Err(e) if matches!(e.kind(), Kind::NoSpace | Kind::Refused) => return Ok(renewed),
                new => new?,
            };
            let reference = self.segments[new].reference();
            let first = |record: &[u8]| attr_io::iter_attributes(record).next();
            while let Some(loc) = first(&self.segments[old].bytes) {
                let from = &mut self.segments[old].bytes;
                let attr = from[loc.attr_offset..loc.attr_offset + loc.attr_length].to_vec();
                write::remove_listed_attribute_at(from, loc.attr_offset, loc.attr_length)?;
                let to = &mut self.segments[new].bytes;
                crate::attr_resize::insert_attribute_listed_typed(to, &attr, self.upcase.as_ref())
                    .map_err(Error::from)?;
                reserve_attribute_id(to, loc.attribute_id)?;
            }
            for e in self
                .entries
                .iter_mut()
                .filter(|e| e.record_number() == number)
            {
                e.reference = reference;
            }
            renewed = true;
        }
        Ok(renewed)
    }
}
