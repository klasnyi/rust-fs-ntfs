//! The list of a folder after names have gone from it. macOS does not open a folder with an empty
//! block in its list and shows none of the files that are still there (seen 26.12.2026); chkdsk
//! calls such a list an error. The engine leaves an empty block where a longer name has no room
//! further up, or refuses the change. Here the part of the list around that place is made anew, in
//! the blocks it has.

use crate::disk::{Disk, Raw};
use crate::folder::{knows, RECORD};
use crate::volume::{Id, Result, Volume};
use fs_ntfs::attr_io::{self, AttrLocation, AttrType};
use fs_ntfs::block_io::BlockIo;
use fs_ntfs::data_runs::{self, DataRun};
use fs_ntfs::error::{Error, Kind};
use fs_ntfs::idx_block::{self, IndexAllocation};
use fs_ntfs::{attr_resize, bitmap, index_io, mft_io, read};

mod arrange;
mod whole;
use arrange::{arrange, entries, file_of, name_of, number, size_of, write_node, Entry, Node, HEAD};
use whole::{all_from, Kinds};

fn runs_of(r: &[u8], a: &AttrLocation) -> Result<Vec<DataRun>> {
    match a.non_resident_mapping_pairs_offset {
        Some(at) => data_runs::decode_runs(&r[a.attr_offset + usize::from(at)..a.attr_offset + a.attr_length]),
        None => Ok(Vec::new()),
    }
}

/// Where the root of the list and its value are in the record.
fn place(r: &[u8]) -> Result<(usize, usize)> {
    let root = part(r, AttrType::IndexRoot)?;
    let start = attr_io::resident_value_start(&root).ok_or_else(|| Error::io("the list of a folder"))?;
    Ok((root.attr_offset, start))
}

fn r_length(r: &[u8]) -> Result<usize> {
    Ok(part(r, AttrType::IndexRoot)?.resident_value_length.unwrap_or(0) as usize)
}

fn part(r: &[u8], kind: AttrType) -> Result<AttrLocation> {
    attr_io::find_attribute(r, kind, Some("$I30")).ok_or_else(|| Error::io("a part of the list is in another record"))
}

/// The record that has this part of the list: that of the folder or, with too much in it, another one.
pub(crate) fn home<R: Raw>(d: &mut Disk<R>, folder: u64, kind: AttrType) -> Result<u64> {
    let (_, r) = mft_io::read_mft_record_io(d, folder)?;
    let away = attr_io::find_attribute(&r, AttrType::AttributeList, None).is_some();
    if !away || attr_io::find_attribute(&r, kind, Some("$I30")).is_some() {
        return Ok(folder);
    }
    let all = read::read_attribute_value(d, folder, AttrType::AttributeList, None)?;
    let all = read::parse_attribute_list(&all)?;
    let there = all
        .iter()
        .find(|e| e.type_code == kind as u32 && e.name.as_deref() == Some("$I30"));
    Ok(there.map_or(folder, |e| e.record_number))
}

/// The list of a folder that has blocks.
struct List {
    folder: u64,
    /// The record that has the root of the list.
    root: u64,
    blocks: IndexAllocation,
}

/// The way from the root down to a place: nodes, `None` for the root, and which name or which
/// block below it is, in each of them.
type Way = Vec<(Option<u64>, usize)>;

impl List {
    fn open<R: Raw>(d: &mut Disk<R>, folder: u64) -> Result<Option<Self>> {
        let root = home(d, folder, AttrType::IndexRoot)?;
        let (_, r) = mft_io::read_mft_record_io(d, root)?;
        if index_io::index_root_flags(&r).unwrap_or(0) & index_io::IH_FLAG_HAS_SUBNODES == 0 {
            return Ok(None);
        }
        let blocks = idx_block::load_for_directory_io(d, folder)?;
        Ok(Some(List { folder, root, blocks }))
    }

    /// A node, and how many bytes of names may be in it with blocks below.
    fn node<R: Raw>(&self, d: &mut Disk<R>, at: Option<u64>) -> Result<(Node, usize)> {
        let Some(vcn) = at else {
            let (_, r) = mft_io::read_mft_record_io(d, self.root)?;
            let (_, start) = place(&r)?;
            let spare = number(&r, 0x1C, 4)?.saturating_sub(number(&r, 0x18, 4)?) as usize;
            let room = (spare + r_length(&r)?).saturating_sub(16 + 16 + 24 + 8);
            return Ok((entries(&r, start + 16)?, room));
        };
        let b = idx_block::read_indx_block_io(d, &self.blocks, vcn)?;
        let room = b.len().saturating_sub(HEAD + number(&b, HEAD, 4)? as usize + 24);
        Ok((entries(&b, HEAD)?, room))
    }

    fn put<R: Raw>(&self, d: &mut Disk<R>, at: Option<u64>, (names, last): &Node) -> Result<()> {
        if let Some(vcn) = at {
            return idx_block::update_indx_block_io(d, &self.blocks, vcn, |b| {
                write_node(b, HEAD, names, *last);
                Ok(())
            });
        }
        mft_io::update_mft_record_io(d, self.root, |r| {
            let (root, start) = place(r)?;
            // What the blocks are like stays; then the head and the names.
            let size = size_of(names) + 24;
            let mut value = vec![0; 32 + size];
            value[..16].copy_from_slice(&r[start..start + 16]);
            value[16] = 16;
            value[24..28].copy_from_slice(&(16 + size as u32).to_le_bytes());
            write_node(&mut value, 16, names, *last);
            attr_resize::set_resident_value(r, root, &value)
        })
    }

    /// The way to the first node for which `what` tells a place in it; every block passed on the way.
    fn find<R: Raw>(
        &self,
        d: &mut Disk<R>,
        way: &mut Way,
        passed: &mut Vec<u64>,
        what: &impl Fn(&Node, bool) -> Option<usize>,
    ) -> Result<bool> {
        let at = way.last().and_then(|(at, _)| *at);
        let (node, _) = self.node(d, at)?;
        if let Some(i) = what(&node, at.is_none()) {
            way.last_mut().expect("begins with the root").1 = i;
            return Ok(true);
        }
        let below: Vec<u64> = node.0.iter().map(|e| e.1).chain([node.1]).flatten().collect();
        for (i, vcn) in below.into_iter().enumerate() {
            if way.len() > 30 {
                return Err(Error::io("a damaged list of a folder: it goes on for ever"));
            }
            if passed.contains(&vcn) {
                return Err(Error::io("a damaged list of a folder: it goes round"));
            }
            passed.push(vcn);
            way.last_mut().expect("begins with the root").1 = i;
            way.push((Some(vcn), 0));
            if self.find(d, way, passed, what)? {
                return Ok(true);
            }
            way.pop();
        }
        Ok(false)
    }

    /// The nodes `from..=to` below the node `at` are made anew in their blocks, with the names
    /// between them; no name of the files `away` goes up. What lies below them goes with the names.
    /// `false`: it does not go here.
    fn remake<R: Raw>(&self, d: &mut Disk<R>, at: Option<u64>, [from, to]: [usize; 2], away: &[u64]) -> Result<bool> {
        let ((mut above, mut end), room_above) = self.node(d, at)?;
        let (mut names, mut last, mut blocks) = (Vec::new(), None, Vec::new());
        // Another system may begin the entries further on.
        let mut room = usize::MAX;
        for i in from..=to {
            let vcn = above.get(i).map_or(end, |e| e.1);
            let vcn = vcn.ok_or_else(|| Error::io("a damaged list of a folder"))?;
            let ((here, below), here_room) = self.node(d, Some(vcn))?;
            if i > from && below.is_some() != last.is_some() {
                // Nodes of two levels side by side; the engine does not mix them either.
                return Ok(false);
            }
            (last, room) = (below, room.min(here_room));
            blocks.push(vcn);
            names.extend(here);
            if i < to {
                names.push(Entry(above[i].0.clone(), below));
            }
        }
        // The blocks are written over where they are: without the journal a cut would lose names.
        let sectors = (self.blocks.block_size as usize / d.sector()).max(1);
        if !d.journal_takes((blocks.len() + 1) * sectors + 16) {
            return Ok(false);
        }
        if names.is_empty() {
            // A node without names has one block below: that takes its place, if nothing else is there.
            if at.is_none() && above.is_empty() && last.is_some() {
                self.put(d, None, &(Vec::new(), last))?;
                self.release(d, &blocks)?;
                return Ok(true);
            }
            return Ok(false);
        }
        let others = size_of(&above[..from]) + size_of(&above[to.min(above.len())..]);
        let Some(room_above) = room_above.checked_sub(others) else {
            return Ok(false);
        };
        // Room is left for names to come, unless there are too few blocks for that.
        let plans = [(room / 4 * 3, 30), (room, 30), (room, 60), (room, 100), (room, 0)];
        let made = plans.into_iter().find_map(|plan| {
            let made = arrange(names.clone(), last, plan, away, room_above);
            made.filter(|(nodes, _)| nodes.len() <= blocks.len())
        });
        let Some((nodes, (mut between, last))) = made else {
            return Ok(false);
        };
        for (node, vcn) in nodes.iter().zip(&blocks) {
            self.put(d, Some(*vcn), node)?;
        }
        let real = |i: Option<u64>| i.map(|i| blocks[i as usize]);
        between.iter_mut().for_each(|e| e.1 = real(e.1));
        match above.get_mut(to) {
            Some(e) => e.1 = real(last),
            None => end = real(last),
        }
        above.splice(from..to, between);
        self.put(d, at, &(above, end))?;
        self.release(d, &blocks[nodes.len()..])?;
        Ok(true)
    }

    /// These blocks of the list are free for new names.
    fn release<R: Raw>(&self, d: &mut Disk<R>, left: &[u64]) -> Result<()> {
        self.mark(d, left, |byte, bit| byte & !bit)
    }

    /// The bits of these blocks in the map of the list.
    fn mark<R: Raw>(&self, d: &mut Disk<R>, blocks: &[u64], change: fn(u8, u8) -> u8) -> Result<()> {
        let (cluster, block) = (self.blocks.params.cluster_size, self.blocks.block_size);
        let unit = if cluster > block { 512 } else { cluster };
        let at = home(d, self.folder, AttrType::Bitmap)?;
        let (_, r) = mft_io::read_mft_record_io(d, at)?;
        let map = part(&r, AttrType::Bitmap)?;
        let runs = runs_of(&r, &map)?;
        for bit in blocks.iter().map(|vcn| vcn * unit / block) {
            let own = 1 << (bit % 8);
            if let Some(start) = attr_io::resident_value_start(&map) {
                mft_io::update_mft_record_io(d, at, |r| {
                    let byte = &mut r[start + (bit / 8) as usize];
                    *byte = change(*byte, own);
                    Ok(())
                })?;
                continue;
            }
            let mut skip = bit / 8;
            for run in &runs {
                if skip < run.length * cluster {
                    let there = run.lcn.ok_or_else(|| Error::io("a hole in the map of a list"))? * cluster + skip;
                    let mut byte = [0];
                    d.read_exact_at(there, &mut byte)?;
                    d.write_all_at(there, &[change(byte[0], own)])?;
                    break;
                }
                skip -= run.length * cluster;
            }
        }
        Ok(())
    }

    /// The part of the list around a place is made anew: a few blocks beside it or, if their names
    /// do not lie well, more of them.
    fn mend<R: Raw>(&self, d: &mut Disk<R>, (at, i): (Option<u64>, usize), away: &[u64]) -> Result<bool> {
        let blocks = self.node(d, at)?.0 .0.len();
        let mut before = [usize::MAX; 2];
        for wide in [1, 2, 4, 8, 16, 32] {
            let part = [i.saturating_sub(wide), (i + wide).min(blocks)];
            if part != before && self.remake(d, at, part, away)? {
                return Ok(true);
            }
            before = part;
        }
        match at {
            None => match self.deepen(d)? {
                Some(vcn) => self.mend(d, (Some(vcn), i), away),
                None => Ok(false),
            },
            Some(_) => Ok(false),
        }
    }

    /// The root has room for few names, and none of those around may be short enough: what is in it goes into a free block of
    /// the list, and the root leads there. The block, or `None`: there is none.
    /// shortcut: the list does not grow for that, which matters only if names go from a list without a free block.
    fn deepen<R: Raw>(&self, d: &mut Disk<R>) -> Result<Option<u64>> {
        let (cluster, block) = (self.blocks.params.cluster_size, self.blocks.block_size);
        let unit = if cluster > block { 512 } else { cluster };
        let taken = idx_block::load_for_directory_io(d, self.folder)?.allocated_block_vcns();
        let last = taken.last().copied().unwrap_or(0);
        let mut free = (0..last * unit / block)
            .map(|n| n * block / unit)
            .filter(|vcn| !taken.contains(vcn));
        let (root, _) = self.node(d, None)?;
        let sectors = (block as usize / d.sector()).max(1);
        // Such a block has had names before, so its head is in order; another one is left alone.
        let Some(vcn) = free.find(|vcn| self.node(d, Some(*vcn)).is_ok_and(|(_, room)| size_of(&root.0) <= room))
        else {
            return Ok(None);
        };
        if root.0.is_empty() || !d.journal_takes(2 * sectors + 16) {
            return Ok(None);
        }
        self.put(d, Some(vcn), &root)?;
        self.put(d, None, &(Vec::new(), Some(vcn)))?;
        self.mark(d, &[vcn], |byte, bit| byte | bit)?;
        Ok(Some(vcn))
    }
}

impl<R: Raw> Volume<R> {
    /// Before names change in a folder for the first time. Where two ways lead to one block of its list, the engine gives that
    /// block back while the other way still leads there, and the folder does not open any more.
    pub(crate) fn see_whole(&mut self, folder: Id) -> Result<()> {
        if self.whole.contains(&folder) {
            return Ok(());
        }
        let d = &mut self.disk;
        match List::open(d, folder & RECORD)? {
            Some(list) => {
                list.check(d)?;
                list.nothing_hidden(d)?;
            }
            None => {
                let at = home(d, folder & RECORD, AttrType::IndexRoot)?;
                let (boot, r) = mft_io::read_mft_record_io(d, at)?;
                if let Ok((_, start)) = place(&r) {
                    // What is listed, names in their order, and how long the blocks will be when it grows.
                    let head = [0x30, 1, boot.index_block_size]
                        .map(|n| n as u32)
                        .map(u32::to_le_bytes)
                        .concat();
                    if r.get(start..start + 12) != Some(&head[..]) {
                        return Err(Error::io("the list of the folder is damaged"));
                    }
                    let node = entries(&r, start + 16)?;
                    all_from(folder & RECORD, &node)?;
                    let mut kinds = Kinds::default();
                    kinds.add(&node);
                    kinds.check()?;
                }
            }
        }
        self.note_whole(folder);
        Ok(())
    }

    /// A change of names in these folders. A list may have no room just where the engine needs it:
    /// then the change is made once more after a part of the list has been made anew.
    pub(crate) fn change_in(
        &mut self,
        folders: &[Id],
        away: &[Id],
        op: impl Fn(&mut Disk<R>) -> Result<()>,
    ) -> Result<()> {
        folders.iter().try_for_each(|folder| self.see_whole(*folder))?;
        match self.change(&op) {
            Err(e) if matches!(e.kind(), Kind::NoSpace | Kind::Io) && !self.broken => {
                let away: Vec<u64> = away.iter().map(|id| id & RECORD).collect();
                let again = self.change(|d| {
                    folders.iter().try_for_each(|folder| lower(d, *folder, &away))?;
                    op(d)
                });
                // The first error tells more, unless the disk itself has failed now.
                again.map_err(|now| if self.broken { now } else { e })
            }
            done => done,
        }
    }
}

/// After names have gone from the folder: no block of its list stays empty.
pub fn settle<R: Raw>(d: &mut Disk<R>, folder: Id) -> Result<()> {
    // The head of a block and its first entry are in its first sector. A long list is not read for every name.
    let is_empty = |b: &[u8]| b.starts_with(b"INDX") && entries(b, HEAD).is_ok_and(|e| e.0.is_empty());
    if !d.has_changed(is_empty) {
        return Ok(());
    }
    let folder = folder & RECORD;
    // A node that gets the last name of the one above leaves that one without names.
    let mut mended = 0;
    loop {
        let Some(list) = List::open(d, folder)? else {
            return Ok(());
        };
        let (mut way, mut passed) = (vec![(None, 0)], Vec::new());
        if !list.find(d, &mut way, &mut passed, &|node, root| {
            (!root && node.0.is_empty()).then_some(0)
        })? {
            // What has been made is read as strictly as what was there.
            return if mended > 0 { list.check(d) } else { Ok(()) };
        }
        list.check(d)?;
        // Every time there is a block less without names.
        mended += 1;
        if mended > list.blocks.allocated_block_vcns().len() + 30 {
            return Err(Error::io("a list of a folder that cannot be mended"));
        }
        if !list.mend(d, way[way.len() - 2], &[])? {
            return list.empty(d);
        }
    }
}

/// The files `away` are about to go, and the engine has no room for that: their names go down to
/// the bottom of the list, where any other may take their place.
fn lower<R: Raw>(d: &mut Disk<R>, folder: Id, away: &[u64]) -> Result<()> {
    let Some(list) = List::open(d, folder & RECORD)? else {
        return Ok(());
    };
    list.check(d)?;
    for _ in 0..30 {
        let mut way = vec![(None, 0)];
        let above = |node: &Node, _| node.0.iter().position(|e| e.1.is_some() && away.contains(&file_of(e)));
        if !list.find(d, &mut way, &mut Vec::new(), &above)? {
            return Ok(());
        }
        if !list.mend(d, way[way.len() - 1], away)? {
            break;
        }
    }
    Err(Error::no_space("the list of the folder has no room"))
}

impl List {
    /// Nothing is left: the folder gets the shape of a new one, and its blocks are free.
    fn empty<R: Raw>(&self, d: &mut Disk<R>) -> Result<()> {
        // Nothing but one block without names below the root, or there is no room and it all is undone.
        let ((above, end), _) = self.node(d, None)?;
        let left = end
            .filter(|_| above.is_empty())
            .map(|vcn| self.node(d, Some(vcn)))
            .transpose()?;
        if left.is_none_or(|(node, _)| !node.0.is_empty() || node.1.is_some()) {
            return Err(Error::no_space("the list of the folder has no room"));
        }
        // A cut may leave a block nothing leads to, with old copies of names. But a file that knows its name
        // here is hidden by some damage, and chkdsk may still bring it back.
        for vcn in self.blocks.allocated_block_vcns() {
            for e in self.node(d, Some(vcn))?.0 .0 {
                let (record, uses) = (file_of(&e), number(&e.0, 6, 2)? as u16);
                if knows(d, record, uses, self.folder, &name_of(&e))? {
                    return Err(Error::io("the list of the folder is damaged"));
                }
            }
        }
        let folder = self.folder;
        let (_, r) = mft_io::read_mft_record_io(d, folder)?;
        if attr_io::find_attribute(&r, AttrType::AttributeList, None).is_some() {
            // The engine itself does this for a folder in several records.
            return Ok(());
        }
        let mut used = self.blocks.runs.clone();
        mft_io::update_mft_record_io(d, folder, |r| {
            let map = part(r, AttrType::Bitmap)?;
            used.extend(runs_of(r, &map)?);
            part(r, AttrType::IndexAllocation)?;
            for kind in [AttrType::IndexAllocation, AttrType::Bitmap] {
                let a = part(r, kind)?;
                let end = number(r, 0x18, 4)? as usize;
                r.copy_within(a.attr_offset + a.attr_length..end, a.attr_offset);
                r[end - a.attr_length..end].fill(0);
                r[0x18..0x1C].copy_from_slice(&((end - a.attr_length) as u32).to_le_bytes());
            }
            let (root, start) = place(r)?;
            let mut value = [0; 48];
            value[..16].copy_from_slice(&r[start..start + 16]);
            (value[16], value[24]) = (16, 32);
            write_node(&mut value, 16, &[], None);
            attr_resize::set_resident_value(r, root, &value)
        })?;
        let map = bitmap::locate_bitmap_io(d)?;
        for (start, blocks) in used.iter().filter_map(|r| r.lcn.map(|start| (start, r.length))) {
            bitmap::free_io(d, &map, start, blocks)?;
        }
        Ok(())
    }
}
