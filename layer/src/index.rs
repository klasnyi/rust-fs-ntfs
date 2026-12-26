//! The list of a folder after names have gone from it. macOS does not open a folder with an empty
//! block in its list and shows none of the files that are still there (seen 26.12.2026); chkdsk
//! calls such a list an error. The engine leaves an empty block where a longer name has no room
//! further up, or refuses the change. Here the list is made anew, in the blocks it has.

use crate::disk::{Disk, Raw};
use crate::folder::RECORD;
use crate::volume::{Id, Result, Volume};
use fs_ntfs::attr_io::{self, AttrLocation, AttrType};
use fs_ntfs::block_io::BlockIo;
use fs_ntfs::data_runs::{self, DataRun};
use fs_ntfs::error::{Error, Kind};
use fs_ntfs::idx_block::{self, IndexAllocation};
use fs_ntfs::{attr_resize, bitmap, index_io, mft_io, read};

/// The head of a list, in a block at this place and in the record of the folder 16 bytes from its
/// start: where the first entry is, counted from here; where the entries end; how much room there
/// is; 1 if blocks lie below.
const HEAD: usize = 0x18;
/// Marks of an entry: its last 8 bytes tell the block with the names before it; no name, the end.
const BELOW: u16 = 1;
const LAST: u16 = 2;

/// A name as the list keeps it, without the block below, and that block.
struct Entry(Vec<u8>, Option<u64>);

fn number(b: &[u8], at: usize, n: usize) -> Result<u64> {
    let bytes = b
        .get(at..at + n)
        .ok_or_else(|| Error::io("a damaged list of a folder"))?;
    Ok(bytes.iter().rev().fold(0, |all, b| all << 8 | u64::from(*b)))
}

/// The entries of one node, whose head is at `head`, and the block below the end of it.
fn entries(node: &[u8], head: usize) -> Result<(Vec<Entry>, Option<u64>)> {
    let (mut all, mut at) = (Vec::new(), head + number(node, head, 4)? as usize);
    loop {
        let (length, marks) = (number(node, at + 8, 2)? as usize, number(node, at + 12, 2)? as u16);
        let below = marks & BELOW != 0;
        if length < 16 + 8 * below as usize || node.len() < at + length {
            return Err(Error::io("a damaged list of a folder"));
        }
        let own = at + length - 8 * below as usize;
        let child = if below { Some(number(node, own, 8)?) } else { None };
        if marks & LAST != 0 {
            return Ok((all, child));
        }
        let mut bytes = node[at..own].to_vec();
        bytes[8..10].copy_from_slice(&((own - at) as u16).to_le_bytes());
        bytes[12..14].copy_from_slice(&(marks & !BELOW).to_le_bytes());
        all.push(Entry(bytes, child));
        at += length;
    }
}

/// All names below a node in their order, and the blocks they lie in.
fn collect<R: Raw>(
    d: &mut Disk<R>,
    list: &IndexAllocation,
    node: (Vec<Entry>, Option<u64>),
    names: &mut Vec<Entry>,
    blocks: &mut Vec<u64>,
) -> Result<()> {
    let (entries_here, last) = node;
    let ends = entries_here.into_iter().map(|Entry(name, child)| (child, Some(name)));
    for (child, name) in ends.chain([(last, None)]) {
        if let Some(vcn) = child {
            if blocks.contains(&vcn) {
                return Err(Error::io("a damaged list of a folder: it goes round"));
            }
            blocks.push(vcn);
            let block = idx_block::read_indx_block_io(d, list, vcn)?;
            collect(d, list, entries(&block, HEAD)?, names, blocks)?;
        }
        names.extend(name.map(|n| Entry(n, None)));
    }
    Ok(())
}

/// How the new list is made: bytes for names in a block, the part of a block where the name to go
/// up is looked for, and bytes for such names in the root.
#[derive(Clone, Copy)]
struct Plan {
    room: usize,
    choice: usize,
    root: usize,
}

/// One level of the new list: how many names each node has; the name after it goes one level up.
/// That is the shortest one around, for little fits there, and never `away`: it is about to go.
fn split(level: &[Entry], plan: Plan, away: &[u8]) -> Vec<usize> {
    let (mut nodes, mut from) = (Vec::new(), 0);
    loop {
        let mut taken = 0;
        let fits = level[from..].iter().take_while(|e| {
            taken += e.0.len() + 8;
            taken <= plan.room
        });
        let fits = fits.count();
        if from + fits == level.len() {
            nodes.push(fits);
            return nodes;
        }
        // At least one name in this node, and one after the name that goes up.
        let most = fits.min(level.len() - from - 2).max(1);
        let least = (most - most * plan.choice / 100).max(1);
        let good = (least..=most).rev().filter(|n| name_of(&level[from + n].0) != away);
        let up = good.min_by_key(|n| level[from + n].0.len()).unwrap_or(most);
        nodes.push(up);
        from += up + 1;
    }
}

fn name_of(entry: &[u8]) -> &[u8] {
    let letters = entry.get(0x50).map_or(0, |n| usize::from(*n) * 2);
    entry.get(0x52..0x52 + letters).unwrap_or_default()
}

/// The new list from the bottom up: the names of every node and what is below its end, by the place
/// of the node among them; then those of the root.
type Node = (Vec<Entry>, Option<usize>);
fn arrange(names: &[Entry], plan: Plan, away: &[u8]) -> (Vec<Node>, Node) {
    let mut done: Vec<Node> = Vec::new();
    let (mut level, mut last) = (names.iter().map(|e| Entry(e.0.clone(), None)).collect::<Vec<_>>(), None);
    loop {
        let size: usize = level.iter().map(|e| e.0.len() + 8).sum();
        if !done.is_empty() && size <= plan.root {
            return (done, (level, last));
        }
        let mut above = Vec::new();
        let nodes = split(&level, plan, away);
        let mut rest = level.into_iter();
        for (i, count) in nodes.iter().enumerate() {
            let node: Vec<Entry> = rest.by_ref().take(*count).collect();
            let up = if i + 1 < nodes.len() { rest.next() } else { None };
            // The names before the one that goes up were below it.
            done.push((node, up.as_ref().map_or(last, |e| e.1.map(|n| n as usize))));
            above.extend(up.map(|e| Entry(e.0, Some(done.len() as u64 - 1))));
        }
        (level, last) = (above, Some(done.len() - 1));
    }
}

fn write_node(node: &mut [u8], head: usize, names: &[Entry], last: Option<u64>) {
    let mut at = head + u32::from_le_bytes(node[head..head + 4].try_into().expect("4 bytes")) as usize;
    node[at..].fill(0);
    let end = Entry([&[0; 8][..], &[16, 0, 0, 0, LAST as u8, 0, 0, 0]].concat(), last);
    for Entry(bytes, child) in names.iter().chain([&end]) {
        let length = bytes.len() + 8 * child.is_some() as usize;
        node[at..at + bytes.len()].copy_from_slice(bytes);
        node[at + 8..at + 10].copy_from_slice(&(length as u16).to_le_bytes());
        node[at + 12] |= child.is_some() as u8 * BELOW as u8;
        if let Some(vcn) = child {
            node[at + length - 8..at + length].copy_from_slice(&vcn.to_le_bytes());
        }
        at += length;
    }
    node[head + 4..head + 8].copy_from_slice(&((at - head) as u32).to_le_bytes());
    node[head + 12] = last.is_some() as u8;
}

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

impl<R: Raw> Volume<R> {
    /// A change of names in these folders. A list may have no room just where the engine needs it:
    /// then the change is made once more after the lists have been made anew.
    pub(crate) fn change_in(
        &mut self,
        folders: &[Id],
        away: &str,
        op: impl Fn(&mut Disk<R>) -> Result<()>,
    ) -> Result<()> {
        match self.change(&op) {
            Err(e) if matches!(e.kind(), Kind::NoSpace | Kind::Io) && !self.broken => {
                let away: Vec<u8> = away.encode_utf16().flat_map(u16::to_le_bytes).collect();
                let again = self.change(|d| {
                    folders.iter().try_for_each(|folder| rebuild(d, *folder, &away))?;
                    op(d)
                });
                again.map_err(|_| e)
            }
            done => done,
        }
    }
}

/// The record that has this part of the list: that of the folder or, with too much in it, another one.
fn home<R: Raw>(d: &mut Disk<R>, folder: u64, kind: AttrType) -> Result<u64> {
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

/// After names have gone from the folder: no block of its list stays empty.
pub fn settle<R: Raw>(d: &mut Disk<R>, folder: Id) -> Result<()> {
    let folder = folder & RECORD;
    let root = home(d, folder, AttrType::IndexRoot)?;
    let (_, r) = mft_io::read_mft_record_io(d, root)?;
    if index_io::index_root_flags(&r).unwrap_or(0) & index_io::IH_FLAG_HAS_SUBNODES == 0 {
        return Ok(());
    }
    let list = idx_block::load_for_directory_io(d, folder)?;
    for vcn in list.tree_block_vcns(d)? {
        let block = idx_block::read_indx_block_io(d, &list, vcn)?;
        if entries(&block, HEAD)?.0.is_empty() {
            return rebuild(d, folder, &[]);
        }
    }
    Ok(())
}

/// The same names in blocks filled anew; those not needed any more are free.
fn rebuild<R: Raw>(d: &mut Disk<R>, folder: Id, away: &[u8]) -> Result<()> {
    let folder = folder & RECORD;
    let root = home(d, folder, AttrType::IndexRoot)?;
    let (_, r) = mft_io::read_mft_record_io(d, root)?;
    if index_io::index_root_flags(&r).unwrap_or(0) & index_io::IH_FLAG_HAS_SUBNODES == 0 {
        return Ok(());
    }
    let list = idx_block::load_for_directory_io(d, folder)?;
    let (mut names, mut blocks) = (Vec::new(), Vec::new());
    let (_, start) = place(&r)?;
    collect(d, &list, entries(&r, start + 16)?, &mut names, &mut blocks)?;
    blocks.sort_unstable();
    if names.is_empty() {
        // Names in a block nothing leads to are of a damaged folder: they stay for chkdsk.
        let hidden = list.allocated_block_vcns().len() > blocks.len();
        return if hidden { Ok(()) } else { empty(d, folder, &list) };
    }

    let first = idx_block::read_indx_block_io(d, &list, blocks[0])?;
    let room = first.len() - HEAD - number(&first, HEAD, 4)? as usize - 24;
    let root_room = (number(&r, 0x1C, 4)? - number(&r, 0x18, 4)?) as usize + r_length(&r)?;
    let root_room = root_room.saturating_sub(16 + 16 + 24 + 8);
    // Room is left for names to come, and the root only leads to the top block, unless there are
    // too few blocks for that.
    let plans = [
        (room / 4 * 3, 30, 0),
        (room, 30, 0),
        (room, 30, root_room),
        (room, 60, root_room),
        (room, 0, root_room),
    ];
    let made = plans.into_iter().find_map(|(room, choice, root)| {
        let made = arrange(&names, Plan { room, choice, root }, away);
        (made.0.len() <= blocks.len()).then_some(made)
    });
    let (nodes, root_node) =
        made.ok_or_else(|| Error::no_space("the list of the folder does not fit in its blocks"))?;
    let vcn = |i: usize| blocks[i];
    let place_below = |e: &Entry| Entry(e.0.clone(), e.1.map(|i| vcn(i as usize)));
    for (i, (names, last)) in nodes.iter().enumerate() {
        let names: Vec<Entry> = names.iter().map(place_below).collect();
        idx_block::update_indx_block_io(d, &list, vcn(i), |b| {
            write_node(b, HEAD, &names, last.map(vcn));
            Ok(())
        })?;
    }

    let left = &blocks[nodes.len()..];
    let unit = if list.params.cluster_size > list.block_size {
        512
    } else {
        list.params.cluster_size
    };
    let bits = left.iter().map(|vcn| vcn * unit / list.block_size);
    let map_home = home(d, folder, AttrType::Bitmap)?;
    let (_, map_record) = mft_io::read_mft_record_io(d, map_home)?;
    let map = part(&map_record, AttrType::Bitmap)?;
    let map_runs = runs_of(&map_record, &map)?;
    let mut inside = Vec::new();
    for bit in bits {
        if map.is_resident {
            inside.push(bit);
            continue;
        }
        let (mut at, cluster) = (bit / 8, list.params.cluster_size);
        for run in &map_runs {
            if at < run.length * cluster {
                let there = run.lcn.ok_or_else(|| Error::io("a hole in the map of a list"))? * cluster + at;
                let mut byte = [0];
                d.read_exact_at(there, &mut byte)?;
                d.write_all_at(there, &[byte[0] & !(1 << (bit % 8))])?;
                break;
            }
            at -= run.length * cluster;
        }
    }
    if let Some(start) = attr_io::resident_value_start(&map).filter(|_| !inside.is_empty()) {
        mft_io::update_mft_record_io(d, map_home, |r| {
            inside
                .iter()
                .for_each(|bit| r[start + (bit / 8) as usize] &= !(1 << (bit % 8)));
            Ok(())
        })?;
    }
    mft_io::update_mft_record_io(d, root, |r| {
        let (root, start) = place(r)?;
        // What the blocks are like stays; then the head and the names of the root.
        let names: Vec<Entry> = root_node.0.iter().map(place_below).collect();
        let size = 24 + names.iter().map(|e| e.0.len() + 8).sum::<usize>();
        let mut value = vec![0; 32 + size];
        value[..16].copy_from_slice(&r[start..start + 16]);
        value[16] = 16;
        value[24..28].copy_from_slice(&(16 + size as u32).to_le_bytes());
        write_node(&mut value, 16, &names, root_node.1.map(vcn));
        attr_resize::set_resident_value(r, root, &value)
    })
}

/// Nothing is left: the folder gets the shape of a new one, and its blocks are free.
fn empty<R: Raw>(d: &mut Disk<R>, folder: u64, list: &IndexAllocation) -> Result<()> {
    let (_, r) = mft_io::read_mft_record_io(d, folder)?;
    if attr_io::find_attribute(&r, AttrType::AttributeList, None).is_some() {
        // The engine itself does this for a folder in several records.
        return Ok(());
    }
    let mut used = list.runs.clone();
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
