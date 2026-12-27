//! The names of a folder in blocks: read, laid out anew, written. Nothing here touches the disk.

use crate::volume::Result;
use fs_ntfs::error::Error;

/// The head of a list, in a block at this place and in the record of the folder 16 bytes from its
/// start: where the first entry is, counted from here; where the entries end; how much room there
/// is; 1 if blocks lie below.
pub const HEAD: usize = 0x18;
/// Marks of an entry: its last 8 bytes tell the block with the names before it; no name, the end.
const BELOW: u16 = 1;
const LAST: u16 = 2;

/// A name as the list keeps it, without the block below, and that block.
#[derive(Clone)]
pub struct Entry(pub Vec<u8>, pub Option<u64>);
/// The names of a block or of the root, and the block below the end of it.
pub type Node = (Vec<Entry>, Option<u64>);

pub fn number(b: &[u8], at: usize, n: usize) -> Result<u64> {
    let bytes = b
        .get(at..at + n)
        .ok_or_else(|| Error::io("a damaged list of a folder"))?;
    Ok(bytes.iter().rev().fold(0, |all, b| all << 8 | u64::from(*b)))
}

/// The entries of one node, whose head is at `head`, and the block below the end of it.
pub fn entries(node: &[u8], head: usize) -> Result<Node> {
    let (mut all, mut at) = (Vec::new(), head + number(node, head, 4)? as usize);
    let end = head + number(node, head + 4, 4)? as usize;
    let blocks_below = number(node, head + 12, 1)? & 1 != 0;
    loop {
        let (length, marks) = (number(node, at + 8, 2)? as usize, number(node, at + 12, 2)? as u16);
        let below = marks & BELOW != 0;
        if length < 16 + 8 * below as usize || node.len() < at + length || below != blocks_below {
            return Err(Error::io("a damaged list of a folder"));
        }
        let own = at + length - 8 * below as usize;
        let child = if below { Some(number(node, own, 8)?) } else { None };
        // Whoever reads past what is wrong here does not see some of the names, and says nothing.
        let last = marks & LAST != 0;
        let key = if last { 0 } else { number(node, at + 10, 2)? as usize };
        if last && at + length != end
            || !last && (key != 0x42 + 2 * number(node, at + 0x50, 1)? as usize || at + 16 + key > own)
        {
            return Err(Error::io("a damaged list of a folder"));
        }
        if last {
            return Ok((all, child));
        }
        let mut bytes = node[at..own].to_vec();
        bytes[8..10].copy_from_slice(&((own - at) as u16).to_le_bytes());
        bytes[12..14].copy_from_slice(&(marks & !BELOW).to_le_bytes());
        all.push(Entry(bytes, child));
        at += length;
    }
}

/// How a part of the list is made: bytes for names in a block, and the part of a block, of a
/// hundred, where the name to go up is looked for.
pub type Plan = (usize, usize);

/// The record of the file a name belongs to.
pub fn file_of(entry: &Entry) -> u64 {
    number(&entry.0, 0, 6).unwrap_or(0)
}

pub fn name_of(entry: &Entry) -> String {
    let letters = entry.0.get(0x50).map_or(0, |n| usize::from(*n) * 2);
    let units = entry.0.get(0x52..0x52 + letters).unwrap_or_default().chunks_exact(2);
    String::from_utf16_lossy(&units.map(|b| u16::from_le_bytes([b[0], b[1]])).collect::<Vec<_>>())
}

/// Bytes the names take in a node that has blocks below.
pub fn size_of(names: &[Entry]) -> usize {
    names.iter().map(|e| e.0.len() + 8).sum()
}

/// One level: how many names each node has; the name after it goes one level up. That is the
/// shortest one around, for little fits there, and never one of the files `away`: they are about
/// to go.
fn split(level: &[Entry], (room, choice): Plan, away: &[u64]) -> Vec<usize> {
    let (mut nodes, mut from) = (Vec::new(), 0);
    loop {
        let mut taken = 0;
        let fits = level[from..].iter().take_while(|e| {
            taken += e.0.len() + 8;
            taken <= room
        });
        let fits = fits.count();
        if fits == 0 {
            // Longer than a block: `arrange` takes no node without names.
            nodes.push(0);
            return nodes;
        }
        if from + fits == level.len() {
            nodes.push(fits);
            return nodes;
        }
        // At least one name in this node, and one after the name that goes up.
        let most = fits.min((level.len() - from).saturating_sub(2)).max(1);
        let least = (most - most * choice / 100).max(1);
        let good = (least..=most)
            .rev()
            .filter(|n| !away.contains(&file_of(&level[from + n])));
        let up = good.min_by_key(|n| level[from + n].0.len()).unwrap_or(most);
        nodes.push(up);
        from += up + 1;
    }
}

/// One level of names, `last` below its end, in nodes; what goes into the node above has the place
/// of a node among them for what is below. `None`: that is more than `room` bytes.
pub fn arrange(
    names: Vec<Entry>,
    last: Option<u64>,
    plan: Plan,
    away: &[u64],
    room: usize,
) -> Option<(Vec<Node>, Node)> {
    let nodes = split(&names, plan, away);
    let (mut done, mut above, mut rest) = (Vec::new(), Vec::new(), names.into_iter());
    for i in 0..nodes.len() {
        let node: Vec<Entry> = rest.by_ref().take(nodes[i]).collect();
        let up = if i + 1 < nodes.len() { rest.next() } else { None };
        // What was below the name that goes up is now below the end of the node before it.
        done.push((node, up.as_ref().map_or(last, |e| e.1)));
        above.extend(up.map(|e| Entry(e.0, Some(i as u64))));
    }
    let end = Some(done.len() as u64 - 1);
    (!nodes.contains(&0) && size_of(&above) <= room).then_some((done, (above, end)))
}

pub fn write_node(node: &mut [u8], head: usize, names: &[Entry], last: Option<u64>) {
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
