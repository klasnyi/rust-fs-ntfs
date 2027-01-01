//! Our journal as a file in the root of a volume: where it lies, and what is done with it after the power went off.

use super::{Format, Gather, Journal, Raw, Result, Shape, HEAD, LOG, LOG_SIZE};
use crate::journal::pieces;

/// Where our journal lies, offsets and lengths; nothing if there is none. The root may be half written, so it is searched byte by byte.
pub(super) fn find_log<R: Raw>(g: &mut Gather<R>, shape: &Shape) -> Result<Vec<(u64, u64)>> {
    let places = shape.root_places(g)?;
    let mut bytes = vec![];
    for (from, to) in places {
        let start = bytes.len();
        bytes.resize(start + (to - from) as usize, 0);
        g.read(from, &mut bytes[start..])?;
    }
    let found = if shape.format == Format::ExFat {
        let limits = fs_exfat::primitives::Limits {
            cluster_count: shape.count as u32,
            cluster_size: shape.cluster,
        };
        let all = fs_exfat::primitives::find_sets(&bytes, bytes.len(), limits);
        let ours = all.into_iter().find(|s| s.checksum_ok && s.in_use && s.name == LOG);
        ours.map(|s| (s.first_cluster.into(), s.no_fat_chain, s.length))
    } else {
        let kind = if shape.format == Format::Fat16 {
            fs_fat32::FatKind::Fat16
        } else {
            fs_fat32::FatKind::Fat32
        };
        let all = fs_fat32::directory::scan_directory(&bytes, kind).unwrap_or_default();
        let ours = all.into_iter().find(|r| !r.entry.deleted && r.entry.name == LOG);
        ours.map(|r| (r.entry.first_cluster.into(), false, r.entry.size.into()))
    };
    let Some((first, in_a_row, size)) = found.filter(|f: &(u64, bool, u64)| f.2 == LOG_SIZE) else {
        return Ok(vec![]);
    };
    let (mut left, mut log) = (size, vec![]);
    for (from, to) in shape.chain(g, first, in_a_row.then_some(size.div_ceil(shape.cluster)))? {
        let n = left.min(to - from);
        log.push((from, n));
        left -= n;
    }
    Ok(log.into_iter().filter(|p| p.1 > 0).collect())
}

/// Our journal is made and deleted without a journal. Its name takes four places in the root, and if they lie in two sectors, the power
/// may have gone off between them; then the engine does not read the root at all. Such a half of ours is taken away. If anything else
/// is wrong there, nothing is touched.
pub(super) fn mend_root<R: Raw>(g: &mut Gather<R>, shape: &Shape) -> Result<()> {
    if shape.format != Format::ExFat {
        return Ok(());
    }
    let name: Vec<u16> = LOG.encode_utf16().collect();
    let hash = fs_exfat::primitives::name_hash(&name, |u| if (97..123).contains(&u) { u - 32 } else { u });
    let piece = |i: usize| -> Vec<u8> {
        let units = (0..15).map(|k| name.get(i * 15 + k).copied().unwrap_or(0));
        units.flat_map(u16::to_le_bytes).collect()
    };
    let count = name.len().div_ceil(15) + 1;
    let is_ours = |e: &[u8]| match e[0] {
        // No other program makes a file that is hidden and nothing else.
        0x85 => usize::from(e[1]) == count && e[4..6] == [2, 0],
        0xC0 => usize::from(e[3]) == name.len() && e[4..6] == hash.to_le_bytes(),
        _ => (0..count - 1).any(|i| e[2..32] == piece(i)),
    };
    let mut entries = vec![];
    for (from, to) in shape.root_places(g)? {
        let mut b = vec![0; (to - from) as usize];
        g.read_disk(from, &mut b)?;
        entries.extend(
            b.chunks_exact(32)
                .enumerate()
                .map(|(i, e)| (from + i as u64 * 32, e.to_vec())),
        );
    }
    let (mut i, mut halves, mut is_past) = (0, vec![], false);
    while i < entries.len() {
        let e = &entries[i].1;
        // Nobody reads what is behind the end, but with something in use there the engine makes no name.
        is_past |= e[0] == 0;
        let set = entries.get(i..i + 1 + usize::from(e[1]));
        let is_whole = e[0] == 0x85
            && set.is_some_and(|set| {
                let bytes: Vec<u8> = set.iter().flat_map(|e| e.1.clone()).collect();
                set[1..].iter().all(|e| e.1[0] & 0xC0 == 0xC0)
                    && fs_exfat::primitives::entry_set_checksum(&bytes).to_le_bytes() == bytes[2..4]
            });
        match e[0] {
            0x85 if is_whole => i += usize::from(e[1]),
            0x85 | 0xC0 | 0xC1 if is_ours(e) => halves.push(i),
            0x85 | 0xC0 | 0xC1 if !is_past => return Ok(()),
            _ => {}
        }
        i += 1;
    }
    if halves.is_empty() {
        return Ok(());
    }
    for i in halves {
        let (at, e) = &entries[i];
        let sector = g.sector() as u64;
        let mut b = vec![0; sector as usize];
        g.read_disk(at / sector * sector, &mut b)?;
        b[(at % sector) as usize] = e[0] & 0x7F;
        g.raw.write(at / sector * sector, &b)?;
        g.forget();
    }
    g.raw.barrier()?;
    Ok(())
}

/// What the journal tells is made once more.
pub(super) fn finish<R: Raw>(g: &mut Gather<R>, log: &[(u64, u64)]) -> Result<()> {
    let mut head = vec![0; HEAD];
    pieces(log, 0, HEAD, |at, r| g.raw.read(at, &mut head[r]))?;
    let Some(mut journal) = Journal::new(log.to_vec(), g.sector(), &head) else {
        return Ok(());
    };
    let size = g.size();
    if let Some(changes) = journal.last(&mut g.raw, size)? {
        changes.iter().try_for_each(|c| g.raw.write(c.at, &c.new))?;
        g.raw.barrier()?;
    }
    journal.erase(&mut g.raw)?;
    g.forget();
    Ok(())
}
