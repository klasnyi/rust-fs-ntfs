//! A disk locked with BitLocker. Windows judges the real ones (`locked` in windows-judge.yml); here it is locked by this file, and the
//! power goes off, its records are damaged, somebody wants to write over them.

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::{Aes256, Block};
use fs_ntfs::attr_io::AttrType;
use fs_ntfs::{fsck, read};
use ntfs_layer::disk::{Disk, Raw};
use ntfs_layer::format::format;
use ntfs_layer::lock::{Lock, Why};
use ntfs_layer::volume::{Volume, ROOT};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

const SIZE: u64 = 16 << 20;
const SECRET: &str = "пароль й";
/// As Windows gives them: each six digits are divisible by 11.
const RECOVERY: &str = "000011-000022-000033-000044-000055-000066-000077-720885";
/// As Windows marks a finished disk, and one it has stopped half way with.
const MARK: [u8; 16] = *b"\x3b\xd6\x67\x49\x29\x2e\xd8\x4a\x83\x99\xf6\xa3\x39\xe3\xd0\x01";
const HALF: [u8; 16] = *b"\x3b\x4d\xa8\x92\x80\xdd\x0e\x4d\x9e\x4e\xb1\xe3\x28\x4e\xae\xd8";
const WORDS: &[u8] = b"nobody may read this on a locked disk. ";

/// A disk that stops taking writes after so many of them. The power is cut under the lock.
#[derive(Clone)]
struct Ram {
    all: Arc<Mutex<(Vec<u8>, usize)>>,
    lock: Option<Arc<Lock>>,
    /// Does not tell what must not be written.
    blind: bool,
}

impl Ram {
    fn new(data: Vec<u8>, lock: Option<Arc<Lock>>) -> Self {
        Ram {
            all: Arc::new(Mutex::new((data, usize::MAX))),
            lock,
            blind: false,
        }
    }
    fn data(&self) -> Vec<u8> {
        self.all.lock().unwrap().0.clone()
    }
    fn power(&self, writes: usize) {
        self.all.lock().unwrap().1 = writes;
    }
    fn take(&self, o: u64, b: &mut [u8]) -> Result<(), String> {
        let s = self.all.lock().unwrap();
        b.copy_from_slice(s.0.get(o as usize..o as usize + b.len()).ok_or("past the end")?);
        Ok(())
    }
    fn send(&self, o: u64, b: &[u8]) -> Result<(), String> {
        let mut s = self.all.lock().unwrap();
        s.1 = s.1.checked_sub(1).ok_or("the power is off")?;
        s.0[o as usize..o as usize + b.len()].copy_from_slice(b);
        Ok(())
    }
}

impl Raw for Ram {
    fn read(&mut self, o: u64, b: &mut [u8]) -> Result<(), String> {
        match &self.lock {
            Some(l) => l.read(o, b, |o, b| self.take(o, b)),
            None => self.take(o, b),
        }
    }
    fn write(&mut self, o: u64, b: &[u8]) -> Result<(), String> {
        match &self.lock {
            Some(l) => l.write(o, b, |o, b| self.send(o, b)),
            None => self.send(o, b),
        }
    }
    fn barrier(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn own(&self) -> &[(u64, u64)] {
        self.lock.as_ref().filter(|_| !self.blind).map_or(&[], |l| &l.own)
    }
}

fn disk(r: &Ram) -> Disk<Ram> {
    Disk::new(r.clone(), SIZE, 512).unwrap()
}

fn open(r: &Ram) -> Result<Volume<Ram>, String> {
    Volume::open(disk(r), true).map_err(|e| e.to_string())
}

fn unlock(data: &[u8], secret: &str) -> Result<Lock, Why> {
    Lock::open(SIZE, 512, secret, |at, b| {
        b.copy_from_slice(data.get(at as usize..at as usize + b.len()).ok_or("past the end")?);
        Ok(())
    })
}

/// AES-CCM, the way it closes.
fn seal(key: &[u8], once: [u8; 12], text: &[u8]) -> Vec<u8> {
    let key = Aes256::new_from_slice(key).unwrap();
    let block = |first: u8, n: usize| {
        let b = [&[first], &once[..], &(n as u32).to_be_bytes()[1..]].concat();
        let mut b = Block::from(<[u8; 16]>::try_from(b).unwrap());
        key.encrypt_block(&mut b);
        b
    };
    let mut mac = block(0x3A, text.len());
    for c in text.chunks(16) {
        (0..c.len()).for_each(|i| mac[i] ^= c[i]);
        key.encrypt_block(&mut mac);
    }
    let first = block(2, 0);
    let mut out = [&once[..], &[0; 16]].concat();
    (0..16).for_each(|i| out[12 + i] = mac[i] ^ first[i]);
    for (n, c) in text.chunks(16).enumerate() {
        let b = block(2, n + 1);
        out.extend((0..c.len()).map(|i| c[i] ^ b[i]));
    }
    out
}

fn entry(what: u16, kind: u16, content: &[u8]) -> Vec<u8> {
    let head = [8 + content.len() as u16, what, kind, 1];
    [&head.map(u16::to_le_bytes).concat(), content].concat()
}

/// A way in: the main key under a secret.
fn way(kind: u16, secret: &[u8], main: &[u8]) -> Vec<u8> {
    let salt = [kind as u8; 16];
    let mut last = [0u8; 32];
    for n in 0..0x10_0000u64 {
        last = Sha256::digest([&last[..], secret, &salt, &n.to_le_bytes()].concat()).into();
    }
    let parts = [
        entry(0, 3, &[&[0; 4][..], &salt].concat()),
        entry(0, 5, &seal(&last, [1; 12], &[&[0; 12][..], main].concat())),
    ];
    entry(2, 8, &[&[0; 26][..], &kind.to_le_bytes(), &parts.concat()].concat())
}

fn crc(b: &[u8]) -> u32 {
    !b.iter().fold(!0, |c, b| {
        (0..8).fold(c ^ *b as u32, |c, _| c >> 1 ^ (c & 1) * 0xEDB8_8320)
    })
}

/// The sum is made to agree again after a change.
fn sum(b: &mut [u8]) {
    let size = u16::from_le_bytes([b[8], b[9]]) as usize * 16;
    let sum = crc(&b[..size]);
    b[size + 4..size + 8].copy_from_slice(&sum.to_le_bytes());
}

/// A hundred files on the disk, and it is locked. Windows keeps its own in files as well, so nobody takes their place.
fn start(method: u16) -> (Vec<u8>, [u64; 4]) {
    start_with(method, 16)
}

/// `first`: so many sectors of the volume lie elsewhere. More than 16: something for an older Windows is seen in their place.
fn start_with(method: u16, first: usize) -> (Vec<u8>, [u64; 4]) {
    let plain = Ram::new(vec![0; SIZE as usize], None);
    format(plain.clone(), SIZE, 512, "").unwrap();
    let mut v = open(&plain).unwrap();
    let hidden = v.create(ROOT, "System Volume Information", true).unwrap();
    let places = [0, 1, 2, 3].map(|i| {
        let id = v.create(hidden, &format!("FVE2.{i}"), false).unwrap();
        v.write(id, 0, &vec![1; if i == 3 { first << 9 } else { 64 << 10 }])
            .unwrap();
        v.sync().unwrap();
        let record = id & 0xFFFF_FFFF_FFFF;
        read::nonresident_contiguous_disk_range(&mut v.disk, record, AttrType::Data, None)
            .unwrap()
            .0
    });
    let folder = v.create(ROOT, "папка", true).unwrap();
    for i in 0..100 {
        let id = v.create(folder, &format!("прежний файл {i:03}"), false).unwrap();
        v.write(id, 0, &WORDS.repeat(i + 1)).unwrap();
    }
    v.close().unwrap();
    let plain = plain.data();

    let (main, key): ([u8; 32], Vec<u8>) = ([5; 32], (0..64).collect());
    let long = [16, 32, 32, 64][method as usize - 0x8002];
    let password: Vec<u8> = SECRET.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let recovery = [1u16, 2, 3, 4, 5, 6, 7, 65535].map(u16::to_le_bytes).concat();
    let all = [
        entry(7, 2, &[0; 64]),
        way(0x2000, &Sha256::digest(Sha256::digest(password)), &main),
        entry(3, 5, &seal(&main, [2; 12], &[&[0; 12], &key[..long]].concat())),
        way(0x0800, &Sha256::digest(recovery), &main),
    ]
    .concat();
    let mut b = vec![0; 64 << 10];
    let size = (112 + all.len()).next_multiple_of(16);
    let mut put = |at: usize, d: &[u8]| b[at..at + d.len()].copy_from_slice(d);
    put(0, b"-FVE-FS-");
    put(8, &[size as u16 / 16, 2, 4, 4].map(u16::to_le_bytes).concat());
    put(16, &SIZE.to_le_bytes());
    put(28, &(first as u32).to_le_bytes());
    put(32, &places.map(u64::to_le_bytes).concat());
    put(64, &[48 + all.len() as u32, 1, 48].map(u32::to_le_bytes).concat());
    put(100, &method.to_le_bytes());
    put(112, &all);
    put(size, &(65536 - size as u32).to_le_bytes());
    sum(&mut b);

    let mut raw = vec![0xEE; SIZE as usize];
    raw[..512].fill(0);
    let told = if first == 16 { 176 } else { 440 };
    raw[3..11].copy_from_slice(if first == 16 { b"-FVE-FS-" } else { b"MSWIN4.1" });
    raw[told - 16..told].copy_from_slice(&MARK);
    raw[11..13].copy_from_slice(&512u16.to_le_bytes());
    for (i, at) in places[..3].iter().enumerate() {
        raw[told + i * 8..][..8].copy_from_slice(&at.to_le_bytes());
        raw[*at as usize..][..b.len()].copy_from_slice(&b);
    }
    let lock = unlock(&raw, SECRET).unwrap();
    assert!(lock.sound);
    let own = lock.own.clone();
    let r = Ram::new(raw, Some(Arc::new(lock)));
    for at in (0..SIZE).step_by(4096) {
        if !own.iter().any(|(a, b)| (*a..*b).contains(&at)) {
            r.clone().write(at, &plain[at as usize..at as usize + 4096]).unwrap();
        }
    }
    (r.data(), places)
}

fn locked(data: &[u8]) -> Ram {
    Ram::new(data.to_vec(), Some(Arc::new(unlock(data, SECRET).unwrap())))
}

/// New files, some of the old ones go, a film that lies in a row.
fn work(r: &Ram) -> Result<(), String> {
    let say = |e: fs_ntfs::error::Error| e.to_string();
    let mut v = open(r)?;
    let folder = v.find(ROOT, "папка").map_err(say)?;
    for i in 0..60 {
        let id = v.create(folder, &format!("новый файл {i:03}"), false).map_err(say)?;
        v.write(id, 0, &WORDS.repeat(70)).map_err(say)?;
        if i % 2 == 0 {
            v.remove(folder, &format!("прежний файл {i:03}")).map_err(say)?;
        }
        if i % 7 == 0 {
            v.sync().map_err(say)?;
        }
    }
    let film = v.create(ROOT, "фильм", false).map_err(say)?;
    v.write(film, 0, &WORDS.repeat(50_000)).map_err(say)?;
    v.close().map_err(say)
}

/// Nothing of BitLocker has changed, and nothing is there for everybody to read.
fn is_kept(before: &[u8], now: &[u8], places: [u64; 4]) {
    assert!(before[..8192] == now[..8192], "the boot sector of BitLocker");
    for at in &places[..3] {
        let r = *at as usize..*at as usize + (64 << 10);
        assert!(before[r.clone()] == now[r], "the records at {at}");
    }
    assert!(
        !now.windows(24).step_by(1).any(|w| w == &WORDS[..24]),
        "a file is not encrypted"
    );
}

#[test]
fn a_locked_disk_cut_anywhere_opens_whole_and_what_bitlocker_keeps_stays() {
    std::thread::scope(|s| {
        for method in [0x8002, 0x8003, 0x8004, 0x8005] {
            s.spawn(move || {
                let (before, places) = start(method);
                let whole = locked(&before);
                work(&whole).unwrap();
                is_kept(&before, &whole.data(), places);
                let writes = usize::MAX - whole.all.lock().unwrap().1;
                let lock = whole.lock.clone();
                for n in (0..writes).step_by(11) {
                    let r = Ram::new(before.clone(), lock.clone());
                    r.power(n);
                    assert!(work(&r).is_err(), "cut at {n} of {writes}");
                    r.power(usize::MAX);
                    let mut v = open(&r).unwrap_or_else(|e| panic!("{method:x} cut at {n}: {e}"));
                    let folder = v.find(ROOT, "папка").unwrap();
                    for i in (1..100).step_by(2) {
                        let id = v.find(folder, &format!("прежний файл {i:03}")).unwrap();
                        let (want, mut b) = (WORDS.repeat(i + 1), vec![0; 5000]);
                        let len = v.read(id, 0, &mut b).unwrap();
                        assert!(b[..len] == want, "{method:x} cut at {n}: file {i}");
                    }
                    v.create(ROOT, "после", false).unwrap();
                    v.close().unwrap();
                    let report = fsck::check_io(&mut disk(&r)).unwrap();
                    assert!(
                        !report.dirty && report.findings.is_empty(),
                        "cut at {n}: {:?}",
                        report.findings
                    );
                    if n % 7 == 0 {
                        is_kept(&before, &r.data(), places);
                    }
                }
            });
        }
    });
}

#[test]
fn what_bitlocker_keeps_is_never_written() {
    let (before, places) = start(0x8004);
    let mut r = locked(&before);
    for at in places {
        for from in [at - 512, at, at + 4096] {
            assert!(r.write(from, &[0; 1024]).is_err(), "written at {from}");
        }
    }
    assert!(
        r.write(1, &[0; 512]).is_err() && r.write(0, &[0; 100]).is_err(),
        "not whole sectors"
    );
    assert!(r.data() == before);
    // The first sectors lie elsewhere; across their end a write goes to both places, and comes back.
    let mut b = vec![0; 8192];
    let bytes: Vec<u8> = (0..8192).map(|i| (i / 7) as u8).collect();
    r.write(4096, &bytes).unwrap();
    r.read(4096, &mut b).unwrap();
    assert!(b == bytes && r.data()[..8192] == before[..8192]);
}

/// Without the files of BitLocker its places are free for the next file, and nobody could unlock the disk any more.
#[test]
fn the_files_of_bitlocker_stay() {
    let (before, _) = start(0x8004);
    for i in 0..4 {
        let (r, name) = (locked(&before), format!("FVE2.{i}"));
        let mut v = open(&r).unwrap();
        let hidden = v.find(ROOT, "System Volume Information").unwrap();
        let (id, other) = (v.find(hidden, &name).unwrap(), v.create(ROOT, "другой", false).unwrap());
        assert!(v.remove(hidden, &name).is_err(), "removed");
        assert!(v.set_size(id, 0).is_err() && v.set_size(id, 4096).is_err(), "cut");
        assert!(v.rename(ROOT, "другой", hidden, &name, true).is_err(), "replaced");
        assert!(v.find(hidden, &name).unwrap() == id && v.find(ROOT, "другой").unwrap() == other);
        // Everything else goes on.
        v.remove(ROOT, "другой").unwrap();
        v.create(ROOT, "после", false).unwrap();
        v.close().unwrap();
        let report = fsck::check_io(&mut disk(&r)).unwrap();
        assert!(!report.dirty && report.findings.is_empty(), "{:?}", report.findings);

        // Another program has removed it, one that knows nothing of the lock.
        let r = locked(&before);
        let blind = Ram {
            blind: true,
            ..r.clone()
        };
        let mut v = open(&blind).unwrap();
        let hidden = v.find(ROOT, "System Volume Information").unwrap();
        v.remove(hidden, &name).unwrap();
        v.close().unwrap();
        let was = r.data();
        assert!(open(&r).is_err(), "{name}: its place is marked as free");
        assert!(r.data() == was, "{name}: written");
    }
}

#[test]
fn the_secret_opens_it_and_nothing_else_does() {
    let (data, _) = start(0x8005);
    let spaced = RECOVERY.replace('-', " ");
    for s in [SECRET, RECOVERY, &spaced, &RECOVERY.replace('-', "")] {
        assert!(unlock(&data, s).is_ok(), "{s}");
    }
    for s in [
        "",
        "пароль",
        "пароль й ",
        &RECOVERY[..54],
        &RECOVERY.replace("000011", "000012"),
        &RECOVERY.replace("000011", "000121"),
    ] {
        assert_eq!(unlock(&data, s).err(), Some(Why::Secret), "{s}");
    }
}

/// The disk a laptop with Windows comes with: whoever types the password of Windows is told that there is none here.
#[test]
fn a_disk_with_a_recovery_key_only_says_so() {
    let (mut data, places) = start(0x8004);
    for p in &places[..3] {
        let b = &mut data[*p as usize..][..64 << 10];
        assert_eq!(b[218..220], 0x2000u16.to_le_bytes());
        b[218..220].copy_from_slice(&0x0500u16.to_le_bytes());
        sum(b);
    }
    assert!(unlock(&data, RECOVERY).is_ok());
    for s in ["", SECRET, "12345678"] {
        assert_eq!(unlock(&data, s).err(), Some(Why::OnlyKey), "{s}");
    }
    for s in [
        &RECOVERY[..54],
        &RECOVERY.replace("000011", "000012"),
        &RECOVERY.replace("000011", "000121"),
    ] {
        assert_eq!(unlock(&data, s).err(), Some(Why::Secret), "a slip in the key: {s}");
    }
}

/// A flash drive Windows has locked so that an older one sees a sound FAT32 with a program on it.
#[test]
fn a_disk_that_looks_like_another_one_is_opened() {
    let (before, places) = start_with(0x8002, 1000);
    let r = locked(&before);
    assert_eq!(r.lock.as_ref().unwrap().own[3], (places[3], places[3] + 512_000));
    work(&r).unwrap();
    let now = r.data();
    assert!(now[..512_000] == before[..512_000], "what an older Windows sees");
    is_kept(&before, &now, places);
    let mut plain = before.clone();
    plain[430] ^= 1;
    assert_eq!(
        unlock(&plain, SECRET).err(),
        Some(Why::Plain),
        "a FAT32 and nothing else"
    );
}

#[test]
fn damaged_records_are_not_believed() {
    let (data, places) = start(0x8002);
    let change = |copies: &[usize], sums: bool, at: usize, to: &[u8]| {
        let mut d = data.clone();
        for c in copies {
            let b = &mut d[places[*c] as usize..][..64 << 10];
            b[at..at + to.len()].copy_from_slice(to);
            if sums {
                sum(b);
            }
        }
        d
    };
    let all = [0, 1, 2];
    let why = |d: &[u8]| unlock(d, SECRET).err();
    assert_eq!(
        why(&change(&all, false, 200, &[9])),
        Some(Why::Damaged),
        "no whole copy"
    );
    assert_eq!(
        why(&change(&all, true, 12, &[2, 0, 4])),
        Some(Why::Unfinished),
        "Windows is locking it"
    );
    assert_eq!(
        why(&change(&all, true, 14, &[1])),
        Some(Why::Unfinished),
        "Windows is going to unlock it"
    );
    assert_eq!(
        why(&change(&all, true, 16, &(SIZE / 2).to_le_bytes())),
        Some(Why::Unfinished),
        "half of it"
    );
    assert_eq!(
        why(&change(&all, true, 100, &[0])),
        Some(Why::Unknown),
        "the way of Windows 7"
    );
    assert_eq!(
        why(&change(&all, true, 10, &[1])),
        Some(Why::Unknown),
        "the records of Vista"
    );
    assert_eq!(why(&change(&all, true, 32, &[1])), Some(Why::Damaged), "other places");
    assert_eq!(
        why(&change(&all, true, 56, &(SIZE - 512).to_le_bytes())),
        Some(Why::Damaged),
        "past the end"
    );
    assert_eq!(
        why(&change(&all, true, 56, &[0; 8])),
        Some(Why::Damaged),
        "over the boot sector of BitLocker"
    );
    let mut plain = data.clone();
    plain[3..11].copy_from_slice(b"NTFS    ");
    assert_eq!(why(&plain), Some(Why::Plain));
    plain[3..11].copy_from_slice(b"-FVE-FS-");
    plain[12] = 16;
    assert_eq!(why(&plain), Some(Why::Unknown), "larger sectors than the disk has");

    // One or two whole copies are enough to read the files, and nothing is written.
    for d in [
        change(&[0], false, 200, &[9]),
        change(&[1, 2], false, 200, &[9]),
        change(&[2], true, 24, &[9]),
    ] {
        let lock = unlock(&d, SECRET).unwrap();
        assert!(!lock.sound);
        let mut r = Ram::new(d.clone(), Some(Arc::new(lock)));
        let mut v = Volume::open(disk(&r), false).unwrap();
        let folder = v.find(ROOT, "папка").unwrap();
        assert_eq!(v.list(folder).unwrap().len(), 100);
        assert!(r.write(1 << 20, &[0; 512]).is_err() && r.data() == d);
    }
}

/// Windows has paused the lock, or nobody has set a password: the disk opens whatever is typed, as it does in Windows.
#[test]
fn a_paused_lock_needs_no_secret() {
    let (mut data, places) = start(0x8004);
    let clear = [7u8; 32];
    let parts = [
        entry(0, 1, &[&0x2000u32.to_le_bytes()[..], &clear].concat()),
        entry(0, 5, &seal(&clear, [3; 12], &[&[0; 12][..], &[5; 32]].concat())),
    ];
    let way = entry(2, 8, &[&[0; 28][..], &parts.concat()].concat());
    for p in &places[..3] {
        let b = &mut data[*p as usize..][..64 << 10];
        let end = 64 + u32::from_le_bytes(b[64..68].try_into().unwrap()) as usize;
        b[end..end + way.len()].copy_from_slice(&way);
        let size = (end + way.len()).next_multiple_of(16);
        b[end + way.len()..size].fill(0);
        b[64..68].copy_from_slice(&((end + way.len() - 64) as u32).to_le_bytes());
        b[8..10].copy_from_slice(&(size as u16 / 16).to_le_bytes());
        b[size..size + 2].copy_from_slice(&((65536 - size) as u16).to_le_bytes());
        sum(b);
    }
    for s in ["", "что угодно", SECRET, RECOVERY] {
        let r = Ram::new(data.clone(), Some(Arc::new(unlock(&data, s).unwrap())));
        let mut v = Volume::open(disk(&r), false).unwrap();
        let folder = v.find(ROOT, "папка").unwrap();
        assert_eq!(v.list(folder).unwrap().len(), 100, "{s}");
    }
}

/// The records of such a disk say that it is finished (seen on disks of Windows, 5 and 93 per cent). What is not encrypted yet would be read
/// as noise, and what is written there nobody could read.
#[test]
fn a_disk_windows_has_stopped_half_way_with_is_refused() {
    for (first, at) in [(16, 160), (1000, 424)] {
        let (data, _) = start_with(0x8004, first);
        assert!(unlock(&data, SECRET).is_ok());
        let mut half = data.clone();
        half[at..at + 16].copy_from_slice(&HALF);
        assert_eq!(unlock(&half, SECRET).err(), Some(Why::Unfinished), "the mark");
    }
    let (mut data, _) = start(0x8004);
    data[200..208].copy_from_slice(&66_125_824u64.to_le_bytes());
    assert_eq!(
        unlock(&data, SECRET).err(),
        Some(Why::Unfinished),
        "what is done so far is kept beside"
    );
    data[200..208].fill(0);
    data[165] ^= 1;
    assert_eq!(unlock(&data, SECRET).err(), Some(Why::Unknown), "a mark nobody knows");
}

/// Hundreds of passwords in damaged records: the answer does not take minutes.
#[test]
fn many_ways_in_do_not_take_for_ever() {
    let (mut data, places) = start(0x8004);
    let salt = [&[0; 4][..], &[9; 16]].concat();
    let one = entry(
        2,
        8,
        &[
            &[0; 26][..],
            &0x2000u16.to_le_bytes(),
            &entry(0, 3, &salt),
            &entry(0, 5, &[7; 72]),
        ]
        .concat(),
    );
    for p in &places[..3] {
        let b = &mut data[*p as usize..][..64 << 10];
        let all = one.repeat(400);
        b[112..112 + all.len()].copy_from_slice(&all);
        let size = (112 + all.len()).next_multiple_of(16);
        b[8..10].copy_from_slice(&(size as u16 / 16).to_le_bytes());
        b[64..68].copy_from_slice(&(48 + all.len() as u32).to_le_bytes());
        b[size..size + 2].copy_from_slice(&((65536 - size) as u16).to_le_bytes());
        sum(b);
    }
    // Against one try on the same Mac, which may be busy.
    let time = |d: &[u8], s: &str| {
        let begun = std::time::Instant::now();
        assert_eq!(unlock(d, s).err(), Some(Why::Secret));
        begun.elapsed()
    };
    let one = time(&start(0x8004).0, "не тот");
    let all = time(&data, SECRET);
    assert!(all < one * 200, "{one:?} {all:?}");
}

/// Anything may be there instead, with a sum that agrees: an answer, never a crash, and no place past the disk.
#[test]
fn records_of_any_kind_are_answered() {
    let (data, places) = start(0x8004);
    let (data, places) = (&data, &places);
    std::thread::scope(|s| {
        for t in 0..8u64 {
            s.spawn(move || {
                let mut x = 0x9E37_79B9 * (t + 1);
                let mut any = move || {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x
                };
                for _ in 0..40 {
                    let mut d = data.clone();
                    for _ in 0..1 + any() % 3 {
                        let (at, to) = (any() as usize % 700, [any() as u8, 0, 0xFF][any() as usize % 3]);
                        places[..3].iter().for_each(|p| d[*p as usize + at] = to);
                    }
                    if any() % 4 == 0 {
                        d[176 + any() as usize % 24] = any() as u8;
                    }
                    for p in &places[..3] {
                        let b = &mut d[*p as usize..][..64 << 10];
                        if u16::from_le_bytes([b[8], b[9]]) < 4095 {
                            sum(b);
                        }
                    }
                    if let Ok(l) = unlock(&d, SECRET) {
                        assert!(l.own.iter().all(|(a, b)| a < b && *b <= SIZE));
                        let mut r = Ram::new(d, Some(Arc::new(l)));
                        let _ = r.read(0, &mut [0; 65536]);
                    }
                }
            });
        }
    });
}
