//! A partition Windows has locked with BitLocker: its key, and every sector on its way to and from the disk.
//!
//! Sectors are encrypted one by one, each where it lies, so a power cut leaves the disk as it would without the lock.
//! What BitLocker keeps for itself is never written: three copies of its records, where the keys are, and the place
//! of the first sectors of the volume, as its own boot sector lies over them. Learned from disks Windows has made.

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256, Block};
use sha2::{Digest, Sha256};

/// Why the partition stays locked.
#[derive(Debug, PartialEq)]
pub enum Why {
    /// It is not locked with BitLocker.
    Plain,
    /// Neither the password nor the recovery key is right, or the disk has no such way in.
    Secret,
    /// There is no password on it, only a recovery key, and that is not what was typed.
    OnlyKey,
    /// Windows has not finished with locking or unlocking it.
    Unfinished,
    /// The way of Windows Vista and 7, or one nobody has seen.
    Unknown,
    /// No copy of the records is whole.
    Damaged,
    Disk(String),
}

/// A copy of the records takes so much of the disk.
const RECORDS: usize = 64 << 10;
/// So many passwords, and so many recovery keys, of one disk are tried: a quarter of a minute at most.
const WAYS: usize = 64;
const SIGN: &[u8] = b"-FVE-FS-";
/// Everything on the disk is encrypted. Near it are the places of the records.
const MARK: [u8; 16] = *b"\x3b\xd6\x67\x49\x29\x2e\xd8\x4a\x83\x99\xf6\xa3\x39\xe3\xd0\x01";
/// Windows has stopped half way, or is at it, in either direction. Nothing else on the disk says so: the records tell of a finished one.
const HALF: [u8; 16] = *b"\x3b\x4d\xa8\x92\x80\xdd\x0e\x4d\x9e\x4e\xb1\xe3\x28\x4e\xae\xd8";

pub struct Lock {
    sector: usize,
    key: Aes,
    /// For XTS, the key of the places.
    places: Option<Aes>,
    /// So many first bytes of the volume lie at `moved`.
    first: u64,
    moved: u64,
    /// What BitLocker keeps for itself, from and to.
    pub own: Vec<(u64, u64)>,
    /// All copies of the records are whole and the same. Otherwise the disk is only for reading.
    pub sound: bool,
}

enum Aes {
    Short(Box<Aes128>),
    Long(Box<Aes256>),
}

impl Aes {
    fn new(key: &[u8]) -> Self {
        match key.len() {
            16 => Aes::Short(Box::new(Aes128::new_from_slice(key).unwrap())),
            _ => Aes::Long(Box::new(Aes256::new_from_slice(key).unwrap())),
        }
    }
    fn encrypt(&self, b: &mut [Block]) {
        match self {
            Aes::Short(k) => k.encrypt_blocks(b),
            Aes::Long(k) => k.encrypt_blocks(b),
        }
    }
    fn decrypt(&self, b: &mut [Block]) {
        match self {
            Aes::Short(k) => k.decrypt_blocks(b),
            Aes::Long(k) => k.decrypt_blocks(b),
        }
    }
    fn one(&self, b: u128) -> u128 {
        let mut b = [Block::from(b.to_le_bytes())];
        self.encrypt(&mut b);
        u128::from_le_bytes(b[0].into())
    }
}

fn number<const N: usize>(b: &[u8], at: usize) -> u64 {
    let mut n = [0; 8];
    n[..N].copy_from_slice(&b[at..at + N]);
    u64::from_le_bytes(n)
}

fn xor(a: &mut [u8], b: &[u8]) {
    a.iter_mut().zip(b).for_each(|(a, b)| *a ^= b);
}

fn crc32(b: &[u8]) -> u32 {
    !b.iter().fold(!0, |c, b| {
        (0..8).fold(c ^ u32::from(*b), |c, _| c >> 1 ^ (c & 1) * 0xEDB8_8320)
    })
}

/// The entries of a record: what it is for, of what kind, and the content.
fn entries(mut b: &[u8]) -> Vec<(u64, u64, &[u8])> {
    let mut all = vec![];
    while b.len() >= 8 {
        let size = number::<2>(b, 0) as usize;
        if size < 8 || size > b.len() {
            break;
        }
        all.push((number::<2>(b, 2), number::<2>(b, 4), &b[8..size]));
        b = &b[size..];
    }
    all
}

/// Opens what was sealed with AES-CCM: 12 bytes used once, 16 bytes of the seal, the content. None: another key.
fn unseal(key: &[u8], b: &[u8]) -> Option<Vec<u8>> {
    if b.len() < 28 {
        return None;
    }
    let (key, once, mut out) = (Aes::new(key), &b[..12], b[28..].to_vec());
    let block = |first: u8, last: usize| {
        let mut x = [0; 16];
        x[0] = first;
        x[1..13].copy_from_slice(once);
        x[13..].copy_from_slice(&(last as u32).to_be_bytes()[1..]);
        key.one(u128::from_le_bytes(x)).to_le_bytes()
    };
    for (i, c) in out.chunks_mut(16).enumerate() {
        xor(c, &block(2, i + 1));
    }
    let mut seal = block(0x3A, out.len());
    for c in out.chunks(16) {
        xor(&mut seal, c);
        seal = key.one(u128::from_le_bytes(seal)).to_le_bytes();
    }
    xor(&mut seal, &block(2, 0));
    (seal == b[12..28]).then_some(out)
}

/// Windows makes guessing slow: a million rounds, a quarter of a second.
fn stretch(secret: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut last = [0; 32];
    for n in 0..0x10_0000u64 {
        let h = Sha256::new().chain_update(last).chain_update(secret).chain_update(salt);
        last = h.chain_update(n.to_le_bytes()).finalize().into();
    }
    last
}

/// The 48 digits Windows gives to be kept: eight numbers, each of them divisible by 11. Anything may stand between the digits but letters.
fn recovery(s: &str) -> Option<Vec<u8>> {
    let digits: Vec<u32> = s.chars().filter_map(|c| c.to_digit(10)).collect();
    if digits.len() != 48 || s.chars().any(char::is_alphabetic) {
        return None;
    }
    let mut out = vec![];
    for six in digits.chunks(6) {
        let n = six.iter().fold(0, |n, d| n * 10 + d);
        let n = u16::try_from(n / 11).ok().filter(|_| n % 11 == 0)?;
        out.extend(n.to_le_bytes());
    }
    Some(out)
}

/// A copy of the records, if it is whole.
fn whole(b: &[u8]) -> Option<&[u8]> {
    let size = number::<2>(b, 8) as usize * 16;
    let is = b.starts_with(SIGN)
        && (112..RECORDS - 8).contains(&size)
        && size as u64 + number::<2>(b, size) == RECORDS as u64
        && number::<4>(b, size + 4) as u32 == crc32(&b[..size]);
    is.then(|| &b[..size])
}

impl Lock {
    /// Opens a partition of `size` bytes on a disk with such sectors with a password or a recovery key. Nothing is written.
    pub fn open(
        size: u64,
        sector: u32,
        secret: &str,
        mut read: impl FnMut(u64, &mut [u8]) -> Result<(), String>,
    ) -> Result<Lock, Why> {
        let step = sector as usize;
        let mut boot = vec![0; step.max(512)];
        read(0, &mut boot).map_err(Why::Disk)?;
        // Or the first sectors look like a sound FAT32: an older Windows finds a program there that reads the disk.
        let told = if &boot[3..11] == SIGN { 160 } else { 424 };
        let more = boot[told + 40..told + 56].iter().any(|b| *b != 0);
        match &boot[told..told + 16] {
            m if *m == HALF => return Err(Why::Unfinished),
            m if *m == MARK && told == 160 && more => return Err(Why::Unfinished),
            m if *m == MARK => {}
            _ if told == 160 => return Err(Why::Unknown),
            _ => return Err(Why::Plain),
        }
        // exFAT keeps zero there.
        if ![0, sector.into()].contains(&number::<2>(&boot, 11)) {
            return Err(Why::Unknown);
        }
        let inside = |at: u64, len: u64| at % sector as u64 == 0 && at.checked_add(len).is_some_and(|e| e <= size);
        let places = [told + 16, told + 24, told + 32].map(|at| number::<8>(&boot, at));
        let mut copies = vec![];
        for at in places.into_iter().filter(|at| inside(*at, RECORDS as u64)) {
            let mut b = vec![0; RECORDS];
            read(at, &mut b).map_err(Why::Disk)?;
            copies.extend(whole(&b).map(<[u8]>::to_vec));
        }
        let r = copies.first().ok_or(Why::Damaged)?;
        let n = |at| number::<8>(r, at);
        let (first, moved) = (number::<4>(r, 28) * u64::from(sector), n(56));
        if number::<2>(r, 10) != 2 {
            return Err(Why::Unknown);
        }
        if (number::<2>(r, 12), number::<2>(r, 14)) != (4, 4) || n(16) < size / step as u64 * step as u64 {
            return Err(Why::Unfinished);
        }
        let end = 64 + number::<4>(r, 64) as usize;
        let known = [n(32), n(40), n(48)] == places && first > 0 && inside(moved, first) && moved >= first;
        if !known || !(112..=r.len()).contains(&end) {
            return Err(Why::Damaged);
        }
        let all = entries(&r[112..end]);
        let (long, xts) = match number::<2>(r, 100) {
            0x8002 => (16, false),
            0x8003 => (32, false),
            0x8004 => (16, true),
            0x8005 => (32, true),
            _ => return Err(Why::Unknown),
        };

        let password: Vec<u8> = secret.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let ways = [
            (0x0800, recovery(secret).map(|k| Sha256::digest(k))),
            (0x2000, Some(Sha256::digest(Sha256::digest(password)))),
        ];
        let opened = || {
            ways.iter().find_map(|(kind, secret)| {
                let mine = all
                    .iter()
                    .filter(|(what, _, b)| *what == 2 && b.len() > 28 && number::<2>(b, 26) == *kind);
                // Each of them takes a quarter of a second, and damaged records may hold hundreds.
                mine.take(WAYS)
                    .filter_map(|(_, _, b)| {
                        let parts = entries(&b[28..]);
                        let salt = parts.iter().find(|p| p.1 == 3 && p.2.len() >= 20)?.2;
                        let sealed = parts.iter().find(|p| p.1 == 5)?.2;
                        unseal(&stretch(secret.as_ref()?, &salt[4..20]), sealed)
                    })
                    .next()
            })
        };
        // Windows pauses the lock for updates, or has not been given any password yet: the key lies open beside the others.
        let open = || {
            let mine = all
                .iter()
                .find(|(what, _, b)| *what == 2 && b.len() > 28 && number::<2>(b, 26) == 0)?;
            let parts = entries(&mine.2[28..]);
            let key = parts.iter().find(|p| p.1 == 1 && p.2.len() == 36)?.2;
            unseal(&key[4..], parts.iter().find(|p| p.1 == 5)?.2)
        };
        let has = |kind| {
            all.iter()
                .any(|(what, _, b)| *what == 2 && b.len() > 28 && number::<2>(b, 26) == kind)
        };
        // So many digits are the key with a slip in it.
        let digits = secret.chars().filter(char::is_ascii_digit).count();
        let why = if has(0x0800) && !has(0x2000) && digits < 40 {
            Why::OnlyKey
        } else {
            Why::Secret
        };
        let main = open().or_else(opened).ok_or(why)?;
        let sealed = all
            .iter()
            .find(|(what, kind, _)| (*what, *kind) == (3, 5))
            .ok_or(Why::Damaged)?
            .2;
        let main = main.get(12..44).ok_or(Why::Damaged)?;
        let key = unseal(main, sealed).ok_or(Why::Damaged)?;
        let key = key.get(12..12 + long * (1 + xts as usize)).ok_or(Why::Damaged)?;
        let mut own: Vec<_> = places.iter().map(|at| (*at, at + RECORDS as u64)).collect();
        own.push((moved, moved + first));
        Ok(Lock {
            sector: step,
            key: Aes::new(&key[..long]),
            places: xts.then(|| Aes::new(&key[long..])),
            first,
            moved,
            own,
            sound: copies.len() == 3 && copies.iter().all(|c| c == r),
        })
    }

    /// One sector, in place; `at` is where it lies on the partition.
    fn turn(&self, at: u64, data: &mut [u8], encrypt: bool) {
        let (b, _) = Block::slice_as_chunks_mut(data);
        if let Some(places) = &self.places {
            let first = places.one(u128::from(at / self.sector as u64));
            let mask = |b: &mut [Block]| {
                b.iter_mut().fold(first, |x, b| {
                    *b = (u128::from_le_bytes((*b).into()) ^ x).to_le_bytes().into();
                    x << 1 ^ (x >> 127) * 0x87
                });
            };
            mask(b);
            if encrypt {
                self.key.encrypt(b);
            } else {
                self.key.decrypt(b);
            }
            mask(b);
            return;
        }
        let mut last = Block::from(self.key.one(at.into()).to_le_bytes());
        if encrypt {
            for b in b {
                xor(b, &last);
                self.key.encrypt(std::slice::from_mut(b));
                last = *b;
            }
        } else {
            let was = b.to_vec();
            self.key.decrypt(b);
            for (b, was) in b.iter_mut().zip(was) {
                xor(b, &last);
                last = was;
            }
        }
    }

    /// Where the part of the volume from `at` lies, and how much of it lies there in a row.
    fn place(&self, at: u64, len: usize) -> (u64, usize) {
        match self.first.checked_sub(at) {
            Some(left @ 1..) => (self.moved + at, len.min(left as usize)),
            _ => (at, len),
        }
    }

    fn check(&self, at: u64, len: usize) -> Result<(), String> {
        match at % self.sector as u64 == 0 && len.is_multiple_of(self.sector) {
            true => Ok(()),
            false => Err(format!("{len} bytes at {at} are not whole sectors")),
        }
    }

    /// Reads whole sectors of the volume; `raw` reads the partition.
    pub fn read(
        &self,
        mut at: u64,
        mut buf: &mut [u8],
        mut raw: impl FnMut(u64, &mut [u8]) -> Result<(), String>,
    ) -> Result<(), String> {
        self.check(at, buf.len())?;
        while !buf.is_empty() {
            let (from, len) = self.place(at, buf.len());
            let (now, rest) = buf.split_at_mut(len);
            raw(from, now)?;
            for (i, s) in now.chunks_mut(self.sector).enumerate() {
                self.turn(from + (i * self.sector) as u64, s, false);
            }
            (at, buf) = (at + len as u64, rest);
        }
        Ok(())
    }

    /// Writes whole sectors of the volume; `raw` writes to the partition. What BitLocker keeps for itself is refused before anything is written.
    pub fn write(
        &self,
        mut at: u64,
        buf: &[u8],
        mut raw: impl FnMut(u64, &[u8]) -> Result<(), String>,
    ) -> Result<(), String> {
        self.check(at, buf.len())?;
        let end = at + buf.len() as u64;
        if !self.sound || self.own.iter().any(|(a, b)| at < *b && *a < end) {
            return Err(format!("BitLocker keeps its own among {} bytes at {at}", buf.len()));
        }
        let mut all = buf.to_vec();
        let mut left = &mut all[..];
        while !left.is_empty() {
            let (to, len) = self.place(at, left.len());
            let (now, rest) = left.split_at_mut(len);
            for (i, s) in now.chunks_mut(self.sector).enumerate() {
                self.turn(to + (i * self.sector) as u64, s, true);
            }
            raw(to, now)?;
            (at, left) = (at + len as u64, rest);
        }
        Ok(())
    }
}
