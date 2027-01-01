//! A partition the system has opened for us, and what Swift calls.

use crate::disk::{Disk, Raw};
use crate::lock::Lock;
use crate::open::OnlyRead;
use crate::plain::Plain;
use crate::volume::{Id, Volume, ROOT};
use fs_ntfs::error::Error;
use std::ffi::{c_char, c_int, c_void, CStr};
use std::fs::File;
use std::mem::ManuallyDrop;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::sync::Arc;

mod files;
mod locked;
mod resize;

struct Device {
    file: ManuallyDrop<File>,
    /// Where the partition starts, when the whole disk is open.
    at: u64,
    /// The partition is locked with BitLocker.
    lock: Option<Arc<Lock>>,
}

impl Device {
    fn take(&self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        self.file
            .read_exact_at(buf, self.at + offset)
            .map_err(|e| format!("read: {e}"))
    }
    fn send(&self, offset: u64, buf: &[u8]) -> Result<(), String> {
        self.file
            .write_all_at(buf, self.at + offset)
            .map_err(|e| format!("write: {e}"))
    }
}

/// Everything written so far is on the disk before what is written next, or, with `end`, now.
pub fn flush(file: &File, end: bool) -> Result<(), String> {
    // DKIOCSYNCHRONIZE from <sys/disk.h>, for the whole disk; 2 asks for a barrier only.
    let what = [0u64, 0, if end { 0 } else { 2 }];
    match unsafe { libc::ioctl(file.as_raw_fd(), 0x8018_6416, &what) } {
        -1 => Err(format!("flush: {}", std::io::Error::last_os_error())),
        _ => Ok(()),
    }
}

impl Raw for Device {
    fn read(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        match &self.lock {
            Some(l) => l.read(offset, buf, |at, b| self.take(at, b)),
            None => self.take(offset, buf),
        }
    }
    fn write(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
        match &self.lock {
            Some(l) => l.write(offset, buf, |at, b| self.send(at, b)),
            None => self.send(offset, buf),
        }
    }
    fn barrier(&mut self) -> Result<(), String> {
        flush(&self.file, true)
    }
    fn own(&self) -> &[(u64, u64)] {
        self.lock.as_ref().map_or(&[], |l| &l.own)
    }
}

/// How long the open disk or partition is; an error for anything that is not a disk.
fn size(file: &File) -> Result<u64, String> {
    let (mut block, mut count) = (0u32, 0u64);
    // DKIOCGETBLOCKSIZE and DKIOCGETBLOCKCOUNT from <sys/disk.h>.
    let done = unsafe {
        libc::ioctl(file.as_raw_fd(), 0x4004_6418, &mut block) == 0
            && libc::ioctl(file.as_raw_fd(), 0x4008_6419, &mut count) == 0
    };
    match done {
        true => Ok(u64::from(block) * count),
        false => Err(format!("not a disk: {}", std::io::Error::last_os_error())),
    }
}

/// Formats a partition, `size` bytes long. `fd` is open for reading and writing: the partition
/// itself, and `at` is 0, or the whole disk, and the partition starts at `at`. 0: done. Otherwise
/// a number from errno.h, and `message` says why, cut to `room` bytes with the closing zero. `fd`
/// stays open.
///
/// # Safety
/// `label` is a C string in UTF-8; `message` has room for `room` bytes.
#[no_mangle]
pub unsafe extern "C" fn disks_format_ntfs(
    fd: c_int,
    at: u64,
    size: u64,
    sector: u32,
    label: *const c_char,
    message: *mut c_char,
    room: usize,
) -> c_int {
    work(fd, at, size, label, message, room, |device, label| {
        crate::format::format(device, size, sector, label)
    })
}

/// Gives the NTFS volume another name. The rest is as for `disks_format_ntfs`.
///
/// # Safety
/// As for `disks_format_ntfs`.
#[no_mangle]
pub unsafe extern "C" fn disks_label_ntfs(
    fd: c_int,
    size: u64,
    sector: u32,
    label: *const c_char,
    message: *mut c_char,
    room: usize,
) -> c_int {
    work(fd, 0, size, label, message, room, |device, label| {
        let mut volume = Volume::open(Disk::new(device, size, sector)?, true)?;
        volume.set_label(label)?;
        volume.close()
    })
}

/// What Swift holds between its calls.
struct Open<R: Raw> {
    volume: Kept<R>,
    /// The engine has stopped in the middle of something: what waits is not whole and never goes to the disk.
    stopped: bool,
}

enum Kept<R: Raw> {
    Ntfs(Volume<R>),
    /// exFAT or FAT.
    Plain(Plain<R>),
}

impl<R: Raw> Open<R> {
    fn act(&mut self, act: impl FnOnce(&mut Kept<R>) -> Result<(), Error>) -> Result<(), Error> {
        if self.stopped {
            return Err(Error::io("the engine has stopped"));
        }
        self.stopped = true; // and stays so if the engine does not come back
        let done = act(&mut self.volume);
        self.stopped = false;
        if let (Err(_), Kept::Ntfs(v)) = (&done, &mut self.volume) {
            // It may have failed half way through finding out where things are.
            v.forget_all();
        }
        done
    }
}

/// 0 is the root of the disk.
fn item(id: u64) -> Id {
    if id == 0 {
        ROOT
    } else {
        id
    }
}

/// Opens the partition, NTFS, exFAT or FAT; `at` as for `disks_format_ntfs`. `fd` has to stay open until `disks_close_ntfs`. Without `writable`
/// nothing is ever written to it; `only_read` gets 0 or an `OnlyRead`. `lock` is null, or from `disks_unlock` for this partition.
///
/// # Safety
/// `volume` has room for a pointer, `only_read` for a number, `message` for `room` bytes.
#[no_mangle]
pub unsafe extern "C" fn disks_open_ntfs(
    fd: c_int,
    at: u64,
    size: u64,
    sector: u32,
    writable: bool,
    lock: *const c_void,
    volume: *mut *mut c_void,
    only_read: *mut c_int,
    message: *mut c_char,
    room: usize,
) -> c_int {
    work(fd, at, size, c"".as_ptr(), message, room, |_, _| {
        let lock = lock.cast::<Arc<Lock>>().as_ref();
        let device = || Device {
            file: ManuallyDrop::new(File::from_raw_fd(fd)),
            at,
            lock: lock.cloned(),
        };
        let disk = || Ok(Disk::new(device(), size, sector)?);
        // The copies of what BitLocker keeps differ: whoever writes to such a disk may be the last one to open it.
        let sound = lock.is_none_or(|l| l.sound);
        let mut boot = vec![0; (sector as usize).max(512)];
        device().read(0, &mut boot)?;
        let (opened, mut why) = if Plain::<Device>::is(&boot) {
            let about = device().file.metadata().map_err(|e| Error::io(e.to_string()))?;
            let number = about.rdev() << 32 ^ about.ino() ^ at;
            let (v, why) = Plain::open(device(), size, sector, writable && sound, number)?;
            (Kept::Plain(v), why)
        } else {
            let (v, why) = match writable && sound {
                true => Volume::open_as_it_may(disk)?,
                false => Volume::open_to_read(disk)?,
            };
            (Kept::Ntfs(v), why)
        };
        if !sound {
            why = Some(OnlyRead::LockDamaged);
        }
        *only_read = why.map_or(0, |w| w as c_int);
        *volume = Box::into_raw(Box::new(Open {
            volume: opened,
            stopped: false,
        }))
        .cast();
        Ok(())
    })
}

/// # Safety
/// `volume` is not used after this, whatever the answer is.
#[no_mangle]
pub unsafe extern "C" fn disks_close_ntfs(volume: *mut c_void, message: *mut c_char, room: usize) -> c_int {
    let done = either(volume, message, room, |v| v.close(), |v| v.close());
    drop(Box::from_raw(volume.cast::<Open<Device>>()));
    done
}

unsafe fn text<'a>(name: *const c_char) -> Result<&'a str, Error> {
    let name = CStr::from_ptr(name).to_str();
    name.map_err(|_| Error::invalid("the name is not UTF-8"))
}

unsafe fn on(
    volume: *mut c_void,
    message: *mut c_char,
    room: usize,
    act: impl FnOnce(&mut Volume<Device>) -> Result<(), Error>,
) -> c_int {
    either(volume, message, room, act, |_| {
        Err(Error::refused("only NTFS can do that"))
    })
}

unsafe fn either(
    volume: *mut c_void,
    message: *mut c_char,
    room: usize,
    ntfs: impl FnOnce(&mut Volume<Device>) -> Result<(), Error>,
    plain: impl FnOnce(&mut Plain<Device>) -> Result<(), Error>,
) -> c_int {
    let open = &mut *volume.cast::<Open<Device>>();
    guard(message, room, || {
        open.act(|v| match v {
            Kept::Ntfs(v) => ntfs(v),
            Kept::Plain(v) => plain(v),
        })
    })
}

unsafe fn work(
    fd: c_int,
    at: u64,
    size: u64,
    label: *const c_char,
    message: *mut c_char,
    room: usize,
    act: impl FnOnce(Device, &str) -> Result<(), Error>,
) -> c_int {
    let label = CStr::from_ptr(label).to_string_lossy();
    let file = ManuallyDrop::new(File::from_raw_fd(fd));
    guard(message, room, || match self::size(&file)? {
        n if at == 0 && n != size || at.checked_add(size).is_none_or(|end| end > n) => {
            Err(format!("{size} bytes at {at} are not a partition: {n} are open").into())
        }
        _ => act(Device { file, at, lock: None }, &label),
    })
}

/// Runs the engine. What went wrong, a panic as well, goes to `message`, and its number from errno.h back.
unsafe fn guard(message: *mut c_char, room: usize, act: impl FnOnce() -> Result<(), Error>) -> c_int {
    let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(act));
    let why = match done {
        Ok(Ok(())) => return 0,
        Ok(Err(why)) => why,
        Err(_) => Error::io("the engine has stopped"),
    };
    if room > 0 {
        let n = why.floor_char_boundary(room - 1);
        std::ptr::copy_nonoverlapping(why.as_ptr(), message.cast(), n);
        *message.add(n) = 0;
    }
    why.errno()
}

#[cfg(test)]
mod tests {
    use super::files::{to_disk, to_swift};
    use super::*;
    use std::sync::{Arc, Mutex};

    const SIZE: u64 = 16 << 20;

    #[derive(Clone)]
    struct Ram(Arc<Mutex<Vec<u8>>>);
    impl Raw for Ram {
        fn read(&mut self, o: u64, b: &mut [u8]) -> Result<(), String> {
            b.copy_from_slice(&self.0.lock().unwrap()[o as usize..o as usize + b.len()]);
            Ok(())
        }
        fn write(&mut self, o: u64, b: &[u8]) -> Result<(), String> {
            self.0.lock().unwrap()[o as usize..o as usize + b.len()].copy_from_slice(b);
            Ok(())
        }
        fn barrier(&mut self) -> Result<(), String> {
            Ok(())
        }
    }

    fn ntfs(v: &mut Kept<Ram>) -> &mut Volume<Ram> {
        match v {
            Kept::Ntfs(v) => v,
            Kept::Plain(_) => unreachable!("it was formatted as NTFS"),
        }
    }

    fn open() -> (Open<Ram>, Ram) {
        let r = Ram(Arc::new(Mutex::new(vec![0; SIZE as usize])));
        crate::format::format(r.clone(), SIZE, 512, "").unwrap();
        let volume = Volume::open(Disk::new(r.clone(), SIZE, 512).unwrap(), true).unwrap();
        (
            Open {
                volume: Kept::Ntfs(volume),
                stopped: false,
            },
            r,
        )
    }

    #[test]
    fn after_the_engine_has_stopped_nothing_goes_to_the_disk() {
        let (mut o, r) = open();
        o.act(|v| ntfs(v).create(ROOT, "a", false).map(|_| ())).unwrap();
        let was = r.0.lock().unwrap().clone();
        let mut message = [0; 64];
        let done = unsafe {
            guard(message.as_mut_ptr(), message.len(), || {
                o.act(|v| {
                    ntfs(v).create(ROOT, "b", false)?;
                    panic!("as if the engine had an error in it")
                })
            })
        };
        assert_eq!(done, libc::EIO);
        assert!(o.act(|v| ntfs(v).sync()).is_err());
        assert!(o.act(|v| ntfs(v).close()).is_err(), "it must not be called closed");
        assert!(*r.0.lock().unwrap() == was);
    }

    #[test]
    fn dates_go_there_and_back() {
        for ns in [
            0,
            1_700_000_000_123_456_700,
            -11_644_473_600 * 100_000_000,
            i64::MIN + 8,
        ] {
            assert!((to_swift(to_disk(ns)) - ns).abs() < 100, "{ns}");
        }
        assert_eq!(to_disk(0), 116_444_736_000_000_000);
        assert_eq!((to_swift(0), to_swift(u64::MAX)), (i64::MIN, i64::MAX));
    }
}
