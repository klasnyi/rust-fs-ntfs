//! A partition the system has opened for us, and what Swift calls.

use crate::disk::{Disk, Raw};
use crate::volume::{Volume, ROOT};
use fs_ntfs::error::Error;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::fs::File;
use std::mem::ManuallyDrop;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::FileExt;

struct Device {
    file: ManuallyDrop<File>,
    /// Where the partition starts, when the whole disk is open.
    at: u64,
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
        self.file
            .read_exact_at(buf, self.at + offset)
            .map_err(|e| format!("read: {e}"))
    }
    fn write(&mut self, offset: u64, buf: &[u8]) -> Result<(), String> {
        self.file
            .write_all_at(buf, self.at + offset)
            .map_err(|e| format!("write: {e}"))
    }
    fn barrier(&mut self) -> Result<(), String> {
        flush(&self.file, true)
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
/// itself, and `at` is 0, or the whole disk, and the partition starts at `at`. 0: done. 1: not
/// done, and `message` says why, cut to `room` bytes with the closing zero. `fd` stays open.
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

/// Opens the NTFS partition to look at what is on it; null: `message` says why not. `fd` has to
/// stay open until `disks_close_ntfs`, and nothing is ever written to it.
///
/// # Safety
/// `message` has room for `room` bytes.
#[no_mangle]
pub unsafe extern "C" fn disks_open_ntfs(
    fd: c_int,
    size: u64,
    sector: u32,
    message: *mut c_char,
    room: usize,
) -> *mut c_void {
    let mut open = std::ptr::null_mut();
    work(fd, 0, size, c"".as_ptr(), message, room, |device, _| {
        let volume = Volume::open(Disk::new(device, size, sector)?, false)?;
        open = Box::into_raw(Box::new(volume)).cast();
        Ok(())
    });
    open
}

/// One name in a folder: `kind` is 0 for a file and 1 for a folder, with 2 added if Windows keeps
/// something else in place of the content, and 4 if it is encrypted; `streams`: how many named
/// streams it has, but for the mark «from the internet».
type Each = unsafe extern "C" fn(
    context: *mut c_void,
    name: *const c_char,
    record: u64,
    size: u64,
    kind: c_int,
    streams: c_int,
);

/// Every name in the folder with this record, 0 for the root of the disk. 0: done, 1: `message`
/// says why not.
///
/// # Safety
/// `volume` is from `disks_open_ntfs`; `message` has room for `room` bytes.
#[no_mangle]
pub unsafe extern "C" fn disks_list_ntfs(
    volume: *mut c_void,
    folder: u64,
    context: *mut c_void,
    each: Each,
    message: *mut c_char,
    room: usize,
) -> c_int {
    let volume = &mut *volume.cast::<Volume<Device>>();
    guard(message, room, || {
        let folder = if folder == 0 { ROOT } else { folder };
        let mut wrong = false;
        let looked = volume.look(folder, |i| match CString::new(i.name) {
            Ok(name) => {
                let kind = i.is_dir as c_int | (i.replaced as c_int) << 1 | (i.encrypted as c_int) << 2;
                each(context, name.as_ptr(), i.record, i.size, kind, i.streams as c_int)
            }
            Err(_) => wrong = true,
        });
        match looked {
            Ok(()) if wrong => Err("a name with a zero in it".into()),
            looked => looked.map_err(|e| e.to_string()),
        }
    })
}

/// # Safety
/// `volume` is from `disks_open_ntfs` and is not used after this.
#[no_mangle]
pub unsafe extern "C" fn disks_close_ntfs(volume: *mut c_void) {
    drop(Box::from_raw(volume.cast::<Volume<Device>>()));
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
            Err(format!("{size} bytes at {at} are not a partition: {n} are open"))
        }
        _ => act(Device { file, at }, &label).map_err(|e| e.to_string()),
    })
}

/// Runs the engine; what went wrong, a panic as well, goes to `message`.
unsafe fn guard(message: *mut c_char, room: usize, act: impl FnOnce() -> Result<(), String>) -> c_int {
    let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(act));
    let why = match done {
        Ok(Ok(())) => return 0,
        Ok(Err(why)) => why,
        Err(_) => "the engine stopped".into(),
    };
    if room > 0 {
        let n = why.floor_char_boundary(room - 1);
        std::ptr::copy_nonoverlapping(why.as_ptr(), message.cast(), n);
        *message.add(n) = 0;
    }
    1
}
