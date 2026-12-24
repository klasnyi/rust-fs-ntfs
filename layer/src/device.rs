//! A partition the system has opened for us, and what Swift calls.

use crate::disk::{Disk, Raw};
use crate::volume::Volume;
use fs_ntfs::error::Error;
use std::ffi::{c_char, c_int, CStr};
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
    let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match self::size(&file)? {
        n if at == 0 && n != size || at.checked_add(size).is_none_or(|end| end > n) => {
            Err(format!("{size} bytes at {at} are not a partition: {n} are open"))
        }
        _ => act(Device { file, at }, &label).map_err(|e| e.to_string()),
    }));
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
