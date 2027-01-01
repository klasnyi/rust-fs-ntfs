//! The key of a partition locked with BitLocker, for Swift.

use super::{guard, work, Device};
use crate::lock::{Lock, Why};
use fs_ntfs::error::Error;
use std::ffi::{c_char, c_int, c_void, CStr};
use std::fs::File;
use std::mem::ManuallyDrop;
use std::os::fd::FromRawFd;
use std::sync::Arc;

/// See disks.h.
///
/// # Safety
/// `secret` is a C string in UTF-8, `lock` has room for a pointer, `message` for `room` bytes.
#[no_mangle]
pub unsafe extern "C" fn disks_unlock(
    fd: c_int,
    at: u64,
    size: u64,
    sector: u32,
    secret: *const c_char,
    lock: *mut *mut c_void,
    message: *mut c_char,
    room: usize,
) -> c_int {
    let mut why = None;
    let code = work(fd, at, size, secret, message, room, |device, _| {
        // Not as `work` gives it: a secret that is not UTF-8 must not become another one.
        let secret = CStr::from_ptr(secret).to_str().unwrap_or("");
        match Lock::open(size, sector, secret, |at, b| device.take(at, b)) {
            Ok(l) => *lock = Box::into_raw(Box::new(Arc::new(l))).cast(),
            Err(e) => {
                let said = format!("{e:?}");
                why = Some(e);
                return Err(Error::io(said));
            }
        }
        Ok(())
    });
    match why {
        Some(Why::Plain) => libc::EFTYPE,
        Some(Why::Secret) => libc::EAUTH,
        Some(Why::OnlyKey) => libc::ENEEDAUTH,
        Some(Why::Unfinished) => libc::EBUSY,
        Some(Why::Unknown) => libc::ENOTSUP,
        Some(Why::Damaged) => libc::EILSEQ,
        Some(Why::Disk(_)) | None => code,
    }
}

/// See disks.h.
///
/// # Safety
/// `lock` is from `disks_unlock`, `to` has room for `count` bytes, `message` for `room`.
#[no_mangle]
pub unsafe extern "C" fn disks_read_locked(
    lock: *const c_void,
    fd: c_int,
    at: u64,
    offset: u64,
    to: *mut u8,
    count: usize,
    message: *mut c_char,
    room: usize,
) -> c_int {
    guard(message, room, || {
        let (file, lock) = (ManuallyDrop::new(File::from_raw_fd(fd)), &*lock.cast::<Arc<Lock>>());
        let device = Device { file, at, lock: None };
        lock.read(offset, std::slice::from_raw_parts_mut(to, count), |at, b| {
            device.take(at, b)
        })?;
        Ok(())
    })
}

/// # Safety
/// `lock` is from `disks_unlock` and is not used any more.
#[no_mangle]
pub unsafe extern "C" fn disks_forget_lock(lock: *mut c_void) {
    drop(Box::from_raw(lock.cast::<Arc<Lock>>()));
}
