//! The calls about the size of a volume.

use super::on;
use crate::resize::Resized;
use fs_ntfs::error::Error;
use std::ffi::{c_char, c_int, c_void};

/// How small the volume may become, from `wanted` on, and how large it is, lengths of its partition; `wall`: a `Wall`.
///
/// # Safety
/// There is room for all the numbers.
#[no_mangle]
pub unsafe extern "C" fn disks_room_ntfs(
    volume: *mut c_void,
    wanted: u64,
    least: *mut u64,
    now: *mut u64,
    most: *mut u64,
    wall: *mut c_int,
    message: *mut c_char,
    room: usize,
) -> c_int {
    on(volume, message, room, |v| {
        let r = v.room(wanted)?;
        (*least, *now, *most, *wall) = (r.least, r.now, r.most, r.wall as c_int);
        Ok(())
    })
}

/// See `Volume::resize`. ECANCELED if `told` has stopped it, EBADMSG if a file cannot be read: then `message` is its path. EILSEQ if
/// the disk does not keep what is written.
///
/// # Safety
/// `told` takes `context`.
#[no_mangle]
pub unsafe extern "C" fn disks_resize_ntfs(
    volume: *mut c_void,
    size: u64,
    context: *mut c_void,
    told: extern "C" fn(*mut c_void, u64, u64) -> bool,
    message: *mut c_char,
    room: usize,
) -> c_int {
    let mut code = 0;
    let done = on(volume, message, room, |v| {
        match v.resize(size, &mut |done, all| told(context, done, all))? {
            Resized::Done(_) => return Ok(()),
            Resized::Stopped => code = libc::ECANCELED,
            Resized::Spoiled => code = libc::EILSEQ,
            Resized::Unread(path) => {
                code = libc::EBADMSG;
                return Err(Error::io(path));
            }
        }
        Ok(())
    });
    if code != 0 {
        code
    } else {
        done
    }
}
