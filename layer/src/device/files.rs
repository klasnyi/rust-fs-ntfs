//! Files and folders of an open partition, for Swift.

use super::{either, guard, item, on, text, Device, Kept, Open};
use fs_ntfs::error::Error;
use fs_ntfs::write::FileTimes;
use std::ffi::{c_char, c_int, c_void, CString};

/// What is told of a name in a folder, see disks.h.
#[repr(C)]
pub struct Item {
    name: *const c_char,
    id: u64,
    size: u64,
    created: i64,
    modified: i64,
    kind: c_int,
    streams: c_int,
}

/// 100 ns since 1601 on the disk, nanoseconds since 1970 for Swift.
const EPOCH: i128 = 116_444_736_000_000_000;
pub(super) fn to_swift(nt: u64) -> i64 {
    ((i128::from(nt) - EPOCH) * 100).clamp(i64::MIN.into(), i64::MAX.into()) as i64
}
pub(super) fn to_disk(ns: i64) -> u64 {
    (i128::from(ns).div_euclid(100) + EPOCH) as u64
}

/// # Safety
/// `volume` is from `disks_open_ntfs`, `message` has room for `room` bytes; so it is for all that follow.
#[no_mangle]
pub unsafe extern "C" fn disks_list_ntfs(
    volume: *mut c_void,
    folder: u64,
    context: *mut c_void,
    each: unsafe extern "C" fn(context: *mut c_void, item: *const Item),
    message: *mut c_char,
    room: usize,
) -> c_int {
    let wrong = std::cell::Cell::new(false);
    let tell = |name: String, mut item: Item| match CString::new(name) {
        Ok(name) => {
            item.name = name.as_ptr();
            each(context, &item)
        }
        Err(_) => wrong.set(true),
    };
    guard(message, room, || {
        (*volume.cast::<Open<Device>>()).act(|v| match v {
            Kept::Ntfs(v) => v.look(item(folder), |i| {
                let item = Item {
                    name: std::ptr::null(),
                    id: i.id,
                    size: i.size,
                    created: to_swift(i.created),
                    modified: to_swift(i.modified),
                    kind: i.is_dir as c_int | (i.replaced as c_int) << 1 | (i.encrypted as c_int) << 2,
                    streams: i.streams as c_int,
                };
                tell(i.name, item)
            }),
            Kept::Plain(v) => v.look(folder, |id, e| {
                let item = Item {
                    name: std::ptr::null(),
                    id,
                    size: e.size,
                    created: e.created,
                    modified: e.modified,
                    kind: e.is_folder as c_int | (e.encrypted as c_int) << 2,
                    streams: 0,
                };
                tell(e.name, item)
            }),
        })?;
        match wrong.get() {
            true => Err(Error::io("a name with a zero in it")),
            false => Ok(()),
        }
    })
}

/// # Safety
/// `name` is a C string, `id` has room for a number.
#[no_mangle]
pub unsafe extern "C" fn disks_create_ntfs(
    volume: *mut c_void,
    folder: u64,
    name: *const c_char,
    is_folder: bool,
    id: *mut u64,
    message: *mut c_char,
    room: usize,
) -> c_int {
    either(
        volume,
        message,
        room,
        |v| {
            v.recall(&[item(folder)])?;
            *id = v.create(item(folder), text(name)?, is_folder)?;
            Ok(())
        },
        |v| {
            *id = v.create(folder, text(name)?, is_folder)?;
            Ok(())
        },
    )
}

/// # Safety
/// `to` has room for `count` bytes, `got` for a number.
#[no_mangle]
pub unsafe extern "C" fn disks_read_ntfs(
    volume: *mut c_void,
    file: u64,
    at: u64,
    to: *mut c_void,
    count: usize,
    got: *mut usize,
    message: *mut c_char,
    room: usize,
) -> c_int {
    either(
        volume,
        message,
        room,
        |v| {
            *got = v.read(file, at, std::slice::from_raw_parts_mut(to.cast(), count))?;
            Ok(())
        },
        |v| {
            *got = v.read(file, at, std::slice::from_raw_parts_mut(to.cast(), count))?;
            Ok(())
        },
    )
}

/// # Safety
/// `from` has `count` bytes.
#[no_mangle]
pub unsafe extern "C" fn disks_write_ntfs(
    volume: *mut c_void,
    file: u64,
    at: u64,
    from: *const c_void,
    count: usize,
    message: *mut c_char,
    room: usize,
) -> c_int {
    either(
        volume,
        message,
        room,
        |v| {
            v.recall(&[file])?;
            v.write(file, at, std::slice::from_raw_parts(from.cast(), count))
        },
        |v| v.write(file, at, std::slice::from_raw_parts(from.cast(), count)),
    )
}

/// # Safety
/// As for all.
#[no_mangle]
pub unsafe extern "C" fn disks_date_ntfs(
    volume: *mut c_void,
    id: u64,
    created: i64,
    modified: i64,
    message: *mut c_char,
    room: usize,
) -> c_int {
    let times = FileTimes {
        creation: Some(to_disk(created)),
        modification: Some(to_disk(modified)),
        ..Default::default()
    };
    either(
        volume,
        message,
        room,
        |v| v.set_times(item(id), times),
        |v| v.set_times(id, created, modified),
    )
}

/// # Safety
/// `name` is a C string.
#[no_mangle]
pub unsafe extern "C" fn disks_remove_ntfs(
    volume: *mut c_void,
    folder: u64,
    name: *const c_char,
    message: *mut c_char,
    room: usize,
) -> c_int {
    either(
        volume,
        message,
        room,
        |v| {
            v.recall(&[item(folder)])?;
            v.remove(item(folder), text(name)?)
        },
        |v| v.remove(folder, text(name)?),
    )
}

/// # Safety
/// `name` and `new` are C strings.
#[no_mangle]
pub unsafe extern "C" fn disks_move_ntfs(
    volume: *mut c_void,
    folder: u64,
    name: *const c_char,
    to: u64,
    new: *const c_char,
    replace: bool,
    message: *mut c_char,
    room: usize,
) -> c_int {
    either(
        volume,
        message,
        room,
        |v| {
            v.recall(&[item(folder), item(to)])?;
            v.rename(item(folder), text(name)?, item(to), text(new)?, replace)
        },
        |v| v.rename(folder, text(name)?, to, text(new)?, replace),
    )
}

/// # Safety
/// `free` has room for a number.
#[no_mangle]
pub unsafe extern "C" fn disks_free_ntfs(
    volume: *mut c_void,
    free: *mut u64,
    message: *mut c_char,
    room: usize,
) -> c_int {
    either(
        volume,
        message,
        room,
        |v| {
            *free = v.info()?.free;
            Ok(())
        },
        |v| {
            *free = v.free()?;
            Ok(())
        },
    )
}

/// # Safety
/// As for all.
#[no_mangle]
pub unsafe extern "C" fn disks_sync_ntfs(volume: *mut c_void, message: *mut c_char, room: usize) -> c_int {
    either(volume, message, room, |v| v.sync(), |v| v.sync())
}

/// # Safety
/// As for all.
#[no_mangle]
pub unsafe extern "C" fn disks_rest_ntfs(volume: *mut c_void, message: *mut c_char, room: usize) -> c_int {
    either(volume, message, room, |v| v.close(), |v| v.rest())
}

/// # Safety
/// `name` is a C string, `to` has room for `count` bytes, `got` for a number.
#[no_mangle]
pub unsafe extern "C" fn disks_attribute_ntfs(
    volume: *mut c_void,
    id: u64,
    name: *const c_char,
    to: *mut c_void,
    count: usize,
    got: *mut usize,
    message: *mut c_char,
    room: usize,
) -> c_int {
    either(
        volume,
        message,
        room,
        |v| {
            let to = std::slice::from_raw_parts_mut(to.cast(), count);
            *got = v.read_attribute(item(id), text(name)?, to)?;
            Ok(())
        },
        |_| Err(Error::not_found("this format has no attributes")),
    )
}

/// # Safety
/// `name` is a C string, `from` has `count` bytes.
#[no_mangle]
pub unsafe extern "C" fn disks_set_attribute_ntfs(
    volume: *mut c_void,
    id: u64,
    name: *const c_char,
    from: *const c_void,
    count: usize,
    message: *mut c_char,
    room: usize,
) -> c_int {
    on(volume, message, room, |v| {
        v.recall(&[item(id)])?;
        // There is no place to point to when there is nothing.
        let value = if count == 0 {
            &[]
        } else {
            std::slice::from_raw_parts(from.cast(), count)
        };
        v.set_attribute(item(id), text(name)?, Some(value))
    })
}
