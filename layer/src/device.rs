//! A partition the system has opened for us, and what Swift calls.

use crate::disk::{Disk, Raw};
use crate::volume::{Id, Volume, ROOT};
use fs_ntfs::error::Error;
use fs_ntfs::write::FileTimes;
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
    volume: Volume<R>,
    /// The engine has stopped in the middle of something: what waits is not whole and never goes to the disk.
    stopped: bool,
}

impl<R: Raw> Open<R> {
    fn act(&mut self, act: impl FnOnce(&mut Volume<R>) -> Result<(), Error>) -> Result<(), Error> {
        if self.stopped {
            return Err(Error::io("the engine has stopped"));
        }
        self.stopped = true; // and stays so if the engine does not come back
        let done = act(&mut self.volume);
        self.stopped = false;
        if done.is_err() {
            // It may have failed half way through finding out where things are.
            self.volume.forget_all();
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

/// Opens the NTFS partition; `at` as for `disks_format_ntfs`. `fd` has to stay open until `disks_close_ntfs`. Without `writable`
/// nothing is ever written to it; `only_read` gets 0 or an `OnlyRead`.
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
    volume: *mut *mut c_void,
    only_read: *mut c_int,
    message: *mut c_char,
    room: usize,
) -> c_int {
    work(fd, at, size, c"".as_ptr(), message, room, |_, _| {
        let device = || Device {
            file: ManuallyDrop::new(File::from_raw_fd(fd)),
            at,
        };
        let disk = || Ok(Disk::new(device(), size, sector)?);
        let (opened, why) = match writable {
            true => Volume::open_as_it_may(disk)?,
            false => Volume::open_to_read(disk)?,
        };
        *only_read = why.map_or(0, |w| w as c_int);
        *volume = Box::into_raw(Box::new(Open {
            volume: opened,
            stopped: false,
        }))
        .cast();
        Ok(())
    })
}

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
fn to_swift(nt: u64) -> i64 {
    ((i128::from(nt) - EPOCH) * 100).clamp(i64::MIN.into(), i64::MAX.into()) as i64
}
fn to_disk(ns: i64) -> u64 {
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
    on(volume, message, room, |v| {
        let mut wrong = false;
        v.look(item(folder), |i| match CString::new(i.name) {
            Ok(name) => {
                let item = Item {
                    name: name.as_ptr(),
                    id: i.id,
                    size: i.size,
                    created: to_swift(i.created),
                    modified: to_swift(i.modified),
                    kind: i.is_dir as c_int | (i.replaced as c_int) << 1 | (i.encrypted as c_int) << 2,
                    streams: i.streams as c_int,
                };
                each(context, &item)
            }
            Err(_) => wrong = true,
        })?;
        match wrong {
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
    on(volume, message, room, |v| {
        v.recall(&[item(folder)])?;
        *id = v.create(item(folder), text(name)?, is_folder)?;
        Ok(())
    })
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
    on(volume, message, room, |v| {
        *got = v.read(file, at, std::slice::from_raw_parts_mut(to.cast(), count))?;
        Ok(())
    })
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
    on(volume, message, room, |v| {
        v.recall(&[file])?;
        v.write(file, at, std::slice::from_raw_parts(from.cast(), count))
    })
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
    on(volume, message, room, |v| v.set_times(item(id), times))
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
    on(volume, message, room, |v| {
        v.recall(&[item(folder)])?;
        v.remove(item(folder), text(name)?)
    })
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
    on(volume, message, room, |v| {
        v.recall(&[item(folder), item(to)])?;
        v.rename(item(folder), text(name)?, item(to), text(new)?, replace)
    })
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
    on(volume, message, room, |v| {
        *free = v.info()?.free;
        Ok(())
    })
}

/// How small the volume may become and how large it is, lengths of its partition; `wall`: a `Wall`.
///
/// # Safety
/// There is room for all the numbers.
#[no_mangle]
pub unsafe extern "C" fn disks_room_ntfs(
    volume: *mut c_void,
    least: *mut u64,
    now: *mut u64,
    wall: *mut c_int,
    message: *mut c_char,
    room: usize,
) -> c_int {
    on(volume, message, room, |v| {
        let r = v.room()?;
        (*least, *now, *wall) = (r.least, r.now, r.wall as c_int);
        Ok(())
    })
}

/// See `Volume::resize`. ECANCELED if `told` has stopped it.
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
    let mut stopped = false;
    let done = on(volume, message, room, |v| {
        let mut go = |done, all| {
            stopped |= !told(context, done, all);
            !stopped
        };
        v.resize(size, &mut go).map(|_| ())
    });
    if done != 0 && stopped {
        libc::ECANCELED
    } else {
        done
    }
}

/// # Safety
/// As for all.
#[no_mangle]
pub unsafe extern "C" fn disks_sync_ntfs(volume: *mut c_void, message: *mut c_char, room: usize) -> c_int {
    on(volume, message, room, |v| v.sync())
}

/// # Safety
/// As for all.
#[no_mangle]
pub unsafe extern "C" fn disks_rest_ntfs(volume: *mut c_void, message: *mut c_char, room: usize) -> c_int {
    on(volume, message, room, |v| v.close())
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
    on(volume, message, room, |v| {
        let to = std::slice::from_raw_parts_mut(to.cast(), count);
        *got = v.read_attribute(item(id), text(name)?, to)?;
        Ok(())
    })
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

/// # Safety
/// `volume` is not used after this, whatever the answer is.
#[no_mangle]
pub unsafe extern "C" fn disks_close_ntfs(volume: *mut c_void, message: *mut c_char, room: usize) -> c_int {
    let done = on(volume, message, room, |v| v.close());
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
    let open = &mut *volume.cast::<Open<Device>>();
    guard(message, room, || open.act(act))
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
        _ => act(Device { file, at }, &label),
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

    fn open() -> (Open<Ram>, Ram) {
        let r = Ram(Arc::new(Mutex::new(vec![0; SIZE as usize])));
        crate::format::format(r.clone(), SIZE, 512, "").unwrap();
        let volume = Volume::open(Disk::new(r.clone(), SIZE, 512).unwrap(), true).unwrap();
        (Open { volume, stopped: false }, r)
    }

    #[test]
    fn after_the_engine_has_stopped_nothing_goes_to_the_disk() {
        let (mut o, r) = open();
        o.act(|v| v.create(ROOT, "a", false).map(|_| ())).unwrap();
        let was = r.0.lock().unwrap().clone();
        let mut message = [0; 64];
        let done = unsafe {
            guard(message.as_mut_ptr(), message.len(), || {
                o.act(|v| {
                    v.create(ROOT, "b", false)?;
                    panic!("as if the engine had an error in it")
                })
            })
        };
        assert_eq!(done, libc::EIO);
        assert!(o.act(|v| v.sync()).is_err());
        assert!(o.act(|v| v.close()).is_err(), "it must not be called closed");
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
