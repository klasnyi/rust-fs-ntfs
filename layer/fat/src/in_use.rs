//! Is a target in use, asked before a format opens it for writing.
//!
//! A format of a disk something has mounted destroys it. [`claim`] refuses such
//! a target first, having written nothing, and the [`Claim`] it returns keeps the
//! target until it is dropped. A copy of rust-fs-ext4's check, with the same rule
//! and messages, until rust-fs-core has one for every driver.
//!
//! What is looked at:
//!
//! - **Linux.** A block device is opened with `O_EXCL`, which the kernel
//!   refuses while the device, or a partition of it, is mounted, is swap, or
//!   is held by LVM, RAID or dm-crypt -- whatever it is called, and in
//!   whichever mount namespace. Mounts and attached loop devices are followed
//!   down to the bytes they are in, and refused where those meet the
//!   filesystem's. An image file also takes an exclusive file lock. When the
//!   mount list, sysfs or the lock does not answer, a device is refused; an
//!   image goes on with its lock and a note.
//! - **macOS.** The mount list, by device number and, for a whole disk, by
//!   the disk's name; the file lock for an image. An APFS container's
//!   synthesized disks and an image attached by `hdiutil` without a lock are
//!   not seen.
//! - **Windows.** An image takes the lock rust-fs-core's transfers take, and is
//!   opened denying others write access, which fails while another program has it
//!   open for writing. A disk or a volume (`\\.\...`) is NOT CHECKED, and a note
//!   says so: locking the volume would tell, and has not been tried on Windows.
//! - **Elsewhere.** An image has its file lock. A disk is not checked, and a note
//!   says so.
//!
//! A mapped device (LVM, RAID, dm-crypt) is made of others and sysfs does not
//! say of which bytes. Two LVM volumes on one device are taken to be apart; any
//! other two that share one are taken to meet.
//!
//! Not seen anywhere: another computer using the same disk, and a program
//! that takes no file lock on an image (a virtual machine, for one).
//!
//! Left open, and small: `losetup` takes no lock, so an image can be attached
//! after it was asked about. A loop device this process may not open is asked
//! about by the path in sysfs, which another mount namespace may not share.
//! The path is opened again to write and its identity compared, so only a
//! device number taken over by another disk in between would pass.

#![allow(unsafe_code)]

use std::path::Path;

/// Why a target was not taken.
#[derive(Debug)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) enum Error {
    /// Somebody uses it. The text says who.
    InUse(String),
    /// Whether anybody does could not be found out. The text says why.
    UseUnknown(String),
    /// It could not be opened or read.
    Io(std::io::Error),
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

pub(crate) type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// The refusal as a user reads it.
    pub(crate) fn message(&self, path: &Path) -> String {
        let name = path.display();
        match self {
            Error::InUse(who) => format!(
                "{name} is in use, so nothing was written: {who}; unmount, detach or close it, \
                 and run again"
            ),
            Error::UseUnknown(why) => {
                format!("cannot tell whether {name} is in use, so nothing was written: {why}")
            }
            Error::Io(e) => format!("{name} could not be opened: {e}"),
        }
    }
}

/// Where a disk is formatted without being asked about.
#[cfg_attr(not(any(unix, windows)), allow(dead_code))]
const UNCHECKED_DISK: &str =
    "this system cannot say whether a disk is in use, so it was not checked";

/// How a target is asked for.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) struct Ask {
    /// The bytes that will be written, or any of them.
    pub(crate) start: u64,
    pub(crate) end: u64,
    /// Go on, with a note, where the file cannot be locked.
    pub(crate) allow_no_lock: bool,
}

/// Holds a target against other users until it is dropped.
#[derive(Debug)]
pub(crate) struct Claim {
    /// Kept open for its lock, and for what it names.
    #[cfg(unix)]
    held: std::fs::File,
    #[cfg(unix)]
    _exclusive: Option<std::fs::File>,
    #[cfg(unix)]
    id: unix::Identity,
    /// Kept open for its lock; `None` for a disk or a volume.
    #[cfg(windows)]
    _held: Option<std::fs::File>,
    /// What could not be found out about an image that was taken all the same.
    pub(crate) notes: Vec<String>,
}

#[cfg(unix)]
impl Drop for Claim {
    fn drop(&mut self) {
        // A child forked meanwhile has this descriptor until it execs, and
        // would keep the lock past the close.
        let _ = self.held.unlock();
    }
}

/// Take `path`, where a filesystem starts `offset` bytes in, for writing.
/// Writes nothing. [`Error::InUse`] says who has it, [`Error::UseUnknown`]
/// what could not be found out.
pub(crate) fn claim(path: &Path, ask: Ask) -> Result<Claim> {
    #[cfg(unix)]
    return unix::claim(&unix::Host::real(), path, ask);
    #[cfg(windows)]
    return claim_windows(path, ask);
}

#[cfg(windows)]
fn claim_windows(path: &Path, ask: Ask) -> Result<Claim> {
    use std::fs::TryLockError;
    let mut notes = Vec::new();
    if names_windows_device(&path.to_string_lossy()) {
        notes.push(UNCHECKED_DISK.into());
        return Ok(Claim { _held: None, notes });
    }
    let file = std::fs::File::open(path)?;
    match lock_last_byte(&file) {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            return Err(Error::InUse("another process holds a lock on it".into()))
        }
        Err(TryLockError::Error(e)) if ask.allow_no_lock => {
            notes.push(format!("could not lock it ({e}); going on as asked"));
        }
        Err(TryLockError::Error(e)) => {
            return Err(Error::UseUnknown(format!("could not lock it: {e}")))
        }
    }
    Ok(Claim {
        _held: Some(file),
        notes,
    })
}

/// An exclusive lock on `file`, failing at once if another holder has it.
///
/// Windows file locks are MANDATORY for byte I/O, through every handle,
/// this process's own included. `File::try_lock` locks the whole file, so
/// the device handle then failed every read with "another process has locked
/// a portion of the file" (os error 33), and `fsck.xfs -y` could repair
/// nothing on Windows (found on its first Windows run, 2026-11-30). So the
/// lock covers only the last representable byte,
/// outside any image data, as rust-fs-core's transfer lock does
/// (`src/cli/transfer_lock.rs`): the device handle reads and writes
/// freely, a repair and an import or export still exclude each other, and
/// a whole-file lock taken by another program overlaps that byte too.
/// Closing the handle releases it.
#[cfg(windows)]
fn lock_last_byte(file: &std::fs::File) -> std::result::Result<(), std::fs::TryLockError> {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        event: *mut c_void,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn LockFileEx(
            file: *mut c_void,
            flags: u32,
            reserved: u32,
            bytes_low: u32,
            bytes_high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;
    }
    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 1;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 2;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    let mut overlapped = Overlapped {
        internal: 0,
        internal_high: 0,
        offset: u32::MAX - 1,
        offset_high: u32::MAX,
        event: std::ptr::null_mut(),
    };
    // SAFETY: the live File supplies a valid synchronous handle, the
    // C-layout OVERLAPPED is initialised and outlives this synchronous
    // call, and one byte is locked without reading or writing any data.
    let locked = unsafe {
        LockFileEx(
            file.as_raw_handle(),
            LOCKFILE_FAIL_IMMEDIATELY | LOCKFILE_EXCLUSIVE_LOCK,
            0,
            1,
            0,
            &mut overlapped,
        )
    };
    if locked != 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(ERROR_LOCK_VIOLATION) {
        Err(std::fs::TryLockError::WouldBlock)
    } else {
        Err(std::fs::TryLockError::Error(err))
    }
}

impl Claim {
    /// Open the claimed target for reading and writing, if `path` still names
    /// it.
    pub(crate) fn open_rw(&self, path: &Path) -> Result<std::fs::File> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_SHARE_READ: u32 = 1;
            const ERROR_SHARING_VIOLATION: i32 = 32;
            // A mounted volume is always open elsewhere.
            if self._held.is_some() {
                options.share_mode(FILE_SHARE_READ);
            }
            options.open(path).map_err(|e| match e.raw_os_error() {
                Some(ERROR_SHARING_VIOLATION) => Error::InUse("another program has it open".into()),
                _ => Error::Io(e),
            })
        }
        #[cfg(not(windows))]
        {
            let file = options.open(path)?;
            #[cfg(unix)]
            if unix::Identity::of_file(&file)? != self.id {
                return Err(Error::InUse(
                    "the path named something else by the time it was opened".into(),
                ));
            }
            Ok(file)
        }
    }
}

#[cfg(unix)]
mod unix {
    use std::fs::{self, File, TryLockError};
    use std::io;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};

    use super::{Ask, Claim, Error, Result, UNCHECKED_DISK};

    const EBUSY: i32 = 16;
    const SECTOR: u64 = 512;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Kind {
        File,
        Device,
    }

    /// What a path or an open descriptor names, whatever it is called.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct Identity {
        pub(super) kind: Kind,
        /// The device's own number, or the file's filesystem and inode.
        pub(super) at: (u64, u64),
        block: bool,
    }

    impl Identity {
        fn of(meta: &fs::Metadata) -> Identity {
            let t = meta.file_type();
            if t.is_block_device() || t.is_char_device() {
                Identity {
                    kind: Kind::Device,
                    at: (meta.rdev(), 0),
                    block: t.is_block_device(),
                }
            } else {
                Identity {
                    kind: Kind::File,
                    at: (meta.dev(), meta.ino()),
                    block: false,
                }
            }
        }

        pub(super) fn of_file(file: &File) -> io::Result<Identity> {
            Ok(Identity::of(&file.metadata()?))
        }

        fn object(self) -> Object {
            match self.kind {
                Kind::Device if self.block => Object::Block(numbers(self.at.0)),
                _ => Object::Other(self),
            }
        }
    }

    /// What a loop device is over, as the device itself answers.
    #[derive(Clone, Copy, Debug)]
    pub(super) struct LoopStatus {
        pub(super) dev: u64,
        pub(super) ino: u64,
        /// The backing device's number, 0 for a file.
        pub(super) rdev: u64,
        pub(super) offset: u64,
        /// 0 for no limit.
        pub(super) limit: u64,
    }

    type Query<I, T, E = io::Error> = Box<dyn Fn(&I) -> std::result::Result<T, E>>;

    /// What can be asked of it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) enum System {
        Linux,
        MacOs,
        OtherUnix,
    }

    /// The system's answers, apart so a test can give its own.
    pub(super) struct Host {
        pub(super) system: System,
        pub(super) proc: PathBuf,
        pub(super) sys: PathBuf,
        pub(super) dev: PathBuf,
        pub(super) stat: Query<Path, Identity>,
        pub(super) identify: Query<File, Identity>,
        /// Open a block device exclusively, for reading.
        pub(super) exclusive: Query<Path, File>,
        pub(super) lock: Query<File, (), TryLockError>,
        pub(super) loop_status: Query<Path, LoopStatus>,
    }

    impl Host {
        pub(super) fn real() -> Host {
            Host {
                system: if cfg!(target_os = "linux") {
                    System::Linux
                } else if cfg!(target_os = "macos") {
                    System::MacOs
                } else {
                    System::OtherUnix
                },
                proc: "/proc".into(),
                sys: "/sys".into(),
                dev: "/dev".into(),
                stat: Box::new(|p| Ok(Identity::of(&fs::metadata(p)?))),
                identify: Box::new(Identity::of_file),
                exclusive: Box::new(open_exclusive),
                lock: Box::new(File::try_lock),
                loop_status: Box::new(loop_status),
            }
        }
    }

    fn open_exclusive(path: &Path) -> io::Result<File> {
        let mut options = fs::OpenOptions::new();
        options.read(true);
        // Without O_CREAT, O_EXCL has a meaning only for a Linux block device.
        #[cfg(target_os = "linux")]
        options.custom_flags(
            if cfg!(any(
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "mips32r6",
                target_arch = "mips64r6"
            )) {
                0x400
            } else if cfg!(any(target_arch = "sparc", target_arch = "sparc64")) {
                0x800
            } else {
                0o200
            },
        );
        #[cfg(not(target_os = "linux"))]
        options.custom_flags(0);
        options.open(path)
    }

    /// `LOOP_GET_STATUS64`, which needs no more than a readable loop device.
    #[cfg(target_os = "linux")]
    fn loop_status(node: &Path) -> io::Result<LoopStatus> {
        use std::os::fd::AsRawFd;
        use std::os::raw::{c_int, c_ulong};
        extern "C" {
            fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
        }
        const LOOP_GET_STATUS64: c_ulong = 0x4c05;
        // struct loop_info64 is 232 bytes and starts with five u64: device,
        // inode, rdevice, offset, sizelimit.
        let mut info = [0u64; 29];
        let file = File::open(node)?;
        // SAFETY: the request fills one loop_info64, which `info` has room for.
        if unsafe { ioctl(file.as_raw_fd(), LOOP_GET_STATUS64 as _, info.as_mut_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(LoopStatus {
            dev: info[0],
            ino: info[1],
            rdev: info[2],
            offset: info[3],
            limit: info[4],
        })
    }

    #[cfg(not(target_os = "linux"))]
    fn loop_status(_node: &Path) -> io::Result<LoopStatus> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// `[start, end)`, in bytes.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Span(u64, u64);

    const ALL: Span = Span(0, u64::MAX);

    impl Span {
        fn overlaps(self, other: Span) -> bool {
            self.0 < other.1 && other.0 < self.1
        }

        /// These bytes of something that is `within` of something else, there.
        fn inside(self, within: Span) -> Span {
            Span(
                within.0.saturating_add(self.0).min(within.1),
                within.0.saturating_add(self.1).min(within.1),
            )
        }
    }

    /// Something that has bytes of its own to compare.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Object {
        Block(Number),
        Other(Identity),
    }

    pub(super) fn claim(host: &Host, path: &Path, ask: Ask) -> Result<Claim> {
        // Everything below is about this descriptor. What is opened by path
        // later must turn out to be the same thing.
        let file = File::open(path)?;
        let id = (host.identify)(&file)?;
        let span = Span(ask.start, ask.end);
        let mut notes = Vec::new();
        let mut locked = false;
        let linux = host.system == System::Linux;

        let disk = id.kind == Kind::Device;
        let by_lock = match host.system {
            System::Linux => false,
            System::MacOs => true,
            System::OtherUnix => false,
        };
        if disk && host.system == System::OtherUnix {
            notes.push(UNCHECKED_DISK.into());
        } else if disk && !by_lock && !(linux && id.block) {
            return Err(Error::UseUnknown(
                "a disk cannot be claimed under this name".into(),
            ));
        }
        // udev locks a Linux disk while it looks at it; that disk is claimed.
        if !disk || by_lock {
            match (host.lock)(&file) {
                Ok(()) => locked = true,
                Err(TryLockError::WouldBlock) => {
                    return Err(Error::InUse("another process holds a lock on it".into()))
                }
                Err(TryLockError::Error(e)) if ask.allow_no_lock && !disk => {
                    notes.push(format!("could not lock it ({e}); going on as asked"));
                }
                Err(TryLockError::Error(e)) => {
                    return Err(Error::UseUnknown(format!("could not lock it: {e}")))
                }
            }
        }
        #[cfg(target_os = "macos")]
        match super::macos::mounted(path, id, |p| (host.stat)(p).ok()) {
            Ok(None) => {}
            Ok(Some(user)) => return Err(Error::InUse(user)),
            Err(e) => unknown(
                &mut notes,
                id,
                locked,
                format!("cannot read the mount list: {e}"),
            )?,
        }
        if linux {
            match user(host, id, span, &mut notes) {
                Ok(None) => {}
                Ok(Some(user)) => return Err(Error::InUse(user)),
                Err(why) => unknown(&mut notes, id, locked, why)?,
            }
        }
        let mut exclusive = None;
        if linux && id.block {
            let (node, want) = match partition_node(host, id, span) {
                Some((node, want)) => (node, want),
                None => (path.to_path_buf(), id),
            };
            let held = match (host.exclusive)(&node) {
                Ok(held) => held,
                Err(e) if e.raw_os_error() == Some(EBUSY) => {
                    return Err(Error::InUse(format!(
                        "the system has {} in use (mounted, swap, or part of another device)",
                        node.display()
                    )))
                }
                Err(e) => return Err(e.into()),
            };
            if (host.identify)(&held)? != want {
                return Err(Error::InUse(format!(
                    "{} named something else by the time it was opened",
                    node.display()
                )));
            }
            exclusive = Some(held);
            // Again, now that nothing new can be mounted: a mount made between
            // the two would otherwise show only as "in use".
            match user(host, id, span, &mut Vec::new()) {
                Ok(None) => {}
                Ok(Some(user)) => return Err(Error::InUse(user)),
                Err(why) => return Err(Error::UseUnknown(why)),
            }
        }
        Ok(Claim {
            held: file,
            _exclusive: exclusive,
            id,
            notes,
        })
    }

    /// What cannot be found out stops a device, and is a note on an image
    /// whose lock is held.
    fn unknown(notes: &mut Vec<String>, id: Identity, locked: bool, why: String) -> Result<()> {
        if id.kind == Kind::Device || !locked {
            return Err(Error::UseUnknown(why));
        }
        notes.push(format!("{why}; only its lock says it is not in use"));
        Ok(())
    }

    type Found<T> = std::result::Result<T, String>;

    /// Who uses the target. An error is what could not be found out.
    ///
    /// Every device is followed down to what its bytes are really in -- a
    /// partition to its disk, a loop device to its file, a mapped device to
    /// what it is made of -- and ranges are compared there.
    fn user(
        host: &Host,
        id: Identity,
        span: Span,
        notes: &mut Vec<String>,
    ) -> Found<Option<String>> {
        let place = |object, span| Place {
            object,
            span,
            through: None,
        };
        let mounts = mounts(host)?;
        let loops = loops(host)?;
        if id.block && block_dir(host, numbers(id.at.0)).is_none() {
            let (major, minor) = numbers(id.at.0);
            return Err(format!(
                "cannot read {}/dev/block/{major}:{minor}",
                host.sys.display()
            ));
        }
        let mut target = Vec::new();
        down(host, &loops, place(id.object(), span), true, &mut target);
        // Without the files under the target's own loop device: another loop
        // device over those is in the way only when it is mounted.
        let mut near = Vec::new();
        down(host, &loops, place(id.object(), span), false, &mut near);

        for mount in &mounts {
            let mut objects = Vec::new();
            if let Some(number) = mount.number.filter(|n| n.0 != 0) {
                objects.push(Object::Block(number));
            }
            if let Some(source) = mount.source.as_deref().and_then(|s| (host.stat)(s).ok()) {
                // A directory is a bind mount's, not an image.
                objects.push(source.object());
            }
            for object in objects {
                let mut bytes = Vec::new();
                down(host, &loops, place(object, ALL), true, &mut bytes);
                if meet(&target, &bytes) {
                    return Ok(Some(format!("it is mounted at {}", mount.at)));
                }
            }
        }
        for l in &loops {
            if target.iter().any(|p| p.object == Object::Block(l.number)) {
                continue;
            }
            match l.backing {
                Some((object, span)) => {
                    let mut bytes = Vec::new();
                    down(host, &loops, place(object, span), true, &mut bytes);
                    if meet(&near, &bytes) {
                        return Ok(Some(format!("it is attached to {}", l.name)));
                    }
                }
                None if id.kind == Kind::Device => {
                    return Err(format!("cannot tell what {} is attached to", l.name))
                }
                None => notes.push(format!("cannot tell what {} is attached to", l.name)),
            }
        }
        Ok(None)
    }

    /// Bytes of something.
    #[derive(Clone, Copy, Debug, PartialEq)]
    struct Place {
        object: Object,
        span: Span,
        /// The mapped device it was reached through, and the one of its parts:
        /// it is made of this, and does not say of which bytes.
        through: Option<Through>,
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    struct Through {
        mapped: Number,
        part: Number,
        /// `mapped` is a logical volume.
        lvm: bool,
    }

    /// Whether the bytes meet, or one is under the other, as far as is known.
    fn meet(a: &[Place], b: &[Place]) -> bool {
        a.iter().any(|a| {
            b.iter().any(|b| {
                let apart = match (a.through, b.through) {
                    // Compared already, on that device.
                    (Some(a), Some(b)) if a.mapped == b.mapped => true,
                    // LVM gives each volume its own bytes of a part.
                    (Some(a), Some(b)) => a.lvm && b.lvm && a.part == b.part,
                    _ => false,
                };
                a.object == b.object && a.span.overlaps(b.span) && !apart
            })
        })
    }

    /// `at`, and where that is in everything it is inside.
    fn down(host: &Host, loops: &[Loop], at: Place, through_loops: bool, out: &mut Vec<Place>) {
        if out.contains(&at) || out.len() > 1000 {
            return;
        }
        out.push(at);
        let Object::Block(number) = at.object else {
            return;
        };
        let l = loops.iter().find(|l| l.number == number);
        if let Some((object, within)) = l.and_then(|l| l.backing).filter(|_| through_loops) {
            let span = at.span.inside(within);
            down(host, loops, Place { object, span, ..at }, true, out);
        }
        let Some(dir) = block_dir(host, number) else {
            return;
        };
        if let Some((disk, within)) = disk_of(&dir) {
            let there = Place {
                object: Object::Block(disk),
                span: at.span.inside(within),
                ..at
            };
            down(host, loops, there, through_loops, out);
        }
        let lvm = fs::read_to_string(dir.join("dm/uuid")).is_ok_and(|u| u.starts_with("LVM-"));
        for slave in fs::read_dir(dir.join("slaves"))
            .into_iter()
            .flatten()
            .flatten()
        {
            if let Some(n) = read_number(&slave.path()) {
                let there = Place {
                    object: Object::Block(n),
                    span: ALL,
                    through: Some(Through {
                        mapped: number,
                        part: n,
                        lvm,
                    }),
                };
                down(host, loops, there, through_loops, out);
            }
        }
    }

    type Number = (u64, u64);

    /// A Linux device number's two halves.
    fn numbers(dev: u64) -> Number {
        (
            ((dev >> 8) & 0xfff) | ((dev >> 32) & 0xffff_f000),
            (dev & 0xff) | ((dev >> 12) & 0xffff_ff00),
        )
    }

    fn parse_number(text: &str) -> Option<Number> {
        let (major, minor) = text.trim().split_once(':')?;
        Some((major.parse().ok()?, minor.parse().ok()?))
    }

    fn read_number(dir: &Path) -> Option<Number> {
        parse_number(&fs::read_to_string(dir.join("dev")).ok()?)
    }

    fn read_u64(path: &Path) -> Option<u64> {
        fs::read_to_string(path).ok()?.trim().parse().ok()
    }

    fn block_dir(host: &Host, (major, minor): Number) -> Option<PathBuf> {
        fs::canonicalize(host.sys.join(format!("dev/block/{major}:{minor}"))).ok()
    }

    fn partition_span(dir: &Path) -> Option<Span> {
        if !dir.join("partition").exists() {
            return None;
        }
        // A partition whose place cannot be read could be anywhere.
        let Some(start) = read_u64(&dir.join("start")) else {
            return Some(ALL);
        };
        let start = start.saturating_mul(SECTOR);
        let size = read_u64(&dir.join("size")).map_or(u64::MAX, |s| s.saturating_mul(SECTOR));
        Some(Span(start, start.saturating_add(size)))
    }

    /// The disk a partition is on, and the bytes of it the partition is.
    fn disk_of(dir: &Path) -> Option<(Number, Span)> {
        let span = partition_span(dir)?;
        Some((read_number(dir.parent()?)?, span))
    }

    /// The node of the partition that holds all of `span` of a whole disk. The
    /// kernel refuses an exclusive open of a disk with any partition mounted;
    /// asking for the one partition leaves the others out of it.
    fn partition_node(host: &Host, disk: Identity, span: Span) -> Option<(PathBuf, Identity)> {
        let dir = block_dir(host, numbers(disk.at.0))?;
        fs::read_dir(dir).ok()?.flatten().find_map(|e| {
            let part = e.path();
            let at = partition_span(&part)?;
            if span.0 < at.0 || span.1 > at.1 || at == ALL {
                return None;
            }
            let number = read_number(&part)?;
            let node = host.dev.join(part.file_name()?);
            let id = (host.stat)(&node).ok()?;
            (id.block && numbers(id.at.0) == number).then_some((node, id))
        })
    }

    struct Mount {
        number: Option<Number>,
        /// When that is a path.
        source: Option<PathBuf>,
        at: String,
    }

    fn mounts(host: &Host) -> Found<Vec<Mount>> {
        let path = host.proc.join("self/mountinfo");
        let list = fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let mounts: Vec<Mount> = String::from_utf8_lossy(&list)
            .lines()
            .filter_map(|line| {
                let (before, after) = line.split_once(" - ")?;
                let mut fields = before.split(' ');
                let number = fields.nth(2).and_then(parse_number);
                let at = unescape(fields.nth(1)?);
                let source = after.split(' ').nth(1).map(unescape);
                let source = source
                    .filter(|s| s.starts_with('/') && !s.starts_with("//"))
                    .map(PathBuf::from);
                Some(Mount { number, source, at })
            })
            .collect();
        // Every system has a root.
        if mounts.is_empty() {
            return Err(format!("{} lists nothing", path.display()));
        }
        Ok(mounts)
    }

    struct Loop {
        number: Number,
        name: String,
        /// What it is over, and which bytes; `None` when that cannot be told.
        backing: Option<(Object, Span)>,
    }

    fn loops(host: &Host) -> Found<Vec<Loop>> {
        let block = host.sys.join("block");
        let failed = |e: io::Error| format!("cannot read {}: {e}", block.display());
        let mut loops = Vec::new();
        for entry in fs::read_dir(&block).map_err(failed)? {
            let dir = entry.map_err(failed)?.path();
            // Only an attached loop device has this directory.
            if !dir.join("loop").exists() {
                continue;
            }
            let name = dir.file_name().unwrap_or_default().to_string_lossy();
            let Some(number) = read_number(&dir) else {
                return Err(format!("cannot read {}/dev", dir.display()));
            };
            let node = host.dev.join(&*name);
            let status = (host.loop_status)(&node).ok().map(|s| {
                let object = if s.rdev != 0 {
                    Object::Block(numbers(s.rdev))
                } else {
                    Object::Other(Identity {
                        kind: Kind::File,
                        at: (s.dev, s.ino),
                        block: false,
                    })
                };
                (object, loop_span(s.offset, s.limit))
            });
            loops.push(Loop {
                number,
                name: format!("/dev/{name}"),
                backing: status.or_else(|| loop_by_path(host, &dir)),
            });
        }
        Ok(loops)
    }

    /// Without leave to ask the device: the path sysfs gives is the file's
    /// present one, in the mount namespace that attached it.
    fn loop_by_path(host: &Host, dir: &Path) -> Option<(Object, Span)> {
        let text = fs::read_to_string(dir.join("loop/backing_file")).ok()?;
        let id = (host.stat)(Path::new(text.trim_end_matches('\n'))).ok()?;
        let offset = read_u64(&dir.join("loop/offset"))?;
        let limit = read_u64(&dir.join("loop/sizelimit"))?;
        Some((id.object(), loop_span(offset, limit)))
    }

    fn loop_span(offset: u64, limit: u64) -> Span {
        match limit {
            0 => Span(offset, u64::MAX),
            limit => Span(offset, offset.saturating_add(limit)),
        }
    }

    /// Undo mountinfo's `\NNN` octal escapes.
    fn unescape(field: &str) -> String {
        let bytes = field.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            let octal = bytes.get(i + 1..i + 4).filter(|d| {
                bytes[i] == b'\\' && d[0] <= b'3' && d.iter().all(|c| (b'0'..=b'7').contains(c))
            });
            if let Some(d) = octal {
                out.push(d.iter().fold(0, |v, c| (v << 3) | (c - b'0')));
                i += 4;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    #[cfg(test)]
    mod tests;
}

/// A claimed target, open to write, with the size it had when it was claimed.
pub(crate) struct Device {
    file: std::sync::Mutex<std::fs::File>,
    size: u64,
    /// Dropped after `file`.
    claim: Claim,
}

impl Device {
    /// Claim `path` for a format of the bytes from `start` to `end`, and open it.
    pub(crate) fn open(path: &Path, start: u64, end: u64) -> Result<Device> {
        let ask = Ask {
            start,
            end,
            allow_no_lock: true,
        };
        let claim = claim(path, ask)?;
        let file = claim.open_rw(path)?;
        let size = size_bytes(&file, path)?;
        Ok(Device {
            file: std::sync::Mutex::new(file),
            size,
            claim,
        })
    }

    /// Make the target at least `len` bytes.
    pub(crate) fn grow(&mut self, len: u64) -> std::io::Result<()> {
        if self.size < len {
            let file = self
                .file
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            file.set_len(len)?;
            self.size = len;
        }
        Ok(())
    }

    /// Make a file that is not there, claim it, and only then give it its size.
    ///
    /// One that fails is removed only if the path still names the file made here: on
    /// Unix, by device and inode, from the handle `create_new` returned, kept until the
    /// claim has been made. Where that cannot be told the empty file is left, and the
    /// error says so.
    pub(crate) fn create(path: &Path, start: u64, end: u64) -> Result<Device> {
        Device::create_between(path, start, end, || {})
    }

    /// [`Device::create`], with `between` run after the file is made and before it
    /// is claimed: where a test changes the path.
    fn create_between(path: &Path, start: u64, end: u64, between: impl FnOnce()) -> Result<Device> {
        let made = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|error| made_error(error, path))?;
        // On Windows a handle open for writing would refuse the claim's own open.
        #[cfg(not(unix))]
        drop(made);
        between();
        let claimed = Device::open(path, start, end).and_then(|mut device| {
            device.grow(end)?;
            Ok(device)
        });
        match claimed {
            Ok(device) => Ok(device),
            Err(error) => {
                #[cfg(unix)]
                let left = if !same_file_at(&made, path) {
                    Some(format!(
                        "{} is no longer the file made for it, so nothing was removed",
                        path.display()
                    ))
                } else {
                    std::fs::remove_file(path).err().map(|e| {
                        format!(
                            "the empty file {} made for it could not be removed: {e}",
                            path.display()
                        )
                    })
                };
                #[cfg(not(unix))]
                let left = Some(format!(
                    "the empty file {} made for it was left: here it cannot be told whether it is still that file",
                    path.display()
                ));
                Err(match left {
                    None => error,
                    Some(note) => with_note(error, &note),
                })
            }
        }
    }

    /// What could not be found out about an image that was taken all the same.
    pub(crate) fn notes(&self) -> &[String] {
        &self.claim.notes
    }

    fn at(
        &self,
        offset: u64,
        len: usize,
    ) -> fs_core::Result<std::sync::MutexGuard<'_, std::fs::File>> {
        use std::io::{Seek, SeekFrom};
        if offset
            .checked_add(len as u64)
            .is_none_or(|end| end > self.size)
        {
            return Err(fs_core::Error::OutOfBounds {
                offset,
                len: len as u64,
                size: self.size,
            });
        }
        let mut file = self
            .file
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        file.seek(SeekFrom::Start(offset))?;
        Ok(file)
    }
}

/// A Linux block device ends where a seek to its end stops; rust-fs-core
/// measures one elsewhere.
fn size_bytes(mut file: &std::fs::File, path: &Path) -> Result<u64> {
    use std::io::{Seek, SeekFrom};
    let meta = file.metadata()?;
    if meta.is_file() {
        return Ok(meta.len());
    }
    if cfg!(target_os = "linux") {
        return Ok(file.seek(SeekFrom::End(0))?);
    }
    match fs_core::FileDevice::open(path) {
        Ok(dev) => Ok(fs_core::BlockRead::size_bytes(&dev)),
        Err(e) => Err(Error::Io(std::io::Error::other(e.to_string()))),
    }
}

impl fs_core::BlockRead for Device {
    fn size_bytes(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> fs_core::Result<()> {
        use std::io::Read;
        Ok(self.at(offset, buf.len())?.read_exact(buf)?)
    }
}

impl fs_core::BlockDevice for Device {
    fn is_writable(&self) -> bool {
        true
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> fs_core::Result<()> {
        use std::io::Write;
        Ok(self.at(offset, buf.len())?.write_all(buf)?)
    }

    fn flush(&self) -> fs_core::Result<()> {
        let file = self
            .file
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(file.sync_data()?)
    }
}

/// Whether `path` still names the file `made` is a handle of.
#[cfg(unix)]
fn same_file_at(made: &std::fs::File, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (made.metadata(), std::fs::symlink_metadata(path)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

/// What a failed `create_new` says: a name that is there is no file to make, and a
/// symbolic link that leads nowhere is said to be one.
fn made_error(error: std::io::Error, path: &Path) -> Error {
    if error.kind() != std::io::ErrorKind::AlreadyExists {
        return Error::Io(error);
    }
    let link = std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink());
    Error::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        if link {
            format!(
                "{} is a symbolic link to a file that is not there, and a new image is not made through a link: \
                 remove the link, or name the file itself",
                path.display()
            )
        } else {
            format!(
                "{} already exists, so a new image is not made there",
                path.display()
            )
        },
    ))
}

/// `error`, with what became of the file made for it.
fn with_note(error: Error, note: &str) -> Error {
    match error {
        Error::Io(e) => Error::Io(std::io::Error::new(e.kind(), format!("{e}; {note}"))),
        Error::InUse(why) => Error::InUse(format!("{why}; {note}")),
        Error::UseUnknown(why) => Error::UseUnknown(format!("{why}; {note}")),
    }
}

/// The line to print for a target that could not be checked: only a disk or a volume
/// that this system cannot say anything about, not an image that could not be locked.
pub(crate) fn unchecked_notice(notes: &[String], path: &Path) -> Option<String> {
    notes
        .iter()
        .any(|note| note == UNCHECKED_DISK)
        .then(|| format!("mkfs.fat: {}: note: {UNCHECKED_DISK}", path.display()))
}

/// A refusal as the rest of this crate reports a device: an I/O error that says
/// the resource is busy.
pub(crate) fn device_error(error: Error, path: &Path) -> crate::Error {
    let io = match error {
        Error::Io(e) => e,
        e => std::io::Error::new(std::io::ErrorKind::ResourceBusy, e.message(path)),
    };
    crate::Error::Device(fs_core::Error::Io(io))
}

/// Whether a Windows path names a disk or a volume rather than a file on one.
#[cfg(any(windows, test))]
fn names_windows_device(path: &str) -> bool {
    let path = path.replace('/', "\\");
    if path.starts_with(r"\\.\") || path.starts_with(r"\??\") {
        return true;
    }
    let drive = |p: &str| p.len() == 2 && p.ends_with(':');
    match path.strip_prefix(r"\\?\") {
        // `\\?\C:\dir\file` and `\\?\UNC\server\share\file` are files.
        Some(rest) => {
            let file = rest.get(1..3) == Some(r":\") && rest.len() > 3;
            !(file || rest.to_ascii_uppercase().starts_with(r"UNC\"))
        }
        None => drive(&path),
    }
}

/// Whether `source`, as a mount list names it, is the disk `target` or one of
/// its slices: `disk4s1` of `disk4`, and `rdisk4` is `disk4`.
#[cfg(any(target_os = "macos", test))]
fn is_disk_or_slice(target: &str, source: &str) -> bool {
    fn disk(path: &str) -> &str {
        let name = path.strip_prefix("/dev/").unwrap_or(path);
        match name.strip_prefix('r') {
            Some(raw) if raw.starts_with("disk") => raw,
            _ => name,
        }
    }
    let (target, source) = (disk(target), disk(source));
    target.starts_with("disk")
        && source
            .strip_prefix(target)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('s'))
}

#[cfg(target_os = "macos")]
mod macos {
    use super::unix::{Identity, Kind};
    use std::ffi::{CStr, OsStr};
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    /// Where the target, or a slice of it, is mounted.
    pub(super) fn mounted(
        path: &Path,
        id: Identity,
        stat: impl Fn(&Path) -> Option<Identity>,
    ) -> io::Result<Option<String>> {
        let canonical = std::fs::canonicalize(path)?;
        Ok(mounts()?.into_iter().find_map(|(source, at)| {
            let same = source.starts_with('/')
                && stat(Path::new(&source)).is_some_and(|s| s.kind == id.kind && s.at == id.at);
            let slice = id.kind == Kind::Device
                && super::is_disk_or_slice(&canonical.to_string_lossy(), &source);
            (same || slice).then(|| format!("it is mounted at {at}"))
        }))
    }

    fn mounts() -> io::Result<Vec<(String, String)>> {
        let text = |field: &[libc::c_char]| {
            // SAFETY: the kernel terminates both names within their arrays.
            let name = unsafe { CStr::from_ptr(field.as_ptr()) };
            OsStr::from_bytes(name.to_bytes())
                .to_string_lossy()
                .into_owned()
        };
        // SAFETY: a null buffer asks only for the count.
        let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        // Some room for a mount made in between.
        let room = usize::try_from(count).unwrap_or(0) + 16;
        let mut list: Vec<libc::statfs> = Vec::with_capacity(room);
        let bytes = room * std::mem::size_of::<libc::statfs>();
        // SAFETY: the buffer holds `bytes`, and the kernel fills as many whole
        // entries as it returns.
        unsafe {
            let got = libc::getfsstat(list.as_mut_ptr(), bytes as libc::c_int, libc::MNT_NOWAIT);
            if got < 0 {
                return Err(io::Error::last_os_error());
            }
            list.set_len(usize::try_from(got).unwrap_or(0).min(room));
        }
        Ok(list
            .iter()
            .map(|m| (text(&m.f_mntfromname), text(&m.f_mntonname)))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::{is_disk_or_slice, names_windows_device};

    #[test]
    fn a_windows_disk_or_volume_is_told_from_a_file() {
        for (path, want) in [
            (r"\\.\PhysicalDrive1", true),
            (r"\\.\E:", true),
            ("//./E:", true),
            (r"\\?\Volume{b75e2c83-0000-0000-0000-602f00000000}", true),
            (r"\\?\GLOBALROOT\Device\Harddisk0\Partition1", true),
            ("E:", true),
            (r"\\?\C:\images\v.img", false),
            (r"\\?\UNC\server\share\v.img", false),
            (r"C:\images\v.img", false),
            (r"\\server\share\v.img", false),
            ("v.img", false),
        ] {
            assert_eq!(names_windows_device(path), want, "{path}");
        }
    }

    #[test]
    fn a_disk_is_mounted_when_a_slice_of_it_is() {
        for (target, source, want) in [
            ("/dev/disk4", "/dev/disk4s1", true),
            ("/dev/rdisk4", "/dev/disk4s1", true),
            ("/dev/disk4s1", "/dev/disk4s1", true),
            ("/dev/disk4s1", "/dev/disk4s1s1", true),
            ("/dev/disk4s2", "/dev/disk4s1", false),
            ("/dev/disk4", "/dev/disk41s1", false),
            ("/dev/disk4s1", "/dev/disk4s10", false),
            ("/dev/disk4", "map auto_home", false),
            ("/images/v.img", "/dev/disk4", false),
        ] {
            assert_eq!(is_disk_or_slice(target, source), want, "{target} {source}");
        }
    }
}
