//! The system's answers here are files in a scratch directory and a table of
//! device numbers: no mount, no loop device, no root.

use super::*;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

type Hook = Box<dyn Fn()>;

struct World {
    dir: PathBuf,
    nodes: Rc<RefCell<HashMap<PathBuf, Identity>>>,
    busy: Rc<RefCell<Vec<PathBuf>>>,
    asked: Rc<RefCell<Vec<PathBuf>>>,
    /// Run as an exclusive open is made, before it answers.
    during: Rc<RefCell<Option<Hook>>>,
    no_locks: Rc<RefCell<bool>>,
    statuses: Rc<RefCell<HashMap<PathBuf, LoopStatus>>>,
    inodes: Rc<RefCell<HashMap<(u64, u64), Identity>>>,
    /// How long a format at an offset of a target is to be.
    lengths: RefCell<HashMap<(PathBuf, u64), u64>>,
}

const ASK: Ask = Ask {
    start: 0,
    end: u64::MAX,
    allow_no_lock: false,
};

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn device(major: u64, minor: u64) -> Identity {
    Identity {
        kind: Kind::Device,
        at: ((major << 8) | minor, 0),
        block: true,
    }
}

impl World {
    fn new(tag: &str) -> World {
        let dir = std::env::temp_dir().join(format!("fat-in-use-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for d in ["proc/self", "sys/block", "sys/dev/block", "dev"] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        let w = World {
            dir: fs::canonicalize(dir).unwrap(),
            nodes: Rc::default(),
            busy: Rc::default(),
            asked: Rc::default(),
            during: Rc::default(),
            no_locks: Rc::default(),
            statuses: Rc::default(),
            inodes: Rc::default(),
            lengths: RefCell::default(),
        };
        w.mounts("");
        w
    }

    fn host(&self) -> Host {
        let nodes = self.nodes.clone();
        let (busy, asked) = (self.busy.clone(), self.asked.clone());
        let inodes = self.inodes.clone();
        let during = self.during.clone();
        let no_locks = self.no_locks.clone();
        let statuses = self.statuses.clone();
        Host {
            system: System::Linux,
            proc: self.dir.join("proc"),
            sys: self.dir.join("sys"),
            dev: self.dir.join("dev"),
            stat: Box::new(move |p| match nodes.borrow().get(p) {
                Some(id) => Ok(*id),
                None => Ok(Identity::of(&fs::metadata(p)?)),
            }),
            // A node here is a file; what it stands for goes by its inode.
            identify: Box::new(move |f| {
                let here = f.metadata()?;
                match inodes.borrow().get(&(here.dev(), here.ino())) {
                    Some(id) => Ok(*id),
                    None => Ok(Identity::of(&here)),
                }
            }),
            lock: Box::new(move |f| match *no_locks.borrow() {
                true => Err(TryLockError::Error(io::ErrorKind::Unsupported.into())),
                false => f.try_lock(),
            }),
            loop_status: Box::new(move |p| match statuses.borrow().get(p) {
                Some(status) => Ok(*status),
                None => Err(io::ErrorKind::PermissionDenied.into()),
            }),
            exclusive: Box::new(move |p| {
                if let Some(during) = &*during.borrow() {
                    during();
                }
                asked.borrow_mut().push(p.to_path_buf());
                if busy.borrow().iter().any(|b| b == p) {
                    return Err(io::Error::from_raw_os_error(EBUSY));
                }
                File::open(p)
            }),
        }
    }

    fn mounts(&self, list: &str) {
        let root = line("0:21", "/", "overlay");
        fs::write(self.dir.join("proc/self/mountinfo"), root + list).unwrap();
    }

    fn node(&self, name: &str, id: Identity) -> PathBuf {
        let path = self.dir.join("dev").join(name);
        fs::write(&path, vec![0u8; 4096]).unwrap();
        let here = fs::metadata(&path).unwrap();
        self.inodes
            .borrow_mut()
            .insert((here.dev(), here.ino()), id);
        self.nodes.borrow_mut().insert(path.clone(), id);
        path
    }

    /// A device in /sys and its node. `place` is under /sys/block.
    fn block(&self, place: &str, major: u64, minor: u64, part: Option<(u64, u64)>) -> PathBuf {
        let dir = self.dir.join("sys/block").join(place);
        fs::create_dir_all(dir.join("holders")).unwrap();
        fs::write(dir.join("dev"), format!("{major}:{minor}\n")).unwrap();
        if let Some((start, size)) = part {
            fs::write(dir.join("partition"), "1\n").unwrap();
            fs::write(dir.join("start"), format!("{start}\n")).unwrap();
            fs::write(dir.join("size"), format!("{size}\n")).unwrap();
        }
        let link = self.dir.join(format!("sys/dev/block/{major}:{minor}"));
        std::os::unix::fs::symlink(&dir, link).unwrap();
        let name = place.rsplit('/').next().unwrap();
        self.node(name, device(major, minor))
    }

    fn image(&self, name: &str) -> PathBuf {
        let path = self.dir.join(name);
        fs::write(&path, vec![0x5a; 8192]).unwrap();
        path
    }

    fn attach(&self, name: &str, minor: u64, backing: &Path, offset: u64, limit: u64) -> PathBuf {
        let node = self.block(name, 7, minor, None);
        let l = self.dir.join("sys/block").join(name).join("loop");
        fs::create_dir_all(&l).unwrap();
        fs::write(l.join("backing_file"), format!("{}\n", backing.display())).unwrap();
        fs::write(l.join("offset"), format!("{offset}\n")).unwrap();
        fs::write(l.join("sizelimit"), format!("{limit}\n")).unwrap();
        node
    }

    fn refused(&self, path: &Path, offset: u64, want: &str) {
        let before = fs::read(path).unwrap();
        match claim(&self.host(), path, self.ask(path, offset)) {
            Err(Error::InUse(why)) => assert!(why.contains(want), "{why:?} lacks {want:?}"),
            other => panic!("not refused as {want:?}: {other:?}"),
        }
        assert_eq!(fs::read(path).unwrap(), before);
    }

    fn unknown(&self, path: &Path, want: &str) {
        match claim(&self.host(), path, ASK) {
            Err(Error::UseUnknown(why)) => assert!(why.contains(want), "{why:?} lacks {want:?}"),
            other => panic!("not refused as {want:?}: {other:?}"),
        }
    }

    /// What is to be formatted at `offset` is `len` bytes.
    fn filesystem(&self, node: &Path, offset: u64, len: u64) {
        let key = (node.to_path_buf(), offset);
        self.lengths.borrow_mut().insert(key, len);
    }

    fn ask(&self, node: &Path, offset: u64) -> Ask {
        let length = self
            .lengths
            .borrow()
            .get(&(node.to_path_buf(), offset))
            .copied();
        Ask {
            start: offset,
            end: length.map_or(u64::MAX, |len| offset + len),
            ..ASK
        }
    }

    fn allowed(&self, path: &Path, offset: u64) -> Claim {
        claim(&self.host(), path, self.ask(path, offset)).unwrap()
    }
}

/// One mountinfo line.
fn line(number: &str, at: &str, source: &str) -> String {
    format!("36 35 {number} / {at} rw,noatime shared:1 - vfat {source} rw\n")
}

/// sda (8:0): sda1 covers 1 MiB..3 MiB, sda2 covers 3 MiB..5 MiB.
fn disk(w: &World) -> (PathBuf, PathBuf, PathBuf) {
    let sda = w.block("sda", 8, 0, None);
    let a = w.block("sda/sda1", 8, 1, Some((2048, 4096)));
    let b = w.block("sda/sda2", 8, 2, Some((6144, 4096)));
    (sda, a, b)
}

const MIB: u64 = 1 << 20;

#[test]
fn an_unmounted_device_and_an_ordinary_image_are_allowed() {
    let w = World::new("free");
    let (_, a, _) = disk(&w);
    let img = w.image("v.img");
    w.mounts(&line("8:2", "/data", "/dev/sda2"));
    w.allowed(&a, 0);
    w.allowed(&img, 0);
    w.allowed(&img, 4096);
    assert_eq!(*w.asked.borrow(), [a]);
}

#[test]
fn a_mounted_device_is_refused_by_number_under_any_name() {
    let w = World::new("number");
    let (_, a, _) = disk(&w);
    w.mounts(&line("8:1", "/mnt/my\\040disk", "/dev/root"));
    w.refused(&a, 0, "it is mounted at /mnt/my disk");
    let alias = w.node("by-label", device(8, 1));
    w.refused(&alias, 0, "it is mounted at /mnt/my disk");
    assert!(w.asked.borrow().is_empty(), "refused before it was opened");
}

/// btrfs gives its mounts a number no device has.
#[test]
fn a_mount_whose_number_is_not_the_devices_is_found_by_its_source() {
    let w = World::new("source");
    let (_, a, _) = disk(&w);
    let alias = w.node("mapper-name", device(8, 1));
    w.mounts(&line("0:44", "/b", &alias.display().to_string()));
    w.refused(&a, 0, "it is mounted at /b");
}

#[test]
fn a_device_the_kernel_holds_is_refused_though_the_mount_list_has_no_such_line() {
    let w = World::new("busy");
    let (_, a, _) = disk(&w);
    w.busy.borrow_mut().push(a.clone());
    w.refused(&a, 0, "in use");
    w.busy.borrow_mut().clear();
    w.allowed(&a, 0);
}

#[test]
fn a_whole_disk_with_an_offset_answers_for_the_partition_there() {
    let w = World::new("offset");
    let (sda, a, b) = disk(&w);
    w.mounts(&line("8:1", "/one", "/dev/sda1"));
    w.filesystem(&sda, MIB, 2 * MIB);
    w.filesystem(&sda, 3 * MIB, 2 * MIB);
    // The kernel refuses the whole disk while any partition is mounted.
    w.busy.borrow_mut().extend([sda.clone(), a]);
    w.refused(&sda, MIB, "it is mounted at /one");
    // No superblock says where a filesystem at 0 ends, so it reaches sda1.
    w.refused(&sda, 0, "it is mounted at /one");
    // sda2 is not mounted.
    w.allowed(&sda, 3 * MIB);
    assert_eq!(w.asked.borrow().last(), Some(&b));
    w.busy.borrow_mut().push(b);
    w.refused(&sda, 3 * MIB, "in use");
}

#[test]
fn a_partition_of_a_disk_mounted_whole_is_refused() {
    let w = World::new("whole");
    let (_, a, _) = disk(&w);
    w.mounts(&line("8:0", "/whole", "/dev/sda"));
    w.refused(&a, 0, "it is mounted at /whole");
}

#[test]
fn a_device_under_a_mounted_one_is_refused() {
    let w = World::new("holder");
    let (_, a, _) = disk(&w);
    w.block("dm-0", 253, 0, None);
    let slaves = w.dir.join("sys/block/dm-0/slaves");
    fs::create_dir_all(&slaves).unwrap();
    std::os::unix::fs::symlink(w.dir.join("sys/block/sda/sda1"), slaves.join("sda1")).unwrap();
    w.allowed(&a, 0);
    w.mounts(&line("253:0", "/crypt", "/dev/mapper/x"));
    w.refused(&a, 0, "it is mounted at /crypt");
}

#[test]
fn an_image_attached_to_a_loop_device_is_refused_under_any_name() {
    let w = World::new("loop");
    let img = w.image("v.img");
    w.allowed(&img, 0);
    w.attach("loop3", 3, &img, 0, 0);
    w.refused(&img, 0, "it is attached to /dev/loop3");
    let sym = w.dir.join("sym");
    std::os::unix::fs::symlink(&img, &sym).unwrap();
    w.refused(&sym, 0, "it is attached to /dev/loop3");
    let hard = w.dir.join("hard");
    fs::hard_link(&img, &hard).unwrap();
    w.refused(&hard, 0, "it is attached to /dev/loop3");
    w.allowed(&w.image("other.img"), 0);
}

#[test]
fn a_loop_device_over_another_part_of_the_image_is_not_in_the_way() {
    let w = World::new("loop-span");
    let img = w.image("v.img");
    w.attach("loop0", 0, &img, 0, 4096);
    w.allowed(&img, 4096);
    w.refused(&img, 1024, "it is attached to /dev/loop0");
    w.filesystem(&img, 0, 4096);
    w.attach("loop1", 1, &img, 4096, 0);
    w.refused(&img, 4096, "it is attached to /dev/loop1");
}

#[test]
fn an_unmounted_loop_device_is_allowed_and_a_mounted_one_over_the_same_file_is_not() {
    let w = World::new("loop-target");
    let img = w.image("v.img");
    let l0 = w.attach("loop0", 0, &img, 0, 0);
    w.allowed(&l0, 0);
    w.mounts(&line("7:0", "/l", "/dev/loop0"));
    w.refused(&l0, 0, "it is mounted at /l");
    w.mounts("");
    w.attach("loop1", 1, &img, 0, 0);
    w.allowed(&l0, 0);
    w.mounts(&line("7:1", "/l", "/dev/loop1"));
    w.refused(&l0, 0, "it is mounted at /l");
}

#[test]
fn a_loop_device_over_a_block_device_is_in_the_way() {
    let w = World::new("loop-block");
    let (sda, a, b) = disk(&w);
    w.attach("loop0", 0, &a, 0, 0);
    w.refused(&a, 0, "it is attached to /dev/loop0");
    w.refused(&sda, MIB, "it is attached to /dev/loop0");
    w.allowed(&b, 0);
}

/// `losetup -o` over the disk reaches a partition's bytes.
#[test]
fn a_loop_device_over_the_whole_disk_is_in_the_partitions_way() {
    let w = World::new("loop-disk");
    let (sda, a, b) = disk(&w);
    w.attach("loop0", 0, &sda, MIB, 2 * MIB);
    w.refused(&a, 0, "it is attached to /dev/loop0");
    w.refused(&sda, MIB, "it is attached to /dev/loop0");
    w.allowed(&b, 0);
    w.filesystem(&sda, 3 * MIB, 2 * MIB);
    w.allowed(&sda, 3 * MIB);
}

/// A FUSE mount names the image itself as its source.
#[test]
fn an_image_mounted_as_a_file_is_refused() {
    let w = World::new("fuse");
    let img = w.image("v.img");
    w.mounts(&line("0:50", "/fuse", &img.display().to_string()));
    w.refused(&img, 0, "it is mounted at /fuse");
}

#[test]
fn a_locked_image_is_refused_until_the_lock_goes() {
    let w = World::new("lock");
    let img = w.image("v.img");
    let first = w.allowed(&img, 0);
    w.refused(&img, 0, "another process holds a lock on it");
    drop(first);
    w.allowed(&img, 0);
}

/// As a child forked while the claim was held has it.
#[test]
fn a_copied_descriptor_does_not_keep_the_lock() {
    let w = World::new("copy");
    let img = w.image("v.img");
    let held = w.allowed(&img, 0);
    let copy = held.held.try_clone().unwrap();
    drop(held);
    w.allowed(&img, 0);
    drop(copy);
}

#[test]
fn a_path_that_changes_after_the_claim_is_not_opened() {
    let w = World::new("swap");
    let img = w.image("v.img");
    let held = w.allowed(&img, 0);
    held.open_rw(&img).unwrap();
    fs::rename(w.image("new.img"), &img).unwrap();
    assert!(matches!(held.open_rw(&img), Err(Error::InUse(_))));
}

#[test]
fn device_numbers_split_as_linux_packs_them() {
    assert_eq!(numbers(0x801), (8, 1));
    // 259:300 and 4660:5, as makedev gives them.
    assert_eq!(numbers(0x0011_032c), (259, 0x12c));
    assert_eq!(numbers(0x1000_0002_3405), (0x1234, 5));
}

/// Review point 1: what is locked, measured and written is one thing.
#[test]
fn a_node_swapped_before_the_exclusive_open_is_refused() {
    let w = World::new("swap-device");
    let (_, a, b) = disk(&w);
    let (from, to) = (b, a.clone());
    *w.during.borrow_mut() = Some(Box::new(move || {
        let _ = fs::remove_file(&to);
        let _ = fs::hard_link(&from, &to);
    }));
    match claim(&w.host(), &a, ASK) {
        Err(Error::InUse(why)) => assert!(why.contains("named something else"), "{why}"),
        other => panic!("{other:?}"),
    }
}

/// The lock is on the file that was asked about, not on what has its name now.
#[test]
fn the_lock_the_size_and_the_write_are_of_one_file() {
    let w = World::new("one-file");
    let img = w.image("v.img");
    let held = w.allowed(&img, 0);
    let old = w.dir.join("old");
    fs::rename(&img, &old).unwrap();
    fs::write(&img, b"another").unwrap();
    assert!(matches!(held.open_rw(&img), Err(Error::InUse(_))));
    w.refused(&old, 0, "another process holds a lock on it");
    w.allowed(&img, 0);
}

/// Review point 2.
#[test]
fn a_mounted_partition_of_another_loop_device_over_the_file_is_refused() {
    let w = World::new("loop-part");
    let img = w.image("v.img");
    let l0 = w.attach("loop0", 0, &img, MIB, MIB);
    w.attach("loop1", 1, &img, 0, 0);
    w.block("loop1/loop1p1", 259, 1, Some((2048, 2048)));
    w.block("loop1/loop1p2", 259, 2, Some((4096, 2048)));
    w.allowed(&l0, 0);
    w.mounts(&line("259:2", "/two", "/dev/loop1p2"));
    w.allowed(&l0, 0);
    w.mounts(&line("259:1", "/one", "/dev/loop1p1"));
    w.refused(&l0, 0, "it is mounted at /one");
}

#[test]
fn loop_devices_over_separate_parts_of_a_file_do_not_meet() {
    let w = World::new("loop-apart");
    let img = w.image("v.img");
    let l0 = w.attach("loop0", 0, &img, 0, MIB);
    w.attach("loop1", 1, &img, MIB, 0);
    w.mounts(&line("7:1", "/l", "/dev/loop1"));
    w.allowed(&l0, 0);
    // An unlimited loop0 whose filesystem ends before loop1 starts.
    let l2 = w.attach("loop2", 2, &img, 0, 0);
    w.refused(&l2, 0, "it is mounted at /l");
    w.filesystem(&l2, 0, MIB);
    w.allowed(&l2, 0);
}

#[test]
fn a_loop_over_one_partition_does_not_block_the_rest_of_the_disk() {
    let w = World::new("loop-sibling");
    let (sda, a, _) = disk(&w);
    w.attach("loop0", 0, &a, 0, 0);
    w.filesystem(&sda, MIB, 2 * MIB);
    w.filesystem(&sda, 3 * MIB, 2 * MIB);
    w.allowed(&sda, 3 * MIB);
    w.refused(&sda, MIB, "it is attached to /dev/loop0");
}

/// sysfs names a path: another file can have it, or none.
#[test]
fn a_loop_devices_own_answer_is_taken_over_the_path_sysfs_gives() {
    let w = World::new("loop-own");
    let img = w.image("v.img");
    let decoy = w.image("decoy.img");
    let node = w.attach("loop0", 0, &decoy, 0, 0);
    let meta = fs::metadata(&img).unwrap();
    let status = LoopStatus {
        dev: meta.dev(),
        ino: meta.ino(),
        rdev: 0,
        offset: 0,
        limit: 0,
    };
    w.statuses.borrow_mut().insert(node.clone(), status);
    w.refused(&img, 0, "it is attached to /dev/loop0");
    w.allowed(&decoy, 0);
    // Over a block device.
    let (_, a, b) = disk(&w);
    let rdev = (8 << 8) | 1;
    w.statuses
        .borrow_mut()
        .insert(node, LoopStatus { rdev, ..status });
    w.refused(&a, 0, "it is attached to /dev/loop0");
    w.allowed(&b, 0);
}

/// Review point 3.
#[test]
fn a_device_is_refused_when_the_system_does_not_answer_and_an_image_has_a_note() {
    for gone in ["proc/self/mountinfo", "sys/block"] {
        let w = World::new("silent");
        let a = w.node("plain", device(8, 1));
        w.block("sdb", 8, 1, None);
        let img = w.image("v.img");
        w.allowed(&a, 0);
        assert!(w.allowed(&img, 0).notes.is_empty());
        let gone = w.dir.join(gone);
        if gone.is_dir() {
            fs::remove_dir_all(&gone).unwrap();
        } else {
            fs::remove_file(&gone).unwrap();
        }
        w.unknown(&a, "cannot read");
        let held = w.allowed(&img, 0);
        assert_eq!(held.notes.len(), 1, "{:?}", held.notes);
        assert!(held.notes[0].contains("only its lock"), "{:?}", held.notes);
        w.refused(&img, 0, "another process holds a lock on it");
    }
}

#[test]
fn an_empty_mount_list_and_a_device_sysfs_does_not_have_are_no_answer() {
    let w = World::new("no-answer");
    let (_, a, _) = disk(&w);
    fs::write(w.dir.join("proc/self/mountinfo"), "").unwrap();
    w.unknown(&a, "lists nothing");
    w.mounts("");
    let stray = w.node("stray", device(9, 9));
    w.unknown(&stray, "dev/block/9:9");
}

#[test]
fn a_loop_device_over_nothing_that_can_be_named_stops_a_device_not_an_image() {
    let w = World::new("loop-deleted");
    let (_, a, _) = disk(&w);
    let img = w.image("v.img");
    w.attach("loop0", 0, &w.dir.join("gone (deleted)"), 0, 0);
    w.unknown(&a, "cannot tell what /dev/loop0 is attached to");
    assert_eq!(
        w.allowed(&img, 0).notes,
        ["cannot tell what /dev/loop0 is attached to"]
    );
}

/// Review point 4: a partition's claim does not cover what is past its end.
#[test]
fn a_filesystem_that_ends_past_its_partition_claims_the_whole_disk() {
    let w = World::new("past");
    let (sda, _, b) = disk(&w);
    w.filesystem(&sda, MIB, 3 * MIB);
    w.allowed(&sda, MIB);
    assert_eq!(*w.asked.borrow(), std::slice::from_ref(&sda));
    w.busy.borrow_mut().push(sda.clone());
    w.refused(&sda, MIB, "in use");
    w.busy.borrow_mut().clear();
    w.mounts(&line("8:2", "/two", "/dev/sda2"));
    w.refused(&sda, MIB, "it is mounted at /two");
    w.mounts("");
    // No superblock, no end: the whole disk.
    w.allowed(&sda, 3 * MIB);
    assert_eq!(w.asked.borrow().last(), Some(&sda));
    w.filesystem(&sda, 3 * MIB, 2 * MIB);
    w.allowed(&sda, 3 * MIB);
    assert_eq!(w.asked.borrow().last(), Some(&b));
}

/// Review point 5.
#[test]
fn an_image_that_cannot_be_locked_is_refused_unless_asked() {
    let w = World::new("no-lock");
    let img = w.image("v.img");
    let ask = Ask {
        allow_no_lock: true,
        ..ASK
    };
    let lock = w.allowed(&img, 0);
    assert!(matches!(claim(&w.host(), &img, ask), Err(Error::InUse(_))));
    drop(lock);
    *w.no_locks.borrow_mut() = true;
    w.unknown(&img, "could not lock it");
    let held = claim(&w.host(), &img, ask).unwrap();
    assert!(held.notes[0].contains("could not lock it"));
    // Nothing is left to say the image is not in use.
    drop(held);
    fs::remove_file(w.dir.join("proc/self/mountinfo")).unwrap();
    assert!(matches!(
        claim(&w.host(), &img, ask),
        Err(Error::UseUnknown(_))
    ));
}

/// udev holds a lock on a disk while it looks at it: only images are locked.
#[test]
fn a_device_is_not_locked() {
    let w = World::new("device-lock");
    let (_, a, _) = disk(&w);
    let other = File::open(&a).unwrap();
    other.lock().unwrap();
    w.allowed(&a, 0);
    *w.no_locks.borrow_mut() = true;
    w.allowed(&a, 0);
}

impl World {
    /// A device made of others, as LVM, RAID and dm-crypt are.
    fn over(&self, name: &str, major: u64, minor: u64, slaves: &[&str]) -> PathBuf {
        let node = self.block(name, major, minor, None);
        let dir = self.dir.join("sys/block").join(name).join("slaves");
        fs::create_dir_all(&dir).unwrap();
        for slave in slaves {
            let last = slave.rsplit('/').next().unwrap();
            std::os::unix::fs::symlink(self.dir.join("sys/block").join(slave), dir.join(last))
                .unwrap();
        }
        node
    }

    /// The same for a logical volume.
    fn volume(&self, name: &str, minor: u64, slaves: &[&str]) -> PathBuf {
        let node = self.over(name, 253, minor, slaves);
        let dm = self.dir.join("sys/block").join(name).join("dm");
        fs::create_dir_all(&dm).unwrap();
        fs::write(dm.join("uuid"), format!("LVM-group{minor}\n")).unwrap();
        node
    }
}

/// Two logical volumes of one group: neither is under the other.
#[test]
fn a_logical_volume_beside_a_mounted_one_is_allowed() {
    let w = World::new("lvm");
    let (sda, a, b) = disk(&w);
    let root = w.volume("dm-0", 0, &["sda/sda1"]);
    let home = w.volume("dm-1", 1, &["sda/sda1"]);
    w.mounts(&line("253:0", "/", "/dev/mapper/vg-root"));
    w.allowed(&home, 0);
    w.allowed(&b, 0);
    w.refused(&root, 0, "it is mounted at /");
    // What it is made of is under it.
    w.refused(&a, 0, "it is mounted at /");
    w.filesystem(&sda, MIB, 2 * MIB);
    w.refused(&sda, MIB, "it is mounted at /");
    // And a volume is refused when what it is made of is mounted itself.
    w.mounts(&line("8:1", "/raw", "/dev/sda1"));
    w.refused(&home, 0, "it is mounted at /raw");
}

#[test]
fn a_device_stacked_twice_is_refused_at_each_level() {
    let w = World::new("crypt");
    disk(&w);
    let home = w.volume("dm-1", 1, &["sda/sda1"]);
    w.volume("dm-2", 2, &["sda/sda1"]);
    let crypt = w.over("dm-3", 253, 3, &["dm-1"]);
    w.mounts(&line("253:3", "/secret", "/dev/mapper/c"));
    w.refused(&crypt, 0, "it is mounted at /secret");
    w.refused(&home, 0, "it is mounted at /secret");
    w.allowed(&w.dir.join("dev/dm-2"), 0);
}

#[test]
fn a_partition_of_a_raid_beside_a_mounted_one_is_allowed() {
    let w = World::new("raid");
    let (_, a, _) = disk(&w);
    w.block("sdb", 8, 16, None);
    w.block("sdb/sdb1", 8, 17, Some((2048, 4096)));
    let md = w.over("md0", 9, 0, &["sda/sda1", "sdb/sdb1"]);
    let p1 = w.block("md0/md0p1", 259, 1, Some((0, 2048)));
    let p2 = w.block("md0/md0p2", 259, 2, Some((2048, 2048)));
    w.mounts(&line("259:1", "/one", "/dev/md0p1"));
    w.allowed(&p2, 0);
    w.refused(&p1, 0, "it is mounted at /one");
    w.refused(&md, 0, "it is mounted at /one");
    w.refused(&a, 0, "it is mounted at /one");
    // The same with a logical volume on the second partition.
    let lv = w.volume("dm-0", 0, &["md0/md0p2"]);
    w.allowed(&lv, 0);
    w.mounts(&line("253:0", "/lv", "/dev/mapper/lv"));
    w.allowed(&p1, 0);
    w.refused(&p2, 0, "it is mounted at /lv");
}

/// Neither LVM nor a partition hides a loop device over the same bytes.
#[test]
fn a_loop_device_over_one_logical_volume_does_not_block_another() {
    let w = World::new("lvm-loop");
    disk(&w);
    let root = w.volume("dm-0", 0, &["sda/sda1"]);
    let home = w.volume("dm-1", 1, &["sda/sda1"]);
    w.attach("loop0", 0, &root, 0, 0);
    w.allowed(&home, 0);
    w.refused(&root, 0, "it is attached to /dev/loop0");
}

/// A raw (character) device has no exclusive open and no place in sysfs.
#[test]
fn a_device_that_can_be_neither_claimed_nor_locked_is_refused() {
    let w = World::new("raw");
    let raw = w.node(
        "raw1",
        Identity {
            block: false,
            ..device(162, 1)
        },
    );
    w.unknown(&raw, "cannot be claimed");
}

/// As before there was a check, with a note that there is none.
#[test]
fn off_linux_and_macos_a_disk_is_taken_with_a_note() {
    let w = World::new("other-unix");
    let a = w.node("wd0a", device(0, 1));
    let host = Host {
        system: System::OtherUnix,
        ..w.host()
    };
    assert_eq!(claim(&host, &a, ASK).unwrap().notes, [UNCHECKED_DISK]);
    let img = w.image("v.img");
    assert!(claim(&host, &img, ASK).unwrap().notes.is_empty());
}

/// A new file has its size only once it is claimed, and one that cannot be
/// claimed is not left behind.
#[test]
fn a_new_file_is_claimed_before_it_has_a_size() {
    use super::super::Device;
    let w = World::new("create");
    let img = w.dir.join("new.img");
    let device = Device::create(&img, 0, 8192).unwrap();
    assert_eq!(fs::metadata(&img).unwrap().len(), 8192);
    assert!(matches!(Device::open(&img, 0, 8192), Err(Error::InUse(_))));
    drop(device);
    // One that is there is not touched.
    assert!(matches!(Device::create(&img, 0, 16384), Err(Error::Io(_))));
    assert_eq!(fs::metadata(&img).unwrap().len(), 8192);
    // No filesystem holds a file of this size.
    let huge = w.dir.join("huge.img");
    assert!(Device::create(&huge, 0, u64::MAX).is_err());
    assert!(!huge.exists());
}

/// The same image on two loop devices, and an encrypted device on each: two
/// devices over the same bytes, and nothing says they keep apart.
#[test]
fn two_mapped_devices_over_the_same_bytes_are_not_neighbours() {
    let w = World::new("crypt-loops");
    let img = w.image("v.img");
    w.attach("loop0", 0, &img, 0, 0);
    w.attach("loop1", 1, &img, 0, 0);
    let one = w.over("dm-0", 253, 0, &["loop0"]);
    let two = w.over("dm-1", 253, 1, &["loop1"]);
    w.allowed(&one, 0);
    w.mounts(&line("253:1", "/two", "/dev/mapper/two"));
    w.refused(&one, 0, "it is mounted at /two");
    w.refused(&two, 0, "it is mounted at /two");
}

#[test]
fn only_two_logical_volumes_on_one_device_are_neighbours() {
    let w = World::new("not-lvm");
    disk(&w);
    let volume = w.volume("dm-0", 0, &["sda/sda1"]);
    let other = w.over("dm-1", 253, 1, &["sda/sda1"]);
    let third = w.over("dm-2", 253, 2, &["sda/sda1"]);
    w.mounts(&line("253:1", "/other", "/dev/mapper/other"));
    w.refused(&volume, 0, "it is mounted at /other");
    w.refused(&third, 0, "it is mounted at /other");
    w.mounts(&line("253:0", "/volume", "/dev/mapper/volume"));
    w.refused(&other, 0, "it is mounted at /volume");
}

/// A copied volume group on a second loop device has the same bytes under
/// another name.
#[test]
fn logical_volumes_on_two_loop_devices_over_one_file_are_not_neighbours() {
    let w = World::new("lvm-loops");
    let img = w.image("v.img");
    w.attach("loop0", 0, &img, 0, 0);
    w.attach("loop1", 1, &img, 0, 0);
    let one = w.volume("dm-0", 0, &["loop0"]);
    w.volume("dm-1", 1, &["loop1"]);
    let beside = w.volume("dm-2", 2, &["loop1"]);
    w.mounts(&line("253:1", "/copy", "/dev/mapper/copy"));
    w.refused(&one, 0, "it is mounted at /copy");
    w.allowed(&beside, 0);
}

/// A file that is held locked by somebody, made at `path` in place of a new one.
fn swapped_in(path: &Path, made: &Path) -> fs::File {
    fs::rename(path, made).unwrap();
    fs::write(path, b"someone else's").unwrap();
    let other = fs::File::open(path).unwrap();
    other.lock().unwrap();
    other
}

/// The path names another file by the time the claim is made, and the claim is
/// refused: that file is not the one made here and is not removed.
#[test]
fn a_new_file_that_is_swapped_for_another_is_not_removed_when_it_is_refused() {
    use super::super::Device;
    let w = World::new("create-swap");
    let img = w.dir.join("swap.img");
    let made = w.dir.join("made.img");
    let held = RefCell::new(None);
    let result = Device::create_between(&img, 0, 8192, || {
        *held.borrow_mut() = Some(swapped_in(&img, &made));
    });
    assert_eq!(
        fs::read(&img).ok().as_deref(),
        Some(&b"someone else's"[..]),
        "the other file was removed"
    );
    assert_eq!(fs::metadata(&made).unwrap().len(), 0);
    let Err(Error::InUse(why)) = result else {
        panic!("{:?}", result.map(|_| ()));
    };
    assert!(why.contains("no longer the file made for it"), "{why}");
}

/// A new file the claim refuses is the one made here, and is removed.
#[test]
fn a_new_file_that_is_refused_is_removed() {
    use super::super::Device;
    let w = World::new("create-refused");
    let img = w.dir.join("refused.img");
    let held = RefCell::new(None);
    let result = Device::create_between(&img, 0, 8192, || {
        let file = fs::File::open(&img).unwrap();
        file.lock().unwrap();
        *held.borrow_mut() = Some(file);
    });
    assert!(matches!(result, Err(Error::InUse(_))));
    assert!(!img.exists());
}

/// A name that is a link leading nowhere is not made through: the link and what it
/// names are as they were, and the error says what it is.
#[test]
fn a_dangling_link_is_refused_with_its_own_message() {
    use super::super::Device;
    let w = World::new("create-dangling");
    let link = w.dir.join("link.img");
    let target = w.dir.join("target.img");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let Err(Error::Io(error)) = Device::create(&link, 0, 8192) else {
        panic!("a link that leads nowhere was made through");
    };
    let said = error.to_string();
    assert!(
        said.contains("is a symbolic link to a file that is not there"),
        "{said}"
    );
    assert!(
        said.contains("remove the link, or name the file itself"),
        "{said}"
    );
    assert!(fs::symlink_metadata(&link)
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(!target.exists());
}

/// What is said of a target that could not be checked: for a disk, not for an image
/// that took no lock.
#[test]
fn only_a_disk_that_could_not_be_checked_is_said_so_of() {
    let path = Path::new("/dev/da0");
    assert_eq!(
        super::super::unchecked_notice(&[UNCHECKED_DISK.to_string()], path).as_deref(),
        Some(
            "mkfs.fat: /dev/da0: note: this system cannot say whether a disk is in use, so it was not checked"
        )
    );
    let locks = ["it could not be locked".to_string()];
    assert_eq!(super::super::unchecked_notice(&locks, path), None);
    assert_eq!(super::super::unchecked_notice(&[], path), None);
}
