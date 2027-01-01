// What Swift calls in the NTFS layer; see layer/src/device.rs.
// 0 means done; otherwise it is a number from <errno.h>, and `message` says more, for the log.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/// Formats a partition open for reading and writing: `fd` is the partition itself and `at` is 0, or the whole
/// disk and the partition starts at `at`.
int disks_format_ntfs(int fd, uint64_t at, uint64_t size, uint32_t sector, const char *label, char *message, size_t room);

/// Another name for the NTFS volume on the open partition, its files stay.
int disks_label_ntfs(int fd, uint64_t size, uint32_t sector, const char *label, char *message, size_t room);

/// The key of a partition locked with BitLocker, by its password or the 48 digits of its recovery key; nothing is written, and the secret
/// is not kept. It takes a quarter of a second. EFTYPE: it is not locked with BitLocker. EAUTH: the secret is wrong. ENEEDAUTH: there is no
/// password on it, only a recovery key. EBUSY: Windows has not finished locking or unlocking it. ENOTSUP: it is locked in a way of Windows 7
/// and earlier, or in an unknown one. EILSEQ: what BitLocker keeps on it is damaged. `at` is as for `disks_format_ntfs`.
int disks_unlock(int fd, uint64_t at, uint64_t size, uint32_t sector, const char *secret, void **lock, char *message, size_t room);

/// Whole sectors of the volume behind the lock, whatever its format is. Any thread may ask, several at a time.
int disks_read_locked(const void *lock, int fd, uint64_t at, uint64_t offset, void *to, size_t count, char *message, size_t room);

/// The key is forgotten. A volume opened with it stays open.
void disks_forget_lock(void *lock);

/// Opens an NTFS partition past macOS; without `writable` nothing is written. A disk that must not be written to is opened for reading
/// all the same, and `only_read` says why: 1 Windows or this app has not closed it, 2 Windows sleeps and will come back to it,
/// 3 it is damaged, or what would tell of that cannot be read, 4 its blocks are smaller than its sectors, 5 the copies of what BitLocker keeps on it differ; otherwise it is 0.
/// exFAT and FAT so damaged that their engine refuses them are not opened at all: EPERM or EIO.
/// Opened only for reading, `only_read` says why some files may not be seen: 1, 2 or 3.
/// `at` is as for `disks_format_ntfs`, `lock` is null or from `disks_unlock` for this very partition. `fd` has to stay open until `disks_close_ntfs`. All that follow are called one at a time, and not from inside of `each`.
int disks_open_ntfs(int fd, uint64_t at, uint64_t size, uint32_t sector, bool writable, const void *lock, void **volume, int *only_read, char *message, size_t room);

/// Everything is on the disk, and the disk is marked as closed until something is changed again: it may be taken out now.
int disks_rest_ntfs(void *volume, char *message, size_t room);

/// Everything is on the disk, and the disk is marked as closed. After any failure of the disk it is not, and that is EIO.
/// Whatever the answer is, `volume` is not there any more.
int disks_close_ntfs(void *volume, char *message, size_t room);

struct disks_item {
    const char *name;
    /// Leads to this very item as long as it is there, and never to another one: ENOENT. 0 is the root of the disk.
    uint64_t id;
    uint64_t size;
    /// Nanoseconds since 1970.
    int64_t created, modified;
    /// 0 a file, 1 a folder; 2 is added if Windows keeps something else in place of the content (a link, a file packed
    /// as programs are, one that is only in the cloud), 4 if it is encrypted.
    int kind;
    /// How many named streams it has, but for the mark «from the internet» and what a server keeps for a Mac with nothing in it.
    int streams;
};

/// Calls back for every name in the folder. Two names may differ only in the size of letters, Linux makes such files. Only one of
/// them can be worked with by its name, a change to the other one is refused with EPERM.
int disks_list_ntfs(void *volume, uint64_t folder, void *context,
                    void (*each)(void *context, const struct disks_item *item), char *message, size_t room);

/// EEXIST: the name is taken; large and small letters are the same.
int disks_create_ntfs(void *volume, uint64_t folder, const char *name, bool is_folder, uint64_t *id, char *message, size_t room);

/// `got` is 0 at the end of the file.
int disks_read_ntfs(void *volume, uint64_t file, uint64_t at, void *to, size_t count, size_t *got, char *message, size_t room);

/// The file grows if it has to. Small changes wait in memory for `disks_sync_ntfs`, at most 8 MB of them.
int disks_write_ntfs(void *volume, uint64_t file, uint64_t at, const void *from, size_t count, char *message, size_t room);
int disks_date_ntfs(void *volume, uint64_t id, int64_t created, int64_t modified, char *message, size_t room);

/// An extended attribute, as macOS calls it, no more of it than `count` bytes. ENOENT: there is none.
int disks_attribute_ntfs(void *volume, uint64_t id, const char *name, void *to, size_t count, size_t *got, char *message, size_t room);
int disks_set_attribute_ntfs(void *volume, uint64_t id, const char *name, const void *from, size_t count, char *message, size_t room);

/// A file or an empty folder.
int disks_remove_ntfs(void *volume, uint64_t folder, const char *name, char *message, size_t room);

/// Another name, another folder or both. With `replace` a file or an empty folder in the way goes, but only after the
/// new one is in its place.
int disks_move_ntfs(void *volume, uint64_t folder, const char *name, uint64_t to, const char *new_name, bool replace,
                    char *message, size_t room);
/// How long the partition of the volume has to be at least, no less than `wanted`: `least` is `wanted` if that very size can be made; how long the volume thinks it is, and how long it may be at most, by its blocks;
/// a partition may be longer. `wall`: what
/// does not let it be smaller, 1 the files, 2 what Windows keeps for the disk itself, 3 its earlier states of files. EPERM: the disk is not
/// one to be changed so, and `message` says why.
int disks_room_ntfs(void *volume, uint64_t wanted, uint64_t *least, uint64_t *now, uint64_t *most, int *wall, char *message, size_t room);

/// The volume gets the size of a partition of `size` bytes; the disk has been opened with a partition at least as long, now and then.
/// The files stay. `told` hears how many bytes of how many have moved, and stops the work with `false`: ECANCELED, and the size is what it was. EBADMSG: the same, because
/// a file cannot be read, and `message` is its path. EILSEQ: the disk does not keep what is written, and the size is what it was. ENOSPC: the files do
/// not fit. After any error the volume is as long as it was, as it should be or, on a nearly full disk that grows, something between, and every file is whole.
int disks_resize_ntfs(void *volume, uint64_t size, void *context, bool (*told)(void *context, uint64_t done, uint64_t all),
                      char *message, size_t room);
int disks_free_ntfs(void *volume, uint64_t *free, char *message, size_t room);

/// Everything changed so far is on the disk after this.
int disks_sync_ntfs(void *volume, char *message, size_t room);
