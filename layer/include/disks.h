// What Swift calls in the NTFS layer; see layer/src/device.rs.
#include <stddef.h>
#include <stdint.h>

/// Formats a partition open for reading and writing: `fd` is the partition itself and `at` is 0, or the whole
/// disk and the partition starts at `at`. 0: done; 1: `message` says why not.
int disks_format_ntfs(int fd, uint64_t at, uint64_t size, uint32_t sector, const char *label, char *message, size_t room);

/// Opens an NTFS partition to look at what is on it, past macOS; nothing is written. NULL: `message` says why not.
/// `fd` has to stay open until `disks_close_ntfs`.
void *disks_open_ntfs(int fd, uint64_t size, uint32_t sector, char *message, size_t room);

/// Calls back for every name in the folder with this record; 0 is the root of the disk. `kind`: 0 a file, 1 a folder;
/// 2 is added if Windows keeps something else in place of the content (a link, a file packed as programs are, one that is
/// only in the cloud), 4 if it is encrypted. `streams`: how many named streams it has, but for the mark «from the internet»
/// and what a server keeps for a Mac with nothing in it.
/// 0: done; 1: `message` says why not.
int disks_list_ntfs(void *volume, uint64_t folder, void *context,
                    void (*each)(void *context, const char *name, uint64_t record, uint64_t size, int kind, int streams),
                    char *message, size_t room);
void disks_close_ntfs(void *volume);

/// Another name for the NTFS volume on the open partition, its files stay.
int disks_label_ntfs(int fd, uint64_t size, uint32_t sector, const char *label, char *message, size_t room);
