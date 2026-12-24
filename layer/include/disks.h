// What Swift calls in the NTFS layer; see layer/src/device.rs.
#include <stddef.h>
#include <stdint.h>

/// Formats a partition open for reading and writing: `fd` is the partition itself and `at` is 0, or the whole
/// disk and the partition starts at `at`. 0: done; 1: `message` says why not.
int disks_format_ntfs(int fd, uint64_t at, uint64_t size, uint32_t sector, const char *label, char *message, size_t room);

/// Another name for the NTFS volume on the open partition, its files stay.
int disks_label_ntfs(int fd, uint64_t size, uint32_t sector, const char *label, char *message, size_t room);
