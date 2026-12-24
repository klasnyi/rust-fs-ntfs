// What Swift calls in the NTFS layer; see layer/src/device.rs.
#include <stddef.h>
#include <stdint.h>

/// Formats the partition open for reading and writing as `fd`. 0: done; 1: `message` says why not.
int disks_format_ntfs(int fd, uint64_t size, uint32_t sector, const char *label, char *message, size_t room);
