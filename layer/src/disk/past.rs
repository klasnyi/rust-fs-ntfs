//! What goes to the disk past the queue: large pieces of files on the move, and the first sector.

use super::{sum, Disk, Raw, WRITE_LIMIT};
use fs_ntfs::block_io::BlockIo;

impl<R: Raw> Disk<R> {
    /// Content of a file goes to a place free until now. Before anything leads there, it is read from the disk and compared.
    pub fn copy(&mut self, from: u64, to: u64, length: u64) -> Result<(), String> {
        self.unread = false;
        self.check(to, length as usize)?;
        let mut b = vec![0; length.min(WRITE_LIMIT as u64) as usize];
        let mut done = 0;
        while done < length {
            let n = (length - done).min(b.len() as u64) as usize;
            let read = self.read_exact_at(from + done, &mut b[..n]);
            self.unread = read.is_err();
            read?;
            self.write_content(to + done, &b[..n])?;
            self.copies.push((to + done, n, sum(&b[..n])));
            done += n as u64;
        }
        Ok(())
    }

    /// The first sector of the volume and its copy at the end. They go past the queue and the journal, which never tells of them:
    /// nothing may wait. The copy first, so that one of them is always whole.
    pub fn change_first(&mut self, change: impl Fn(&mut [u8])) -> Result<(), String> {
        if !self.waiting.is_empty() {
            return Err("something waits".into());
        }
        let mut b = vec![0; self.sector];
        self.raw.read(0, &mut b)?;
        change(&mut b);
        let total = u64::from_le_bytes(b[0x28..0x30].try_into().expect("8 bytes"));
        let copy = total.checked_mul(self.sector as u64).ok_or("the size is damaged")?;
        self.check(copy, self.sector)?;
        self.raw.barrier()?;
        for at in [copy, 0] {
            self.raw.write(at, &b)?;
            self.raw.barrier()?;
        }
        self.forget();
        Ok(())
    }
}
