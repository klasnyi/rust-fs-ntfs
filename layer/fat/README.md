This is [rust-fs-fat32](https://github.com/antimatter-studios/rust-fs-fat) 0.2.1 as published on crates.io, MIT, without its command-line
tool, its tests and its documents. What is different:

- The short names of a folder are gathered once for a new name. Before, every attempt at `NAME~1`, `NAME~2` and so on read the whole
  folder again, and 600 files with like names took a minute.
- It is built with the core of the NTFS engine, 0.7.1.
