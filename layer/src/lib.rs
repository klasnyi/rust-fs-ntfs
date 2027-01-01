//! What the Finder module and the app ask of the NTFS engine.

#[cfg(target_os = "macos")]
pub mod device;
pub mod disk;
pub mod extras;
mod folder;
pub mod format;
mod holes;
mod index;
pub mod journal;
pub mod lock;
pub mod look;
pub mod names;
pub mod open;
pub mod plain;
pub mod resize;
pub mod volume;
