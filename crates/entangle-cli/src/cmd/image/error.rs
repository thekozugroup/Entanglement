//! Errors of `entangle image` (`ENTANGLE-E0560` to `ENTANGLE-E0579`).
//!
//! The texts hold names of files that strangers chose, and messages of other
//! programs and machines. They are printed on a terminal, so control
//! characters in them are escaped here, for every place that prints one.

use std::fmt::Display;
use std::path::PathBuf;

use crate::cmd::logs::escape_controls;

/// `text` without control characters.
fn plain(text: impl Display) -> String {
    escape_controls(&text.to_string()).into_owned()
}

/// Why an image job, or one photo of it, failed.
#[derive(Debug, thiserror::Error)]
pub(super) enum ImageError {
    /// ENTANGLE-E0560: the arguments name nothing that can be processed.
    #[error("ENTANGLE-E0560: {}", plain(.0))]
    Input(String),

    /// ENTANGLE-E0561: the place for the results cannot be used.
    #[error("ENTANGLE-E0561: {}", plain(.0))]
    Output(String),

    /// ENTANGLE-E0562: the file is not an image this command can read.
    #[error("ENTANGLE-E0562: cannot read this image: {}", plain(.0))]
    Decode(String),

    /// ENTANGLE-E0563: the image is over the size limits.
    #[error(
        "ENTANGLE-E0563: the image is {width} x {height}; the limits are {max_side} pixels a \
         side and {max_pixels} pixels in all"
    )]
    TooLarge {
        /// Width in pixels.
        width: u64,
        /// Height in pixels.
        height: u64,
        /// Longest side allowed.
        max_side: u32,
        /// Largest area allowed.
        max_pixels: usize,
    },

    /// ENTANGLE-E0564: a file is already where the result belongs.
    #[error("ENTANGLE-E0564: {} {}", plain(.path.display()), plain(.reason))]
    OutputExists {
        /// The file in the way.
        path: PathBuf,
        /// What is known about it, and what to do.
        reason: String,
    },

    /// ENTANGLE-E0565: a camera RAW file, but no converter for it.
    #[error(
        "ENTANGLE-E0565: camera RAW files need an external converter, and none is installed: no \
         `dcraw_emu` on PATH. Install LibRaw's tools (Debian and Ubuntu: `apt install \
         libraw-bin`, Homebrew: `brew install libraw`) or name one with --raw-converter. PNG \
         and JPEG files work without it"
    )]
    NoRawConverter,

    /// ENTANGLE-E0566: the RAW converter could not be run or did not deliver.
    #[error("ENTANGLE-E0566: RAW converter {}: {}", plain(.converter.display()), plain(.reason))]
    RawConverter {
        /// The program.
        converter: PathBuf,
        /// What went wrong.
        reason: String,
    },

    /// ENTANGLE-E0567: which plugin to run is not clear.
    #[error("ENTANGLE-E0567: {}", plain(.0))]
    Plugin(String),

    /// ENTANGLE-E0568: no machine produced this tile.
    #[error("ENTANGLE-E0568: no machine could process the tile at ({x}, {y}): {}", plain(.reason))]
    Tile {
        /// Left edge of the tile.
        x: u32,
        /// Top edge of the tile.
        y: u32,
        /// The failure of each machine that was asked.
        reason: String,
    },

    /// ENTANGLE-E0569: a machine answered with something that is not the
    /// tile it was asked for.
    #[error("ENTANGLE-E0569: the result is not the requested tile: {}", plain(.0))]
    BadTile(String),

    /// ENTANGLE-E0570: another run is writing to the same directory.
    #[error("ENTANGLE-E0570: another `entangle image` is writing to {}", plain(.0.display()))]
    Busy(PathBuf),

    /// ENTANGLE-E0571: the job is over, and photos are missing.
    #[error("ENTANGLE-E0571: {failed} of {total} image(s) were not processed")]
    Incomplete {
        /// Photos that failed or were not started.
        failed: usize,
        /// Photos in the job.
        total: usize,
    },

    /// ENTANGLE-E0572: a file could not be read or written.
    #[error("ENTANGLE-E0572: {}: {}", plain(.path.display()), plain(.source))]
    Io {
        /// The file.
        path: PathBuf,
        /// The error of the operating system.
        source: std::io::Error,
    },
}

impl ImageError {
    /// An `map_err` adapter for file operations on `path`.
    pub(super) fn io(path: &std::path::Path) -> impl FnOnce(std::io::Error) -> Self + '_ {
        move |source| Self::Io {
            path: path.to_owned(),
            source,
        }
    }
}

/// Shorthand for this module.
pub(super) type Result<T, E = ImageError> = std::result::Result<T, E>;
