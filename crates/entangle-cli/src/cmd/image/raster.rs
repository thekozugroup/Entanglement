//! Linear-light RGB16 pixels and their division into tiles.
//!
//! The dark-channel plugin needs two things from the whole image: the
//! atmospheric light, computed here once, and seven pixels around each tile.
//! With both, the tiles put together again are the same, sample for sample,
//! as the whole image processed at once.

use std::io::{BufReader, Cursor, Read, Write};

use entangle_types::task::OneShotTask;
use png::{BitDepth, ColorType, ScaledFloat, SourceChromaticities};

use super::error::{ImageError, Result};

/// Largest area of one image.
pub(super) const MAX_PIXELS: usize = 64_000_000;
/// Longest side of one image.
pub(super) const MAX_SIDE: u32 = 32_768;
/// Side of a tile unless `--tile-edge` says otherwise.
pub(super) const DEFAULT_TILE_EDGE: u32 = 512;
/// Largest side of a tile: with its border it stays under the plugin's limit
/// of 2,500,000 pixels.
pub(super) const MAX_TILE_EDGE: u32 = 1536;
/// Smallest side of a tile.
pub(super) const MIN_TILE_EDGE: u32 = 16;

/// Radius of the plugin's dark-channel window, and so the border a tile needs.
const RADIUS: usize = 7;
const WINDOW: usize = 2 * RADIUS + 1;
const PPM_HEADER_LIMIT: usize = 1024;

/// The number of pixels, after the size limits were checked.
pub(super) fn checked_area(width: u32, height: u32) -> Result<usize> {
    let area = u64::from(width) * u64::from(height);
    if width == 0 || height == 0 {
        return Err(ImageError::Decode("it has no pixels".into()));
    }
    match usize::try_from(area) {
        Ok(area) if width <= MAX_SIDE && height <= MAX_SIDE && area <= MAX_PIXELS => Ok(area),
        _ => Err(ImageError::TooLarge {
            width: width.into(),
            height: height.into(),
            max_side: MAX_SIDE,
            max_pixels: MAX_PIXELS,
        }),
    }
}

/// An image in linear light: three 16-bit samples per pixel, row by row.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Raster {
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) samples: Vec<u16>,
}

impl Raster {
    pub(super) fn new(width: u32, height: u32, samples: Vec<u16>) -> Result<Self> {
        if samples.len() != checked_area(width, height)? * 3 {
            return Err(ImageError::Decode(
                "the pixel data does not match its size".into(),
            ));
        }
        Ok(Self {
            width,
            height,
            samples,
        })
    }

    /// Read a binary PPM (`P6`) with 16-bit samples, as RAW converters write
    /// it. The size limits are checked before the pixels are read.
    pub(super) fn read_ppm(reader: impl Read) -> Result<Self> {
        let bad = |what: &str| ImageError::Decode(format!("not a 16-bit P6 image: {what}"));
        let mut reader = BufReader::new(reader);
        let mut used = 0;
        let mut token = || ppm_token(&mut reader, &mut used);
        if token()? != "P6" {
            return Err(bad("wrong type"));
        }
        let (width, height, max) = (token()?, token()?, token()?);
        let number = |text: &str| text.parse::<u32>().map_err(|_| bad("wrong size"));
        let (width, height) = (number(&width)?, number(&height)?);
        if max != "65535" {
            return Err(bad("samples are not 16 bits"));
        }
        let area = checked_area(width, height)?;
        let mut samples = Vec::with_capacity(area * 3);
        let mut row = vec![0; width as usize * 6];
        for _ in 0..height {
            reader
                .read_exact(&mut row)
                .map_err(|_| bad("the pixel data ends early"))?;
            samples.extend(row.chunks_exact(2).map(be16));
        }
        if !matches!(reader.read(&mut [0]), Ok(0)) {
            return Err(bad("data after the pixels"));
        }
        Self::new(width, height, samples)
    }

    /// Divide the image into tiles of at most `edge` pixels a side, row by row.
    pub(super) fn tiles(&self, edge: u32) -> Vec<Tile> {
        let mut tiles = Vec::new();
        for y in (0..self.height).step_by(edge as usize) {
            for x in (0..self.width).step_by(edge as usize) {
                tiles.push(Tile {
                    x,
                    y,
                    width: edge.min(self.width - x),
                    height: edge.min(self.height - y),
                    image: (self.width, self.height),
                });
            }
        }
        tiles
    }

    /// The atmospheric light, by the definition in the README of the plugin:
    /// the brightest pixel among the 0.1 % with the highest dark channel.
    /// A histogram finds the lowest dark-channel value that still counts.
    ///
    /// Pixels with an `alpha` of 0 are left out: nobody sees them, and their
    /// colour is arbitrary.
    pub(super) fn atmosphere(&self, alpha: Option<&[u16]>) -> [u16; 3] {
        let visible = |index: usize| alpha.is_none_or(|a| a[index] != 0);
        let mut histogram = vec![0usize; 1 << 16];
        let mut count = 0;
        self.visit_dark(|index, value| {
            if visible(index) {
                histogram[value as usize] += 1;
                count += 1;
            }
        });
        let mut left_at_cutoff = (count / 1000).max(1);
        let mut cutoff = 0;
        for (value, count) in histogram.into_iter().enumerate().rev() {
            if count >= left_at_cutoff {
                cutoff = value as u16;
                break;
            }
            left_at_cutoff -= count;
        }
        let mut best: Option<(u32, [u16; 3])> = None;
        self.visit_dark(|index, value| {
            if !visible(index) || value < cutoff || (value == cutoff && left_at_cutoff == 0) {
                return;
            }
            if value == cutoff {
                left_at_cutoff -= 1;
            }
            let rgb = self.pixel(index);
            let sum = rgb.iter().map(|&v| u32::from(v)).sum();
            if best.is_none_or(|(most, _)| sum > most) {
                best = Some((sum, rgb));
            }
        });
        best.map_or([0; 3], |(_, rgb)| rgb)
    }

    fn pixel(&self, index: usize) -> [u16; 3] {
        let at = index * 3;
        [self.samples[at], self.samples[at + 1], self.samples[at + 2]]
    }

    /// Call `visit` with the index and dark channel of every pixel, in order.
    /// Holds one row, not a second image.
    fn visit_dark(&self, mut visit: impl FnMut(usize, u16)) {
        let (w, h) = (self.width as usize, self.height as usize);
        let mut columns = vec![SlidingMin::default(); w];
        let mut row = vec![0; w];
        for y in 0..h + RADIUS {
            if y < h {
                let mut line = SlidingMin::default();
                for x in 0..w + RADIUS {
                    let value = (x < w).then(|| {
                        let [r, g, b] = self.pixel(y * w + x);
                        r.min(g).min(b)
                    });
                    let min = line.advance(x, value);
                    if x >= RADIUS {
                        row[x - RADIUS] = min;
                    }
                }
            }
            for (x, column) in columns.iter_mut().enumerate() {
                let min = column.advance(y, (y < h).then_some(row[x]));
                if y >= RADIUS {
                    visit((y - RADIUS) * w + x, min);
                }
            }
        }
    }

    /// The request for one tile: `EDH1`, the atmospheric light, and a PNG of
    /// the tile with its border.
    pub(super) fn tile_request(&self, tile: &Tile, atmosphere: [u16; 3]) -> Result<Vec<u8>> {
        let failed = |e: png::EncodingError| ImageError::Decode(format!("encoding a tile: {e}"));
        let (left, top, width, height) = tile.with_border();
        let mut pixels = Vec::with_capacity(width as usize * height as usize * 6);
        for y in top..top + height {
            let start = (y as usize * self.width as usize + left as usize) * 3;
            for sample in &self.samples[start..start + width as usize * 3] {
                pixels.extend_from_slice(&sample.to_be_bytes());
            }
        }
        let mut request = b"EDH1".to_vec();
        for channel in atmosphere {
            request.extend_from_slice(&channel.to_be_bytes());
        }
        let mut writer = tile_encoder(&mut request, width, height)
            .write_header()
            .map_err(failed)?;
        writer.write_image_data(&pixels).map_err(failed)?;
        writer.finish().map_err(failed)?;
        Ok(request)
    }

    /// Copy the samples of a processed tile (without its border) into place.
    pub(super) fn put(&mut self, tile: &Tile, samples: &[u16]) {
        let row = tile.width as usize * 3;
        for (i, line) in samples.chunks_exact(row).enumerate() {
            let at = ((tile.y as usize + i) * self.width as usize + tile.x as usize) * 3;
            self.samples[at..at + row].copy_from_slice(line);
        }
    }
}

/// A 16-bit sample in network byte order.
pub(super) fn be16(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

/// The next word of a PPM header. Exactly one white-space byte after the word
/// is consumed: what follows the last word is pixel data.
fn ppm_token(reader: &mut impl Read, used: &mut usize) -> Result<String> {
    let bad = |what: &str| ImageError::Decode(format!("not a 16-bit P6 image: {what}"));
    let mut token = String::new();
    let mut comment = false;
    loop {
        let mut byte = [0];
        reader
            .read_exact(&mut byte)
            .map_err(|_| bad("the header ends early"))?;
        *used += 1;
        if *used > PPM_HEADER_LIMIT {
            return Err(bad("the header is too long"));
        }
        match byte[0] {
            b'\n' if comment => comment = false,
            _ if comment => {}
            b if b.is_ascii_whitespace() && token.is_empty() => {}
            b if b.is_ascii_whitespace() => return Ok(token),
            b'#' if token.is_empty() => comment = true,
            b if b.is_ascii_graphic() => token.push(char::from(b)),
            _ => return Err(bad("the header is not text")),
        }
    }
}

/// The minimum of the last [`WINDOW`] values, in constant time per step.
#[derive(Clone, Default)]
struct SlidingMin {
    positions: [usize; WINDOW],
    values: [u16; WINDOW],
    front: usize,
    len: usize,
}

impl SlidingMin {
    /// Move to `position`, adding `value` if the line has not ended.
    fn advance(&mut self, position: usize, value: Option<u16>) -> u16 {
        if self.len > 0 && position - self.positions[self.front] >= WINDOW {
            self.front = (self.front + 1) % WINDOW;
            self.len -= 1;
        }
        if let Some(value) = value {
            while self.len > 0 && self.values[(self.front + self.len - 1) % WINDOW] >= value {
                self.len -= 1;
            }
            let tail = (self.front + self.len) % WINDOW;
            self.positions[tail] = position;
            self.values[tail] = value;
            self.len += 1;
        }
        self.values[self.front]
    }
}

/// One rectangle of an image.
#[derive(Clone, Copy, Debug)]
pub(super) struct Tile {
    pub(super) x: u32,
    pub(super) y: u32,
    pub(super) width: u32,
    pub(super) height: u32,
    image: (u32, u32),
}

impl Tile {
    /// Left, top, width and height with the border, cut at the image edges.
    fn with_border(&self) -> (u32, u32, u32, u32) {
        let border = RADIUS as u32;
        let left = self.x.saturating_sub(border);
        let top = self.y.saturating_sub(border);
        let right = (self.x + self.width + border).min(self.image.0);
        let bottom = (self.y + self.height + border).min(self.image.1);
        (left, top, right - left, bottom - top)
    }

    /// The most bytes that a correct answer for this tile can have. The PNG
    /// encoder stores pixels that do not shrink as they are, in blocks and
    /// chunks whose headers take much less than the allowance.
    pub(super) fn answer_limit(&self) -> u64 {
        let (_, _, width, height) = self.with_border();
        let pixels = (u64::from(width) * 6 + 1) * u64::from(height);
        (pixels + pixels / 16 + 16 * 1024).min(OneShotTask::DEFAULT_MAX_OUTPUT_BYTES)
    }

    /// Read the answer of a machine and return the samples of the tile
    /// without its border. The bytes come from another machine, so
    /// everything about them is checked before it is decoded.
    pub(super) fn read_result(&self, bytes: &[u8]) -> Result<Vec<u16>> {
        let bad = |what: String| ImageError::BadTile(what);
        let failed = |e: png::DecodingError| ImageError::BadTile(e.to_string());
        let (left, top, width, height) = self.with_border();
        only_expected_chunks(bytes)?;
        let mut decoder = png::Decoder::new(Cursor::new(bytes));
        decoder.set_limits(png::Limits {
            bytes: 32 * 1024 * 1024,
        });
        let header = decoder.read_header_info().map_err(failed)?;
        if (header.width, header.height) != (width, height) {
            return Err(bad(format!(
                "it is {} x {}, not {width} x {height}",
                header.width, header.height
            )));
        }
        if (header.color_type, header.bit_depth, header.interlaced)
            != (ColorType::Rgb, BitDepth::Sixteen, false)
        {
            return Err(bad("it is not RGB with 16 bits".into()));
        }
        let mut reader = decoder.read_info().map_err(failed)?;
        if reader.info().gama_chunk != Some(linear_gamma())
            || reader.info().chrm_chunk != Some(srgb_primaries())
        {
            return Err(bad("it is not in linear light".into()));
        }
        let skip = (self.x - left) as usize * 6;
        let len = self.width as usize * 6;
        let mut samples = Vec::with_capacity(self.width as usize * self.height as usize * 3);
        for y in top..top + height {
            let row = reader
                .next_row()
                .map_err(failed)?
                .ok_or_else(|| bad("rows are missing".into()))?;
            if (self.y..self.y + self.height).contains(&y) {
                samples.extend(row.data()[skip..skip + len].chunks_exact(2).map(be16));
            }
        }
        reader.finish().map_err(failed)?;
        Ok(samples)
    }
}

/// `gAMA` 100000: the samples are proportional to light.
pub(super) fn linear_gamma() -> ScaledFloat {
    ScaledFloat::from_scaled(100_000)
}

fn srgb_primaries() -> SourceChromaticities {
    let pair = |x, y| (ScaledFloat::from_scaled(x), ScaledFloat::from_scaled(y));
    SourceChromaticities {
        white: pair(31270, 32900),
        red: pair(64000, 33000),
        green: pair(30000, 60000),
        blue: pair(15000, 6000),
    }
}

fn tile_encoder<W: Write>(writer: W, width: u32, height: u32) -> png::Encoder<'static, W> {
    let mut encoder = png::Encoder::new(writer, width, height);
    encoder.set_color(ColorType::Rgb);
    encoder.set_depth(BitDepth::Sixteen);
    encoder.set_source_gamma(linear_gamma());
    encoder.set_source_chromaticities(srgb_primaries());
    encoder.set_compression(png::Compression::Fast);
    encoder
}

/// The plugin writes five kinds of chunks. Anything else, such as compressed
/// text, is refused before the decoder can expand it.
fn only_expected_chunks(bytes: &[u8]) -> Result<()> {
    let bad = |what: &str| ImageError::BadTile(what.into());
    let mut rest = bytes
        .strip_prefix(b"\x89PNG\r\n\x1a\n")
        .ok_or_else(|| bad("it is not a PNG"))?;
    loop {
        let (head, tail) = rest
            .split_first_chunk::<8>()
            .ok_or_else(|| bad("the PNG ends early"))?;
        let [a, b, c, d, kind @ ..] = *head;
        let len = u32::from_be_bytes([a, b, c, d]) as usize;
        rest = len
            .checked_add(4)
            .and_then(|skip| tail.get(skip..))
            .ok_or_else(|| bad("the PNG ends early"))?;
        match &kind {
            b"IHDR" | b"gAMA" | b"cHRM" | b"IDAT" => {}
            b"IEND" if rest.is_empty() => return Ok(()),
            _ => return Err(bad("the PNG has parts that the plugin never writes")),
        }
    }
}
