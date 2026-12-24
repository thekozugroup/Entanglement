//! PNG and JPEG decoding with size limits.
//!
//! The dimensions are read from the image header and checked before any pixel
//! buffer is allocated, so a small file that claims a huge image is refused
//! at once.

use std::io::Cursor;

use zune_jpeg::zune_core::bytestream::ZCursor;
use zune_jpeg::zune_core::colorspace::ColorSpace;
use zune_jpeg::zune_core::options::DecoderOptions;
use zune_jpeg::JpegDecoder;

/// Largest encoded output that is read (the task default of
/// `max_output_bytes`).
pub const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;

/// Largest width or height.
pub const MAX_SIDE: usize = 16_384;

/// Largest image, in pixels: enough for 3840 x 2160.
pub const MAX_PIXELS: usize = 8 * 1024 * 1024;

/// What the PNG decoder may allocate for its own buffers.
const PNG_DECODER_BYTES: usize = 64 * 1024 * 1024;

const PNG_SIGNATURE: &[u8] = &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
const JPEG_SIGNATURE: &[u8] = &[0xff, 0xd8, 0xff];

/// Why an output was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Neither a PNG nor a JPEG, or a kind of either that is not compared
    /// (animated PNG, CMYK JPEG).
    Unsupported,
    /// Over [`MAX_INPUT_BYTES`], [`MAX_SIDE`] or [`MAX_PIXELS`].
    TooLarge,
    /// Truncated or damaged.
    Corrupt,
}

/// A decoded image: interleaved rows of 1 (gray), 2 (gray, alpha), 3 (RGB) or
/// 4 (RGBA) channels of 8 or 16 bits.
#[derive(Clone, Debug)]
pub struct Image {
    width: usize,
    height: usize,
    channels: usize,
    /// 16-bit samples, big-endian as PNG stores them.
    wide: bool,
    data: Vec<u8>,
}

impl Image {
    /// Width in pixels.
    pub fn width(&self) -> usize {
        self.width
    }

    /// Height in pixels.
    pub fn height(&self) -> usize {
        self.height
    }

    /// Whether the image is grayscale.
    pub fn is_gray(&self) -> bool {
        self.channels < 3
    }

    /// Whether some pixel is not fully opaque.
    pub fn has_transparency(&self) -> bool {
        if !self.channels.is_multiple_of(2) {
            return false;
        }
        let bytes = if self.wide { 2 } else { 1 };
        self.data
            .chunks_exact(self.channels * bytes)
            .any(|px| px[px.len() - bytes..].iter().any(|b| *b != 0xff))
    }

    /// Channel `channel` (0 red, 1 green, 2 blue, 3 alpha) of row `y`, on the
    /// 0..=255 scale. A gray image has the same value in red, green and blue;
    /// an image without alpha is opaque. 16-bit samples are divided by 257, so
    /// they keep their precision and an 8-bit value widened to 16 bits reads
    /// back exactly.
    pub(crate) fn read_row(&self, y: usize, channel: usize, out: &mut [f64]) {
        let source = match (self.channels, channel) {
            (1 | 3, 3) => {
                out.fill(255.0);
                return;
            }
            (2, 3) => 1,
            (1 | 2, _) => 0,
            (_, c) => c,
        };
        let bytes = if self.wide { 2 } else { 1 };
        let stride = self.channels * bytes;
        let row = &self.data[y * self.width * stride..][..self.width * stride];
        for (v, px) in out.iter_mut().zip(row.chunks_exact(stride)) {
            let s = &px[source * bytes..];
            *v = if self.wide {
                f64::from(u16::from_be_bytes([s[0], s[1]])) / 257.0
            } else {
                f64::from(s[0])
            };
        }
    }
}

fn check_size(width: usize, height: usize) -> Result<(), DecodeError> {
    if width == 0 || height == 0 {
        return Err(DecodeError::Corrupt);
    }
    // Both sides are at most MAX_SIDE, so the product cannot overflow.
    if width > MAX_SIDE || height > MAX_SIDE || width * height > MAX_PIXELS {
        return Err(DecodeError::TooLarge);
    }
    Ok(())
}

/// Decode a PNG or a JPEG.
pub fn decode(bytes: &[u8]) -> Result<Image, DecodeError> {
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(DecodeError::TooLarge);
    }
    if bytes.starts_with(PNG_SIGNATURE) {
        decode_png(bytes)
    } else if bytes.starts_with(JPEG_SIGNATURE) {
        decode_jpeg(bytes)
    } else {
        Err(DecodeError::Unsupported)
    }
}

fn png_error(e: png::DecodingError) -> DecodeError {
    match e {
        png::DecodingError::LimitsExceeded => DecodeError::TooLarge,
        _ => DecodeError::Corrupt,
    }
}

fn decode_png(bytes: &[u8]) -> Result<Image, DecodeError> {
    let limits = png::Limits {
        bytes: PNG_DECODER_BYTES,
    };
    let mut decoder = png::Decoder::new_with_limits(Cursor::new(bytes), limits);
    // Palettes, bit depths below 8 and tRNS become 8-bit gray, RGB or RGBA.
    decoder.set_transformations(png::Transformations::EXPAND);
    decoder.set_ignore_text_chunk(true);
    decoder.set_ignore_iccp_chunk(true);
    let header = decoder.read_header_info().map_err(png_error)?;
    let (width, height) = (header.width as usize, header.height as usize);
    check_size(width, height)?;
    let mut reader = decoder.read_info().map_err(png_error)?;
    // Only the first frame of an animation would be compared.
    if reader.info().animation_control.is_some() {
        return Err(DecodeError::Unsupported);
    }
    let mut data = vec![0; reader.output_buffer_size().ok_or(DecodeError::TooLarge)?];
    let frame = reader.next_frame(&mut data).map_err(png_error)?;
    reader.finish().map_err(png_error)?;
    let channels = match frame.color_type {
        png::ColorType::Grayscale => 1,
        png::ColorType::GrayscaleAlpha => 2,
        png::ColorType::Rgb => 3,
        png::ColorType::Rgba => 4,
        png::ColorType::Indexed => return Err(DecodeError::Corrupt),
    };
    let wide = frame.bit_depth == png::BitDepth::Sixteen;
    if data.len() != width * height * channels * if wide { 2 } else { 1 } {
        return Err(DecodeError::Corrupt);
    }
    Ok(Image {
        width,
        height,
        channels,
        wide,
        data,
    })
}

fn decode_jpeg(bytes: &[u8]) -> Result<Image, DecodeError> {
    let options = DecoderOptions::default()
        .set_strict_mode(true)
        .set_max_width(MAX_SIDE)
        .set_max_height(MAX_SIDE);
    let mut decoder = JpegDecoder::new_with_options(ZCursor::new(bytes), options);
    decoder.decode_headers().map_err(|_| DecodeError::Corrupt)?;
    let info = decoder.info().ok_or(DecodeError::Corrupt)?;
    let (width, height) = (usize::from(info.width), usize::from(info.height));
    check_size(width, height)?;
    let (colorspace, channels) = match decoder.input_colorspace() {
        Some(ColorSpace::Luma) => (ColorSpace::Luma, 1),
        Some(ColorSpace::YCbCr | ColorSpace::RGB) => (ColorSpace::RGB, 3),
        _ => return Err(DecodeError::Unsupported),
    };
    decoder.set_options(options.jpeg_set_out_colorspace(colorspace));
    let data = decoder.decode().map_err(|_| DecodeError::Corrupt)?;
    if data.len() != width * height * channels {
        return Err(DecodeError::Corrupt);
    }
    Ok(Image {
        width,
        height,
        channels,
        wide: false,
        data,
    })
}
