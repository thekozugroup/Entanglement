//! PNG and JPEG files: into linear light before the work, and back into the
//! same kind of image after it.
//!
//! What the result keeps from its source: bit depth, transparency, tone
//! curve and colour profile. What it does not keep: EXIF and other metadata,
//! including the place a photo was taken. The orientation in EXIF is applied
//! to the pixels, because it is lost with the rest.

use std::borrow::Cow;
use std::io::Cursor;

use png::{BitDepth, ColorType, ScaledFloat, SourceChromaticities, SrgbRenderingIntent};
use zune_jpeg::zune_core::{colorspace::ColorSpace, options::DecoderOptions};

use super::error::{ImageError, Result};
use super::raster::{be16, checked_area, Raster};

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
const JPEG_SIGNATURE: &[u8] = b"\xff\xd8\xff";

/// `gAMA` of sRGB images: the PNG specification has it stand for sRGB.
const SRGB_GAMMA: u32 = 45_455;

/// An image in linear light, and what is needed to write its result.
pub(super) struct Photo {
    pub(super) raster: Raster,
    pub(super) format: Format,
}

/// The properties of the source file that its result shares.
#[derive(Debug, PartialEq)]
pub(super) struct Format {
    /// 16 bits per sample, not 8.
    deep: bool,
    tone: Tone,
    primaries: Option<SourceChromaticities>,
    icc_profile: Option<Vec<u8>>,
    /// Write one grey sample per pixel, because the profile is one for grey
    /// images. Only for a grey source, whose red, green and blue are equal.
    grey: bool,
    /// One sample per pixel, not converted.
    alpha: Option<Vec<u16>>,
}

/// How sample values relate to light.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Tone {
    /// The sRGB curve. Also used for images with an ICC profile: the profile
    /// is copied to the result, and its curve is taken to be close to sRGB's.
    Srgb,
    /// `sample = light ^ (gamma / 100000)`, the value of the `gAMA` chunk.
    Power(u32),
}

impl Tone {
    fn from_gamma(gamma: Option<ScaledFloat>) -> Result<Self> {
        match gamma.map(ScaledFloat::into_scaled) {
            None | Some(SRGB_GAMMA) => Ok(Self::Srgb),
            Some(g) if (20_000..=100_000).contains(&g) => Ok(Self::Power(g)),
            Some(g) => Err(ImageError::Decode(format!(
                "its gamma value {g} is not usable"
            ))),
        }
    }

    /// Tables over all 16-bit samples, so the curve is computed once.
    fn table(self, curve: impl Fn(Self, f64) -> f64) -> Vec<u16> {
        (0..=u16::MAX)
            .map(|v| (curve(self, f64::from(v) / 65_535.0) * 65_535.0).round() as u16)
            .collect()
    }

    fn light_table(self) -> Vec<u16> {
        self.table(|tone, v| match tone {
            Self::Srgb if v <= 0.040_45 => v / 12.92,
            Self::Srgb => ((v + 0.055) / 1.055).powf(2.4),
            Self::Power(gamma) => v.powf(100_000.0 / f64::from(gamma)),
        })
    }

    fn sample_table(self) -> Vec<u16> {
        self.table(|tone, v| match tone {
            Self::Srgb if v <= 0.003_130_8 => v * 12.92,
            Self::Srgb => 1.055 * v.powf(1.0 / 2.4) - 0.055,
            Self::Power(gamma) => v.powf(f64::from(gamma) / 100_000.0),
        })
    }
}

impl Photo {
    /// A developed RAW photo: written as a 16-bit sRGB image.
    pub(super) fn developed(raster: Raster) -> Self {
        Self {
            raster,
            format: Format {
                deep: true,
                tone: Tone::Srgb,
                primaries: None,
                icc_profile: None,
                grey: false,
                alpha: None,
            },
        }
    }

    /// Read a PNG or JPEG file; the first bytes decide which it is.
    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.starts_with(PNG_SIGNATURE) {
            decode_png(bytes)
        } else if bytes.starts_with(JPEG_SIGNATURE) {
            decode_jpeg(bytes)
        } else {
            Err(ImageError::Decode(
                "it is not a PNG or JPEG file, and its name is not that of a camera RAW file"
                    .into(),
            ))
        }
    }
}

/// The ICC profile of the source, if it can describe the result, and whether
/// the result must be a grey image for that. The PNG specification wants a
/// profile for RGB in a colour image and one for grey in a grey image.
/// Another one is dropped, as image readers do.
fn usable_profile(profile: Option<Vec<u8>>, grey_source: bool) -> (Option<Vec<u8>>, bool) {
    // The colour space in the header of the profile.
    match profile.as_deref().and_then(|p| p.get(16..20)) {
        Some(b"RGB ") => (profile, false),
        Some(b"GRAY") if grey_source => (profile, true),
        _ => (None, false),
    }
}

fn decode_png(bytes: &[u8]) -> Result<Photo> {
    let failed = |e: png::DecodingError| ImageError::Decode(e.to_string());
    let mut decoder = png::Decoder::new(Cursor::new(bytes));
    decoder.set_ignore_text_chunk(true);
    decoder.set_transformations(png::Transformations::EXPAND);
    let header = decoder.read_header_info().map_err(failed)?;
    let area = checked_area(header.width, header.height)?;
    let mut reader = decoder.read_info().map_err(failed)?;
    let info = reader.info();
    if info.is_animated() {
        return Err(ImageError::Decode("it is animated".into()));
    }
    if info.coding_independent_code_points.is_some() {
        return Err(ImageError::Decode(
            "its colours are given as cICP (usually HDR), which is not supported".into(),
        ));
    }
    let (width, height) = (info.width, info.height);
    // A profile, then sRGB, then gAMA: the order of the PNG specification.
    let (icc_profile, grey) = usable_profile(
        info.icc_profile.as_deref().map(<[u8]>::to_vec),
        reader.output_color_type().0.samples() <= 2,
    );
    let plain = icc_profile.is_none() && info.srgb.is_none();
    let tone = Tone::from_gamma(info.gama_chunk.filter(|_| plain))?;
    let primaries = info.chrm_chunk.filter(|_| plain);

    let (color, depth) = reader.output_color_type();
    let deep = depth == BitDepth::Sixteen;
    let size = reader
        .output_buffer_size()
        .ok_or_else(|| ImageError::Decode("it does not fit into memory".into()))?;
    let mut data = vec![0; size];
    let frame = reader.next_frame(&mut data).map_err(failed)?;
    data.truncate(frame.buffer_size());
    reader.finish().map_err(failed)?;
    // Only now: the chunk may come after the pixels.
    let orientation = reader
        .info()
        .exif_metadata
        .as_deref()
        .map_or(1, exif_orientation);

    let channels = color.samples();
    let light = tone.light_table();
    let mut samples = Vec::with_capacity(area * 3);
    let has_alpha = matches!(color, ColorType::GrayscaleAlpha | ColorType::Rgba);
    let mut alpha = has_alpha.then(|| Vec::with_capacity(area));
    for pixel in data.chunks_exact(channels * if deep { 2 } else { 1 }) {
        let sample = |i: usize| {
            if deep {
                be16(&pixel[i * 2..])
            } else {
                u16::from(pixel[i]) * 257
            }
        };
        let rgb = if channels >= 3 { [0, 1, 2] } else { [0; 3] };
        let opacity = alpha.is_some().then(|| sample(channels - 1));
        samples.extend(rgb.map(|i| match opacity {
            // Nobody sees the colour of this pixel, so it must not have an
            // effect on others. White has none on the dark channel.
            Some(0) => u16::MAX,
            _ => light[usize::from(sample(i))],
        }));
        if let (Some(alpha), Some(opacity)) = (&mut alpha, opacity) {
            alpha.push(opacity);
        }
    }
    let samples = orient(samples, 3, (width, height), orientation);
    let alpha = alpha.map(|a| orient(a, 1, (width, height), orientation));
    let (width, height) = oriented_size((width, height), orientation);
    Ok(Photo {
        raster: Raster::new(width, height, samples)?,
        format: Format {
            deep,
            tone,
            primaries,
            icc_profile,
            grey,
            alpha,
        },
    })
}

fn decode_jpeg(bytes: &[u8]) -> Result<Photo> {
    let failed = |e: zune_jpeg::errors::DecodeErrors| ImageError::Decode(format!("{e:?}"));
    let options = DecoderOptions::new_safe()
        // `checked_area` applies the limits, before the pixels are decoded.
        .set_max_width(usize::from(u16::MAX))
        .set_max_height(usize::from(u16::MAX))
        .set_strict_mode(true)
        .jpeg_set_out_colorspace(ColorSpace::RGB);
    let mut decoder = zune_jpeg::JpegDecoder::new_with_options(Cursor::new(bytes), options);
    decoder.decode_headers().map_err(failed)?;
    let side = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    // A height of 0 means that the file gives it only after the pixels. Such
    // files are refused: their size cannot be checked before decoding.
    let (width, height) = decoder
        .dimensions()
        .map(|(w, h)| (side(w), side(h)))
        .ok_or_else(|| ImageError::Decode("it has no size".into()))?;
    let area = checked_area(width, height)?;
    if !matches!(
        decoder.input_colorspace(),
        Some(ColorSpace::YCbCr | ColorSpace::RGB | ColorSpace::Luma)
    ) {
        return Err(ImageError::Decode(
            "only RGB and grey JPEG files are supported, not CMYK".into(),
        ));
    }
    let grey_source = decoder.input_colorspace() == Some(ColorSpace::Luma);
    let (icc_profile, grey) = usable_profile(decoder.icc_profile(), grey_source);
    let orientation = decoder.exif().map_or(1, |exif| exif_orientation(exif));
    let data = decoder.decode().map_err(failed)?;
    if data.len() != area * 3 {
        return Err(ImageError::Decode(
            "the pixel data does not match its size".into(),
        ));
    }
    let light = Tone::Srgb.light_table();
    let samples = data.iter().map(|&v| light[usize::from(v) * 257]).collect();
    let samples = orient(samples, 3, (width, height), orientation);
    let (width, height) = oriented_size((width, height), orientation);
    Ok(Photo {
        raster: Raster::new(width, height, samples)?,
        format: Format {
            deep: false,
            tone: Tone::Srgb,
            primaries: None,
            icc_profile,
            grey,
            alpha: None,
        },
    })
}

impl Format {
    /// The opacity of each pixel, if the source has it.
    pub(super) fn alpha(&self) -> Option<&[u16]> {
        self.alpha.as_deref()
    }

    /// Write `raster` as a PNG in this format.
    pub(super) fn encode_png(&self, raster: &Raster) -> Result<Vec<u8>> {
        let failed = |e: png::EncodingError| ImageError::Decode(format!("writing the PNG: {e}"));
        let mut info = png::Info::with_size(raster.width, raster.height);
        info.bit_depth = if self.deep {
            BitDepth::Sixteen
        } else {
            BitDepth::Eight
        };
        info.color_type = match (self.grey, self.alpha.is_some()) {
            (false, false) => ColorType::Rgb,
            (false, true) => ColorType::Rgba,
            (true, false) => ColorType::Grayscale,
            (true, true) => ColorType::GrayscaleAlpha,
        };
        info.icc_profile = self.icc_profile.as_deref().map(Cow::Borrowed);
        info.source_chromaticities = self.primaries;
        match self.tone {
            Tone::Power(gamma) => info.source_gamma = Some(ScaledFloat::from_scaled(gamma)),
            // The sRGB chunk would contradict a profile or other primaries.
            Tone::Srgb if self.icc_profile.is_some() => {}
            Tone::Srgb if self.primaries.is_some() => {
                info.source_gamma = Some(ScaledFloat::from_scaled(SRGB_GAMMA));
            }
            Tone::Srgb => info.srgb = Some(SrgbRenderingIntent::Perceptual),
        }

        let curve = self.tone.sample_table();
        let mut bytes = Vec::new();
        let mut push = |sample: u16| {
            if self.deep {
                bytes.extend_from_slice(&sample.to_be_bytes());
            } else {
                bytes.push(((u32::from(sample) + 128) / 257) as u8);
            }
        };
        for (index, pixel) in raster.samples.chunks_exact(3).enumerate() {
            for &sample in &pixel[..if self.grey { 1 } else { 3 }] {
                push(curve[usize::from(sample)]);
            }
            if let Some(alpha) = &self.alpha {
                push(alpha[index]);
            }
        }

        let mut out = Vec::new();
        let mut encoder = png::Encoder::with_info(&mut out, info).map_err(failed)?;
        encoder.set_compression(png::Compression::Fast);
        let mut writer = encoder.write_header().map_err(failed)?;
        writer.write_image_data(&bytes).map_err(failed)?;
        writer.finish().map_err(failed)?;
        Ok(out)
    }
}

/// The orientation (1 to 8) that EXIF data asks for; 1, no change, when it
/// says nothing usable.
fn exif_orientation(exif: &[u8]) -> u16 {
    fn find(exif: &[u8]) -> Option<u16> {
        let big = match exif.get(..4)? {
            b"MM\0*" => true,
            b"II*\0" => false,
            _ => return None,
        };
        let u16_at = |at: usize| {
            let b: [u8; 2] = exif.get(at..at.checked_add(2)?)?.try_into().ok()?;
            Some(if big {
                u16::from_be_bytes(b)
            } else {
                u16::from_le_bytes(b)
            })
        };
        let b: [u8; 4] = exif.get(4..8)?.try_into().ok()?;
        let directory = if big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        } as usize;
        let entries = usize::from(u16_at(directory)?);
        (0..entries)
            .map(|i| directory + 2 + i * 12)
            .find(|&entry| u16_at(entry) == Some(0x0112))
            .and_then(|entry| u16_at(entry + 8))
    }
    find(exif).filter(|o| (1..=8).contains(o)).unwrap_or(1)
}

fn oriented_size((width, height): (u32, u32), orientation: u16) -> (u32, u32) {
    if orientation >= 5 {
        (height, width)
    } else {
        (width, height)
    }
}

/// Turn and mirror an image the way `orientation` asks for.
fn orient(data: Vec<u16>, channels: usize, size: (u32, u32), orientation: u16) -> Vec<u16> {
    if orientation <= 1 {
        return data;
    }
    let (w, h) = (size.0 as usize, size.1 as usize);
    let (out_w, out_h) = oriented_size(size, orientation);
    let mut out = Vec::with_capacity(data.len());
    for y in 0..out_h as usize {
        for x in 0..out_w as usize {
            let (from_x, from_y) = match orientation {
                2 => (w - 1 - x, y),
                3 => (w - 1 - x, h - 1 - y),
                4 => (x, h - 1 - y),
                5 => (y, x),
                6 => (y, h - 1 - x),
                7 => (w - 1 - y, h - 1 - x),
                _ => (w - 1 - y, x),
            };
            let at = (from_y * w + from_x) * channels;
            out.extend_from_slice(&data[at..at + channels]);
        }
    }
    out
}
