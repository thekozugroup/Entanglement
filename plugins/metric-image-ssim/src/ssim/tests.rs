//! The expected values come from `testdata/reference.py`, which computes them
//! with scikit-image on the same pixels.

use super::*;
use crate::decode::{DecodeError, MAX_INPUT_BYTES, MAX_PIXELS, MAX_SIDE};
use png::{BitDepth, ColorType};

const BASELINE: &[u8] = include_bytes!("../../testdata/baseline.jpg");
const PROGRESSIVE: &[u8] = include_bytes!("../../testdata/progressive.jpg");
const COARSE: &[u8] = include_bytes!("../../testdata/coarse.jpg");
const GRAY_JPEG: &[u8] = include_bytes!("../../testdata/gray.jpg");
const CMYK: &[u8] = include_bytes!("../../testdata/cmyk.jpg");
const PATTERN_PNG: &[u8] = include_bytes!("../../testdata/pattern.png");
const NOISY_PNG: &[u8] = include_bytes!("../../testdata/noisy.png");

fn png_of(
    width: u32,
    height: u32,
    color: ColorType,
    depth: BitDepth,
    f: impl Fn(u32, u32, u32) -> u32,
) -> Vec<u8> {
    let mut data = Vec::new();
    for y in 0..height {
        for x in 0..width {
            for c in 0..color.samples() as u32 {
                let v = f(x, y, c);
                if depth == BitDepth::Sixteen {
                    data.extend_from_slice(&(v as u16).to_be_bytes());
                } else {
                    data.push(v as u8);
                }
            }
        }
    }
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, width, height);
    encoder.set_color(color);
    encoder.set_depth(depth);
    let mut writer = encoder.write_header().unwrap();
    writer.write_image_data(&data).unwrap();
    writer.finish().unwrap();
    out
}

fn pattern(x: u32, y: u32, c: u32) -> u32 {
    [x * 7 + y * 3, x * x + y * 5, (x + y) * 11, x * 5 + y * 13][c as usize] % 256
}

fn noisy(x: u32, y: u32, c: u32) -> u32 {
    (pattern(x, y, c) + (x * 13 + y * 17 + c * 5) % 9)
        .saturating_sub(4)
        .min(255)
}

fn rgb(f: impl Fn(u32, u32, u32) -> u32) -> Vec<u8> {
    png_of(37, 29, ColorType::Rgb, BitDepth::Eight, f)
}

fn gray(f: impl Fn(u32, u32, u32) -> u32) -> Vec<u8> {
    png_of(37, 29, ColorType::Grayscale, BitDepth::Eight, f)
}

/// The image `smooth` of the reference script, as a PNG.
fn smooth() -> Vec<u8> {
    png_of(64, 48, ColorType::Rgb, BitDepth::Eight, |x, y, c| {
        [x * 4, y * 5, (x + y) * 2][c as usize]
    })
}

fn assert_distance(a: &[u8], b: &[u8], expected: f64, tolerance: f64) {
    let d = distance(a, b);
    assert!((d - expected).abs() <= tolerance, "{d} != {expected}");
    assert_eq!(d.to_bits(), distance(b, a).to_bits(), "not symmetric");
}

#[test]
fn matches_the_reference_implementation() {
    let a = rgb(pattern);
    assert_distance(&a, &rgb(noisy), 0.007_338_569_695_373, 1e-10);
    let inverted = rgb(|x, y, c| 255 - pattern(x, y, c));
    assert_distance(&a, &inverted, 1.686_314_759_811_988, 1e-10);
    let swapped = rgb(|x, y, c| pattern(x, y, 2 - c));
    assert_distance(&a, &swapped, 0.431_978_949_483_498, 1e-10);
    let brighter = gray(|x, y, _| (pattern(x, y, 0) + 20).min(255));
    assert_distance(&gray(pattern), &brighter, 0.013_737_357_177_594, 1e-10);
    let small = |f: fn(u32, u32, u32) -> u32| png_of(11, 11, ColorType::Rgb, BitDepth::Eight, f);
    assert_distance(&small(pattern), &small(noisy), 0.012_129_446_382_926, 1e-10);
}

#[test]
fn alpha_is_a_fourth_channel() {
    let rgba = |f: fn(u32, u32, u32) -> u32| png_of(37, 29, ColorType::Rgba, BitDepth::Eight, f);
    let opaque = rgba(|x, y, c| if c == 3 { 255 } else { pattern(x, y, c) });
    let veiled = rgba(pattern);
    assert_distance(&opaque, &veiled, 0.235_706_862_311_964, 1e-10);
    // An opaque alpha channel is the same image as no alpha channel.
    assert_eq!(distance(&opaque, &rgb(pattern)), 0.0);
}

#[test]
fn gray_with_alpha_is_compared_as_its_rgba_form() {
    let gray_alpha =
        |f: fn(u32, u32, u32) -> u32| png_of(37, 29, ColorType::GrayscaleAlpha, BitDepth::Eight, f);
    let rgba = |f: fn(u32, u32, u32) -> u32| png_of(37, 29, ColorType::Rgba, BitDepth::Eight, f);
    let a = gray_alpha(|x, y, c| if c == 1 { 255 } else { pattern(x, y, 0) });
    let b = gray_alpha(|x, y, c| {
        if c == 1 {
            pattern(x, y, 3)
        } else {
            noisy(x, y, 0)
        }
    });
    assert_distance(&a, &b, 0.248_109_426_245_831, 1e-10);
    let a_rgba = rgba(|x, y, c| if c == 3 { 255 } else { pattern(x, y, 0) });
    let b_rgba = rgba(|x, y, c| {
        if c == 3 {
            pattern(x, y, 3)
        } else {
            noisy(x, y, 0)
        }
    });
    assert_distance(&a_rgba, &b_rgba, 0.248_109_426_245_831, 1e-10);
    assert_eq!(distance(&a, &a_rgba), 0.0);
    assert_eq!(distance(&b, &b_rgba), 0.0);
}

/// `testdata/pattern.png` and `noisy.png` are what the host-path test of the
/// committed component compares (`entangle-scheduler`).
#[test]
fn the_committed_png_pair_has_the_reference_distance() {
    assert_distance(PATTERN_PNG, NOISY_PNG, 0.007_338_569_695_373, 1e-10);
    assert_eq!(distance(PATTERN_PNG, &rgb(pattern)), 0.0);
    assert_eq!(distance(NOISY_PNG, &rgb(noisy)), 0.0);
}

#[test]
fn sixteen_bit_samples_keep_their_precision() {
    let deep = |f: fn(u32, u32) -> u32| {
        png_of(
            37,
            29,
            ColorType::Grayscale,
            BitDepth::Sixteen,
            move |x, y, _| f(x, y),
        )
    };
    let low_bytes = deep(|x, y| pattern(x, y, 0) * 256 + pattern(x, y, 1));
    let widened = deep(|x, y| pattern(x, y, 0) * 257);
    assert_distance(&low_bytes, &widened, 0.000_158_348_906_086, 1e-10);
    assert_eq!(distance(&widened, &gray(pattern)), 0.0);
}

#[test]
fn jpeg_is_close_to_the_reference_decoder() {
    // libjpeg (the reference) and zune-jpeg round differently.
    assert_distance(&smooth(), BASELINE, 0.007_517_446_072_931, 2e-3);
    assert_distance(&smooth(), COARSE, 0.059_589_552_295_379, 5e-3);
    let source = png_of(64, 48, ColorType::Grayscale, BitDepth::Eight, |x, _, _| {
        x * 4
    });
    assert_distance(&source, GRAY_JPEG, 0.001_229_549_417_362, 1e-3);
    assert_distance(BASELINE, PROGRESSIVE, 0.0, 1e-3);
    assert_eq!(distance(COARSE, COARSE), 0.0);
}

#[test]
fn the_window_is_the_normalised_gaussian() {
    let raw: Vec<f64> = (-5..=5)
        .map(|i| (-f64::from(i * i) / (2.0 * 1.5 * 1.5)).exp())
        .collect();
    let total: f64 = raw.iter().sum();
    for (w, r) in WEIGHTS.iter().zip(&raw) {
        assert!((w - r / total).abs() < 1e-15, "{w} != {}", r / total);
    }
}

#[test]
fn equal_pixels_are_at_distance_zero_whatever_the_encoding() {
    let g = gray(pattern);
    let as_rgb = rgb(|x, y, _| pattern(x, y, 0));
    assert_eq!(distance(&g, &g), 0.0);
    assert_eq!(distance(&g, &as_rgb), 0.0);
    // Gray against colour is compared channel by channel.
    assert!(distance(&g, &rgb(pattern)) > 0.1);
}

#[test]
fn different_dimensions_are_incomparable() {
    let a = png_of(20, 30, ColorType::Grayscale, BitDepth::Eight, pattern);
    let b = png_of(30, 20, ColorType::Grayscale, BitDepth::Eight, pattern);
    assert_eq!(distance(&a, &b), f64::INFINITY);
}

#[test]
fn images_smaller_than_the_window_agree_only_when_equal() {
    let tiny = |v: u32| {
        png_of(
            10,
            40,
            ColorType::Grayscale,
            BitDepth::Eight,
            move |_, _, _| v,
        )
    };
    assert_eq!(distance(&tiny(7), &tiny(7)), 0.0);
    assert_eq!(distance(&tiny(7), &tiny(8)), f64::INFINITY);
}

/// What `decode` says about `bytes`; also that the metric refuses it, even
/// against itself.
fn refusal(bytes: &[u8]) -> DecodeError {
    assert_eq!(distance(bytes, bytes), f64::INFINITY);
    assert_eq!(distance(&gray(pattern), bytes), f64::INFINITY);
    decode(bytes).expect_err("refused")
}

#[test]
fn damaged_and_unsupported_inputs_are_incomparable() {
    assert_eq!(refusal(b""), DecodeError::Unsupported);
    assert_eq!(refusal(b"GIF89a"), DecodeError::Unsupported);
    assert_eq!(refusal(CMYK), DecodeError::Unsupported);
    let png = rgb(pattern);
    for length in [8, 33, png.len() / 2, png.len() - 1] {
        assert_eq!(refusal(&png[..length]), DecodeError::Corrupt, "{length}");
    }
    for jpeg in [BASELINE, PROGRESSIVE] {
        for length in [3, jpeg.len() / 2] {
            assert_eq!(refusal(&jpeg[..length]), DecodeError::Corrupt, "{length}");
        }
    }
}

#[test]
fn animated_png_is_refused() {
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, 16, 16);
    encoder.set_color(ColorType::Grayscale);
    encoder.set_animated(2, 0).unwrap();
    let mut writer = encoder.write_header().unwrap();
    writer.write_image_data(&[0; 256]).unwrap();
    writer.write_image_data(&[9; 256]).unwrap();
    writer.finish().unwrap();
    assert_eq!(refusal(&out), DecodeError::Unsupported);
}

/// A PNG that claims `width` x `height` and holds no pixel data: it can only
/// be refused from its header.
fn header_only_png(width: u32, height: u32) -> Vec<u8> {
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, width, height);
    encoder.set_color(ColorType::Rgba);
    drop(encoder.write_header().unwrap());
    out
}

#[test]
fn oversized_images_are_refused_from_the_header() {
    let side = u32::try_from(MAX_SIDE).unwrap();
    let pixels = u32::try_from(MAX_PIXELS).unwrap();
    for (width, height) in [
        (side + 1, 11),
        (11, side + 1),
        (pixels / 1024 + 1, 1024),
        (1 << 30, 1 << 30),
    ] {
        assert_eq!(
            refusal(&header_only_png(width, height)),
            DecodeError::TooLarge,
            "{width}x{height}"
        );
    }
    // At the limit the header passes and the missing data is what fails.
    assert_eq!(
        refusal(&header_only_png(pixels / 1024, 1024)),
        DecodeError::Corrupt
    );
}

#[test]
fn oversized_jpeg_is_refused_from_the_header() {
    // Rewrite the dimensions in the frame header of a real JPEG.
    let mut jpeg = BASELINE.to_vec();
    let at = jpeg.windows(2).position(|w| w == [0xff, 0xc0]).unwrap() + 5;
    jpeg[at..at + 4].copy_from_slice(&[0x10, 0x00, 0x10, 0x00]); // 4096 x 4096
    assert_eq!(refusal(&jpeg), DecodeError::TooLarge);
}

#[test]
fn oversized_input_is_refused() {
    let mut png = rgb(pattern);
    png.resize(MAX_INPUT_BYTES + 1, 0);
    assert_eq!(refusal(&png), DecodeError::TooLarge);
}

#[test]
fn never_nan_or_negative() {
    let flat = |v: u32| {
        png_of(
            12,
            12,
            ColorType::Grayscale,
            BitDepth::Eight,
            move |_, _, _| v,
        )
    };
    let checker = png_of(12, 12, ColorType::Grayscale, BitDepth::Eight, |x, y, _| {
        (x + y) % 2 * 255
    });
    let samples = [flat(0), flat(1), flat(255), checker];
    for a in &samples {
        for b in &samples {
            let d = distance(a, b);
            assert!((0.0..=2.0).contains(&d), "{d}");
        }
    }
}
