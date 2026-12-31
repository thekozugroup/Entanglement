//! Tests of the pixel work and of the RAW converter. The whole command, with
//! the real plugin and a second node, is tested in `tests/image.rs`.

use std::cmp::Reverse;

use super::photo::Photo;
use super::raster::{Raster, Tile};
use super::*;

const RADIUS: usize = 7;

fn scene(width: u32, height: u32) -> Raster {
    let samples = (0..width * height)
        .flat_map(|i| {
            let (x, y) = (i % width, i / width);
            [x * 1777 + y * 311, x * 613 + y * 2093, x * 2857 + y * 665]
                .map(|v| (v % 65_536) as u16)
        })
        .collect();
    Raster::new(width, height, samples).unwrap()
}

/// The minimum of `value` over the window around pixel `index`, slowly.
fn window_min(r: &Raster, index: usize, value: impl Fn(&[u16]) -> u16) -> u16 {
    let (w, h) = (r.width as usize, r.height as usize);
    let (x, y) = (index % w, index / w);
    let mut min = u16::MAX;
    for py in y.saturating_sub(RADIUS)..=(y + RADIUS).min(h - 1) {
        for px in x.saturating_sub(RADIUS)..=(x + RADIUS).min(w - 1) {
            let at = (py * w + px) * 3;
            min = min.min(value(&r.samples[at..at + 3]));
        }
    }
    min
}

fn slow_atmosphere(r: &Raster) -> [u16; 3] {
    let mut order: Vec<_> = (0..r.samples.len() / 3)
        .map(|i| (Reverse(window_min(r, i, |v| *v.iter().min().unwrap())), i))
        .collect();
    order.sort_unstable();
    order.truncate((order.len() / 1000).max(1));
    let rgb = |i: usize| -> [u16; 3] { r.samples[i * 3..i * 3 + 3].try_into().unwrap() };
    let sum = |i: usize| rgb(i).iter().map(|&v| u32::from(v)).sum::<u32>();
    let best = order
        .iter()
        .map(|&(_, i)| i)
        .max_by_key(|&i| (sum(i), Reverse(i)))
        .unwrap();
    rgb(best)
}

/// The PNG a worker would answer with, holding `raster` as it is.
fn answer(raster: &Raster) -> Vec<u8> {
    let whole = raster.tiles(4096)[0];
    raster.tile_request(&whole, [0; 3]).unwrap()[10..].to_vec()
}

#[test]
fn the_atmosphere_matches_a_slow_reference_at_borders_and_with_ties() {
    for (w, h) in [(1, 1), (1, 23), (28, 1), (16, 15), (37, 81)] {
        let r = scene(w, h);
        assert_eq!(r.atmosphere(None), slow_atmosphere(&r), "{w} x {h}");
    }
    // Two pixels count, all have the same dark channel: the first two are
    // taken, and the brighter of them wins.
    let mut r = Raster::new(50, 40, vec![12; 6000]).unwrap();
    r.samples[3] = 451;
    r.samples[6] = 65_535;
    assert_eq!(r.atmosphere(None), [451, 12, 12]);
}

/// Cutting an image into tiles with borders and putting the inner parts
/// together again gives the image, whatever order the tiles come back in.
#[test]
fn tiles_put_together_give_the_image() {
    let r = scene(55, 37);
    for edge in [16, 25, 512] {
        let mut out = Raster::new(55, 37, vec![0; r.samples.len()]).unwrap();
        for tile in r.tiles(edge).into_iter().rev() {
            let request = r.tile_request(&tile, [1, 2, 0x0304]).unwrap();
            assert_eq!(request[..10], *b"EDH1\0\x01\0\x02\x03\x04");
            out.put(&tile, &tile.read_result(&request[10..]).unwrap());
        }
        assert_eq!(out, r, "tiles of {edge}");
    }
}

/// The limit that a worker gets for its answer. It has the encoder of the
/// commands' own tiles, with the same settings.
#[test]
fn the_answer_limit_fits_the_largest_correct_answer() {
    // Pixels that do not compress.
    let mut state = 1u32;
    let samples = (0..600 * 600 * 3)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u16
        })
        .collect();
    let r = Raster::new(600, 600, samples).unwrap();
    for edge in [16, 512, 600] {
        let tile = r.tiles(edge)[0];
        let answer = r.tile_request(&tile, [0; 3]).unwrap().len() as u64 - 10;
        let limit = tile.answer_limit();
        assert!(answer <= limit, "{edge}: {answer} of {limit}");
        assert!(limit < answer * 9 / 8 + 20_000, "{edge}: {limit}");
    }
    // The largest tile stays within what every node accepts.
    let r = Raster::new(1550, 1550, vec![0; 1550 * 1550 * 3]).unwrap();
    let limit = r.tiles(raster::MAX_TILE_EDGE)[0].answer_limit();
    assert!((1550 * 1550 * 6..=16 << 20).contains(&limit), "{limit}");
}

#[test]
fn an_answer_that_is_not_the_requested_tile_is_refused() {
    let r = scene(40, 20);
    let tile: Tile = r.tiles(16)[1];
    // 7 pixels of border left, right and below: 30 x 23, cut to 30 x 20.
    let good = answer(&scene(30, 20));
    assert_eq!(tile.read_result(&good).unwrap().len(), 16 * 16 * 3);

    let refused = |bytes: &[u8], why: &str| {
        let e = tile.read_result(bytes).unwrap_err().to_string();
        assert!(
            e.contains("ENTANGLE-E0569") && e.contains(why),
            "{why}: {e}"
        );
    };
    refused(b"<html>", "not a PNG");
    refused(&answer(&scene(16, 16)), "16 x 16");
    refused(&good[..good.len() - 1], "ends early");
    refused(&good[..good.len() / 2], "ends early");
    // A huge length must not overflow.
    let mut long = good.clone();
    long[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
    refused(&long, "ends early");
    // A chunk that decompresses to something large is refused unread.
    let mut text = good.clone();
    text.splice(33..33, *b"\0\0\0\0zTXt\0\0\0\0");
    refused(&text, "never writes");
    // The wrong meaning of the samples: gAMA changed, checksum corrected.
    let gamma = good.windows(4).position(|w| w == b"gAMA").unwrap();
    let mut other = Vec::new();
    let mut encoder = png::Encoder::new(&mut other, 30, 20);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Sixteen);
    encoder
        .write_header()
        .unwrap()
        .write_image_data(&[0; 30 * 20 * 6])
        .unwrap();
    assert!(gamma > 0 && !other.windows(4).any(|w| w == b"gAMA"));
    refused(&other, "linear light");
}

#[test]
fn ppm_files_are_read_exactly_and_size_limits_hold() {
    let mut ppm = b"P6\n# made by a test\n1 1\n65535\n".to_vec();
    // Pixel data that looks like a comment and a line end.
    ppm.extend_from_slice(b"#\n\0\x22\xff\xff");
    assert_eq!(
        Raster::read_ppm(&ppm[..]).unwrap().samples,
        [0x230a, 0x22, 0xffff]
    );
    ppm.push(0);
    assert!(Raster::read_ppm(&ppm[..]).is_err(), "data at the end");
    let long = format!("P6\n#{}\n1 1\n65535\n", "c".repeat(2000));
    for bad in [
        "",
        "P5\n1 1\n65535\n",
        "P6\n1 1\n255\nabc",
        "P6\n1 1\n65535\nabc",
        "P6\n-1 1\n65535\n",
        "P6\n0 1\n65535\n",
        long.as_str(),
    ] {
        let e = Raster::read_ppm(bad.as_bytes()).unwrap_err();
        assert!(matches!(e, ImageError::Decode(_)), "{bad:?}: {e}");
    }
    for size in ["32769 1", "10000 10000", "4294967295 4294967295"] {
        let e = Raster::read_ppm(format!("P6\n{size}\n65535\n").as_bytes()).unwrap_err();
        assert!(matches!(e, ImageError::TooLarge { .. }), "{size}: {e}");
    }
}

// ── photo files ──────────────────────────────────────────────────────────────

struct Png<'a> {
    color: png::ColorType,
    depth: png::BitDepth,
    size: (u32, u32),
    data: &'a [u8],
}

impl Png<'_> {
    fn write(&self, change: impl FnOnce(&mut png::Info<'_>)) -> Vec<u8> {
        let mut info = png::Info::with_size(self.size.0, self.size.1);
        info.color_type = self.color;
        info.bit_depth = self.depth;
        change(&mut info);
        let mut out = Vec::new();
        let mut writer = png::Encoder::with_info(&mut out, info)
            .unwrap()
            .write_header()
            .unwrap();
        writer.write_image_data(self.data).unwrap();
        writer.finish().unwrap();
        out
    }
}

fn read_png(bytes: &[u8]) -> (png::Info<'static>, Vec<u8>) {
    let mut reader = png::Decoder::new(std::io::Cursor::new(bytes))
        .read_info()
        .unwrap();
    let mut data = vec![0; reader.output_buffer_size().unwrap()];
    reader.next_frame(&mut data).unwrap();
    (reader.info().clone(), data)
}

/// Into linear light and back: every 8-bit value survives, and so do the
/// transparency, the tone curve, the colours and the profile.
#[test]
fn a_png_comes_back_with_the_same_pixels_and_format() {
    use png::{BitDepth::*, ColorType::*};
    let ramp: Vec<u8> = (0..=255).flat_map(|v| [v, 255 - v, v / 2, v]).collect();
    let rgba = Png {
        color: Rgba,
        depth: Eight,
        size: (256, 1),
        data: &ramp,
    };
    let photo = Photo::decode(&rgba.write(|_| {})).unwrap();
    let (info, data) = read_png(&photo.format.encode_png(&photo.raster).unwrap());
    assert_eq!((info.color_type, info.bit_depth), (Rgba, Eight));
    assert!(info.srgb.is_some());
    // The first pixel has an alpha of 0: nobody sees its colour, which is white.
    assert_eq!(data[..4], [255, 255, 255, 0]);
    assert_eq!(data[4..], ramp[4..]);

    let deep: Vec<u8> = (0..=u16::MAX)
        .step_by(3)
        .flat_map(u16::to_be_bytes)
        .collect();
    let grey = Png {
        color: Grayscale,
        depth: Sixteen,
        size: (257, 85),
        data: &deep[..257 * 85 * 2],
    };
    let linear = png::ScaledFloat::from_scaled(100_000);
    let photo = Photo::decode(&grey.write(|i| i.source_gamma = Some(linear))).unwrap();
    let (info, data) = read_png(&photo.format.encode_png(&photo.raster).unwrap());
    assert_eq!((info.color_type, info.bit_depth), (Rgb, Sixteen));
    assert_eq!(info.gama_chunk, Some(linear));
    let expected: Vec<u8> = grey
        .data
        .chunks(2)
        .flat_map(|v| [v, v, v].concat())
        .collect();
    assert_eq!(data, expected, "linear samples are not changed");

    let profile = b"0123456789abcdefRGB and more".to_vec();
    let bytes = rgba.write(|i| i.icc_profile = Some(profile.clone().into()));
    let photo = Photo::decode(&bytes).unwrap();
    let (info, _) = read_png(&photo.format.encode_png(&photo.raster).unwrap());
    assert_eq!(info.icc_profile.as_deref(), Some(&profile[..]));
    assert!(info.srgb.is_none(), "it would contradict the profile");
}

/// A grey profile needs a grey image, and a profile that fits neither the
/// source nor the result is left out.
#[test]
fn a_profile_is_kept_only_with_the_kind_of_image_it_describes() {
    use png::{BitDepth::*, ColorType::*};
    let ramp: Vec<u8> = (0..=255).flat_map(|v| [v, 255 - v]).collect();
    let check = |color, data: &[u8], space: &[u8; 4], expected, kept: bool| {
        let source = Png {
            color,
            depth: Eight,
            size: ((data.len() / color.samples()) as u32, 1),
            data,
        };
        let profile = [b"0123456789abcdef", &space[..], b" and more"].concat();
        let bytes = source.write(|i| i.icc_profile = Some(profile.clone().into()));
        let photo = Photo::decode(&bytes).unwrap();
        let (info, out) = read_png(&photo.format.encode_png(&photo.raster).unwrap());
        assert_eq!(info.color_type, expected, "{color:?}");
        assert_eq!(info.icc_profile.as_deref(), kept.then_some(&profile[..]));
        assert_eq!(info.srgb.is_none(), kept, "without a profile it is sRGB");
        if expected == color {
            assert_eq!(out, data);
        }
    };
    check(Grayscale, &ramp, b"GRAY", Grayscale, true);
    // Every pixel but the one with an alpha of 0, whose colour is not kept.
    let visible = &ramp[..510];
    check(GrayscaleAlpha, visible, b"GRAY", GrayscaleAlpha, true);
    check(Grayscale, &ramp, b"RGB ", Rgb, true);
    check(Grayscale, &ramp, b"CMYK", Rgb, false);
    check(Rgb, &ramp[..510], b"GRAY", Rgb, false);
}

/// The same for JPEG files, which say in another way whether they are grey.
#[test]
fn a_jpeg_keeps_a_grey_profile_only_if_it_is_grey() {
    let result = |bytes: &[u8]| {
        let photo = Photo::decode(bytes).unwrap();
        read_png(&photo.format.encode_png(&photo.raster).unwrap())
    };
    let (info, data) = result(include_bytes!("../../../tests/fixtures/grey.jpg"));
    assert_eq!(info.color_type, png::ColorType::Grayscale);
    assert_eq!(
        info.icc_profile.as_deref(),
        Some(&b"0123456789abcdefGRAY and more"[..])
    );
    assert_eq!(data, [[60; 8], [180; 8]].concat().repeat(8));

    let mut colour = include_bytes!("../../../tests/fixtures/rotated.jpg").to_vec();
    let text = b"not a real profile";
    let at = colour.windows(text.len()).position(|w| w == text).unwrap();
    colour[at + 16..at + 20].copy_from_slice(b"GRAY");
    let (info, _) = result(&colour);
    assert_eq!(info.color_type, png::ColorType::Rgb);
    assert!(info.icc_profile.is_none());
}

/// The chunk may stand before or after the pixels.
#[test]
fn the_orientation_of_a_png_is_found_wherever_it_is() {
    let source = Png {
        color: png::ColorType::Rgb,
        depth: png::BitDepth::Eight,
        size: (2, 1),
        data: &[1, 2, 3, 4, 5, 6],
    };
    let exif = b"MM\0*\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01\0\x06\0\0\0\0\0\0";
    let before = source.write(|i| i.exif_metadata = Some(exif.to_vec().into()));
    let mut after = source.write(|_| {});
    let mut chunk = [b"eXIf", &exif[..]].concat();
    chunk.extend(png_crc(&chunk).to_be_bytes());
    chunk.splice(0..0, (exif.len() as u32).to_be_bytes());
    // Before the last chunk, IEND, which has 12 bytes.
    let end = after.len() - 12;
    after.splice(end..end, chunk);
    for bytes in [before, after] {
        let raster = Photo::decode(&bytes).unwrap().raster;
        assert_eq!((raster.width, raster.height), (1, 2));
    }
}

/// What is under fully transparent pixels has no effect on those that can be
/// seen.
#[test]
fn invisible_pixels_do_not_change_the_photo() {
    let work = |hidden: [u8; 3]| {
        let data: Vec<u8> = (0..64 * 64u32)
            .flat_map(|i| match i % 64 {
                x if x < 32 => [(x * 3) as u8, (i / 64) as u8, 90, 255],
                _ => [hidden[0], hidden[1], hidden[2], 0],
            })
            .collect();
        let source = Png {
            color: png::ColorType::Rgba,
            depth: png::BitDepth::Eight,
            size: (64, 64),
            data: &data,
        };
        let photo = Photo::decode(&source.write(|_| {})).unwrap();
        let light = photo.raster.atmosphere(photo.format.alpha());
        (photo.raster, light)
    };
    let (raster, light) = work([0, 0, 0]);
    assert_eq!((raster, light), work([255, 255, 255]));
    // The visible half by itself has the same light.
    let half = work([7, 7, 7]).0;
    let samples = half
        .samples
        .chunks(64 * 3)
        .flat_map(|row| row[..32 * 3].to_vec())
        .collect();
    let half = Raster::new(32, 64, samples).unwrap();
    assert_eq!(light, half.atmosphere(None));
    // Nothing to see at all: any light will do.
    let r = Raster::new(2, 1, vec![9; 6]).unwrap();
    assert_eq!(r.atmosphere(Some(&[0, 0])), [0; 3]);
}

/// The middle grey of sRGB, 188, is half the light of white.
#[test]
fn samples_are_converted_to_light() {
    let grey = Png {
        color: png::ColorType::Rgb,
        depth: png::BitDepth::Eight,
        size: (3, 1),
        data: &[0, 0, 0, 188, 188, 188, 255, 255, 255],
    };
    let photo = Photo::decode(&grey.write(|_| {})).unwrap();
    let light = [0, 1, 2].map(|i| photo.raster.samples[i * 3]);
    assert_eq!((light[0], light[2]), (0, 65_535));
    assert!((32_500..33_300).contains(&light[1]), "{light:?}");
}

/// The camera was held upright: red, on the left in the file, belongs on top.
/// The result has the profile, but none of the EXIF data.
#[test]
fn a_jpeg_is_turned_upright_and_loses_its_exif() {
    let mut bytes = include_bytes!("../../../tests/fixtures/rotated.jpg").to_vec();
    // The text in place of a profile gets the mark of one for RGB images.
    let text = b"not a real profile";
    let at = bytes.windows(text.len()).position(|w| w == text).unwrap();
    bytes[at + 16..at + 20].copy_from_slice(b"RGB ");
    let photo = Photo::decode(&bytes).unwrap();
    let out = photo.format.encode_png(&photo.raster).unwrap();
    let (info, data) = read_png(&out);
    assert_eq!((info.width, info.height), (8, 16));
    let near = |at: usize, rgb: [u8; 3]| {
        let got = &data[at..at + 3];
        assert!(
            got.iter().zip(rgb).all(|(a, b)| a.abs_diff(b) < 12),
            "{got:?} is not {rgb:?}"
        );
    };
    near(0, [200, 30, 30]);
    near(data.len() - 3, [30, 30, 200]);
    assert!(info.icc_profile.is_some());
    assert!(info.exif_metadata.is_none());
    assert!(!out.windows(6).any(|w| w == b"secret"));
}

#[test]
fn files_that_cannot_be_processed_are_refused_with_a_reason() {
    use png::{BitDepth, ColorType};
    let one = Png {
        color: ColorType::Rgb,
        depth: BitDepth::Eight,
        size: (1, 1),
        data: &[1, 2, 3],
    };
    let refused = |bytes: &[u8], why: &str| {
        let e = Photo::decode(bytes).err().expect(why).to_string();
        assert!(e.contains(why), "{why}: {e}");
    };
    let good = one.write(|_| {});
    refused(b"", "not a PNG or JPEG");
    refused(b"GIF89a", "not a PNG or JPEG");
    refused(&good[..good.len() - 20], "E0562");
    refused(
        include_bytes!("../../../tests/fixtures/cmyk.jpg"),
        "not CMYK",
    );
    let jpeg = include_bytes!("../../../tests/fixtures/rotated.jpg");
    refused(&jpeg[..jpeg.len() / 2], "E0562");
    refused(
        &one.write(|i| i.source_gamma = Some(png::ScaledFloat::from_scaled(1))),
        "gamma",
    );
    // A header that announces far more pixels than the limits allow.
    let mut large = good.clone();
    large[16..24].copy_from_slice(&[0, 0, 0x80, 0, 0, 0, 0x80, 0]);
    let mut crc = png_crc(&large[12..29]).to_be_bytes().to_vec();
    large.splice(29..33, crc.drain(..));
    refused(&large, "E0563");
    // The same in a JPEG, where the size follows the frame marker: a side
    // over the limit, and two sides that are allowed with too many pixels.
    let frame = jpeg.windows(4).position(|w| w == [0xff, 0xc0, 0, 17]);
    for size in [[0, 8, 0x9c, 0x40], [0x80, 0, 0x80, 0]] {
        let mut large = jpeg.to_vec();
        large[frame.unwrap() + 5..][..4].copy_from_slice(&size);
        refused(&large, "E0563");
    }
}

/// Names and messages of strangers do not reach the terminal as they are.
#[test]
fn control_characters_in_errors_are_escaped() {
    let name = "x\u{1b}]0;title\u{7}\u{1b}[2K";
    let io = || std::io::Error::other(name);
    let errors = [
        ImageError::Input(name.into()),
        ImageError::Output(name.into()),
        ImageError::Decode(name.into()),
        ImageError::OutputExists {
            path: name.into(),
            reason: name.into(),
        },
        ImageError::RawConverter {
            converter: name.into(),
            reason: name.into(),
        },
        ImageError::Plugin(name.into()),
        ImageError::Tile {
            x: 0,
            y: 0,
            reason: name.into(),
        },
        ImageError::BadTile(name.into()),
        ImageError::Busy(name.into()),
        ImageError::io(Path::new(name))(io()),
    ];
    for error in errors {
        let text = error.to_string();
        assert!(!text.contains(char::is_control), "{text:?}");
        assert!(text.contains("title"), "{text}");
    }
}

/// CRC-32 as PNG uses it.
fn png_crc(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(!0u32, |mut crc, &b| {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
        }
        crc
    })
}

// ── the RAW converter ────────────────────────────────────────────────────────

/// A stand-in for `dcraw_emu`: a shell script with only builtin commands. The
/// six arguments of the real one come first, so `$7` is the photo.
fn converter(dir: &Path, script: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let path = dir.join("fake_dcraw_emu");
    std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    raw::find_converter(Some(&path)).unwrap()
}

/// Skip on a host without a sandbox, where the converter is never started.
fn no_sandbox() -> bool {
    let missing = !entangle_sandbox::probe().has_primitive();
    if missing {
        eprintln!("skipping: this host has no sandbox");
    }
    missing
}

const TWO_PIXELS: &str = r"printf 'P6\n2 1\n65535\nabcdefghijkl'";

#[test]
fn the_raw_converter_gets_the_photo_and_its_output_is_read() {
    if no_sandbox() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    // It must be able to read the photo, and it gets the documented options.
    let script = format!(
        r#"[ "$*" = "-4 -w -o 1 -Z - $7" ] || exit 3
        case "$7" in *.nef) ;; *) exit 5 ;; esac
        read line < "$7" && [ "$line" = "sensor data" ] || exit 4
        {TWO_PIXELS}"#
    );
    let converter = converter(tmp.path(), &script);
    let raster = raw::develop(&converter, b"sensor data\n", Path::new("a photo.nef")).unwrap();
    assert_eq!((raster.width, raster.height), (2, 1));
    assert_eq!(raster.samples[0], u16::from_be_bytes(*b"ab"));
}

/// The converter parses files from strangers. It must not reach anything but
/// the photo: no other file, no writing, no secrets from the environment.
#[test]
fn the_raw_converter_is_confined() {
    if no_sandbox() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let secret = tmp.path().join("identity.key");
    std::fs::write(&secret, "secret\n").unwrap();
    let blocked = |attack: &str| {
        let script = format!("{attack} 2>/dev/null && exit 9\n{TWO_PIXELS}");
        raw::develop(&converter(tmp.path(), &script), b"x\n", Path::new("p.nef"))
            .unwrap_or_else(|e| panic!("{attack} was possible: {e}"));
    };
    blocked(&format!("read line < '{}'", secret.display()));
    blocked("read line < /etc/passwd");
    blocked(&format!("(: > '{}/new')", tmp.path().display()));
    blocked("(: >> \"$7\")");
    blocked("[ -n \"$HOME\" ]");
    assert!(!tmp.path().join("new").exists());
}

/// What the converter prints as an error is bounded: only its beginning is
/// kept, and none of it is written to a disk.
#[cfg(target_os = "linux")]
#[test]
fn a_flood_of_messages_from_the_raw_converter_is_dropped() {
    use std::os::unix::fs::MetadataExt as _;
    if no_sandbox() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let line = "m".repeat(4000);
    let converter = converter(tmp.path(), &format!("while :; do echo {line} >&2; done"));
    let work = std::thread::spawn(move || {
        raw::develop_within(
            &converter,
            b"x\n",
            Path::new("p.nef"),
            Duration::from_secs(2),
        )
    });
    // The largest file without a name that this process has open.
    let mut largest = 0;
    while !work.is_finished() {
        for entry in std::fs::read_dir("/proc/self/fd").unwrap().flatten() {
            if let Ok(meta) = std::fs::metadata(entry.path()) {
                if meta.is_file() && meta.nlink() == 0 {
                    largest = largest.max(meta.len());
                }
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let e = work.join().unwrap().unwrap_err().to_string();
    assert!(e.contains("within 2 s"), "{e}");
    assert!(largest < 100_000, "{largest} bytes in a file");
}

/// A converter from a package manager may read programs and libraries there,
/// but not the data and the configuration that are next to them.
#[test]
fn a_raw_converter_may_read_only_the_program_parts_of_its_package_manager() {
    let tmp = tempfile::tempdir().unwrap();
    let path = |name: &str| tmp.path().join(name);
    for dir in ["Cellar/libraw/bin", "lib", "var/postgres", "etc", "real"] {
        std::fs::create_dir_all(path(dir)).unwrap();
    }
    std::os::unix::fs::symlink(path("real"), path("opt")).unwrap();
    let root = tmp.path().to_str().unwrap();
    let parts: &[&str] = &["bin", "lib", "opt", "Cellar"];
    let converter = path("Cellar/libraw/bin/dcraw_emu");
    assert_eq!(
        raw::package_directories(&converter, &[("/elsewhere", &[]), (root, parts)]),
        [path("lib"), path("Cellar")]
    );
    assert_eq!(
        raw::package_directories(&converter, &[(root, &[])]),
        [tmp.path()]
    );
    assert!(raw::package_directories(&converter, &[("/elsewhere", &[])]).is_empty());
}

#[test]
fn a_raw_converter_that_fails_is_reported() {
    if no_sandbox() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let error = |script: &str, seconds: u64| {
        let converter = converter(tmp.path(), script);
        let time = Duration::from_secs(seconds);
        raw::develop_within(&converter, b"x\n", Path::new("p.nef"), time)
            .unwrap_err()
            .to_string()
    };
    let e = error("echo 'cannot open file' >&2; exit 1", 60);
    assert!(e.contains("E0566") && e.contains("cannot open file"), "{e}");
    // What dcraw_emu does with a file it does not know.
    let e = error("exit 0", 60);
    assert!(e.contains("does not support this file"), "{e}");
    let e = error(
        "printf 'P6\\n9999999 1\\n65535\\n'; while :; do printf x; done",
        60,
    );
    assert!(e.contains("E0563"), "{e}");
    let started = Instant::now();
    let e = error("while :; do :; done", 1);
    assert!(e.contains("within 1 s"), "{e}");
    assert!(started.elapsed() < Duration::from_secs(20));
}

// ── choices ──────────────────────────────────────────────────────────────────

#[test]
fn the_plugin_is_the_loaded_one_or_the_named_one() {
    let id =
        |publisher: char, name: &str| format!("{}/{name}@0.1.0", publisher.to_string().repeat(32));
    let (a, b, other) = (id('a', PLUGIN), id('b', PLUGIN), id('a', "compress"));
    let loaded = [other.clone(), a.clone()];
    assert_eq!(choose_plugin(None, &loaded).unwrap().to_string(), a);
    let e = choose_plugin(None, &[other]).unwrap_err().to_string();
    assert!(e.contains("E0567") && e.contains("plugins build"), "{e}");
    let both = [a.clone(), b.clone()];
    let e = choose_plugin(None, &both).unwrap_err().to_string();
    assert!(e.contains("--plugin") && e.contains(&b), "{e}");
    let wanted: PluginId = b.parse().unwrap();
    assert_eq!(choose_plugin(Some(&wanted), &both).unwrap(), wanted);
    assert!(choose_plugin(Some(&wanted), &[a]).is_err());
}
