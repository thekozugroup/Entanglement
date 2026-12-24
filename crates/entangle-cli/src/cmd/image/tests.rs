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
        assert_eq!(r.atmosphere(), slow_atmosphere(&r), "{w} x {h}");
    }
    // Two pixels count, all have the same dark channel: the first two are
    // taken, and the brighter of them wins.
    let mut r = Raster::new(50, 40, vec![12; 6000]).unwrap();
    r.samples[3] = 451;
    r.samples[6] = 65_535;
    assert_eq!(r.atmosphere(), [451, 12, 12]);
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
    assert_eq!(data, ramp);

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

    let profile = b"some profile".to_vec();
    let bytes = rgba.write(|i| i.icc_profile = Some(profile.clone().into()));
    let photo = Photo::decode(&bytes).unwrap();
    let (info, _) = read_png(&photo.format.encode_png(&photo.raster).unwrap());
    assert_eq!(info.icc_profile.as_deref(), Some(&profile[..]));
    assert!(info.srgb.is_none(), "it would contradict the profile");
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
    let bytes = include_bytes!("../../../tests/fixtures/rotated.jpg");
    let photo = Photo::decode(bytes).unwrap();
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
    let photo = tmp.path().join("a photo.nef");
    std::fs::write(&photo, "sensor data\n").unwrap();
    // It must be able to read the photo, and it gets the documented options.
    let script = format!(
        r#"[ "$*" = "-4 -w -o 1 -Z - $7" ] || exit 3
        read line < "$7" && [ "$line" = "sensor data" ] || exit 4
        {TWO_PIXELS}"#
    );
    let raster = raw::develop(&converter(tmp.path(), &script), &photo).unwrap();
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
    let photo = tmp.path().join("photo.nef");
    let secret = tmp.path().join("identity.key");
    std::fs::write(&photo, "x\n").unwrap();
    std::fs::write(&secret, "secret\n").unwrap();
    let blocked = |attack: &str| {
        let script = format!("{attack} 2>/dev/null && exit 9\n{TWO_PIXELS}");
        raw::develop(&converter(tmp.path(), &script), &photo)
            .unwrap_or_else(|e| panic!("{attack} was possible: {e}"));
    };
    blocked(&format!("read line < '{}'", secret.display()));
    blocked("read line < /etc/passwd");
    blocked(&format!("(: > '{}/new')", tmp.path().display()));
    blocked(&format!("(: >> '{}')", photo.display()));
    blocked("[ -n \"$HOME\" ]");
    assert!(!tmp.path().join("new").exists());
    assert_eq!(std::fs::read(&photo).unwrap(), b"x\n");
}

#[test]
fn a_raw_converter_that_fails_is_reported() {
    if no_sandbox() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let photo = tmp.path().join("photo.nef");
    std::fs::write(&photo, "x\n").unwrap();
    let error = |script: &str, seconds: u64| {
        let converter = converter(tmp.path(), script);
        raw::develop_within(&converter, &photo, Duration::from_secs(seconds))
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
