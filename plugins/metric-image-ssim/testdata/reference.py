#!/usr/bin/env python3
"""Reference values for src/ssim/tests.rs, from an independent implementation.

Needs numpy, scikit-image and Pillow. Prints the expected distances and writes
the PNG and JPEG files next to this script. The images are the integer formulas
that the Rust tests use too.
"""
import io
import pathlib

import numpy as np
from PIL import Image
from skimage.metrics import structural_similarity

HERE = pathlib.Path(__file__).parent


def pattern(width, height, channel):
    y, x = np.mgrid[0:height, 0:width]
    return ((x * 7 + y * 3, x * x + y * 5, (x + y) * 11, x * 5 + y * 13)[channel]) % 256


def rgb(width, height):
    return np.stack([pattern(width, height, c) for c in range(3)], axis=2)


def noisy(image):
    height, width = image.shape[:2]
    y, x = np.mgrid[0:height, 0:width]
    out = image.copy()
    for c in range(image.shape[2]):
        out[:, :, c] = np.clip(image[:, :, c] + (x * 13 + y * 17 + c * 5) % 9 - 4, 0, 255)
    return out


def distance(a, b):
    a, b = a.astype(np.float64), b.astype(np.float64)
    return 1.0 - structural_similarity(
        a,
        b,
        data_range=255,
        gaussian_weights=True,
        sigma=1.5,
        use_sample_covariance=False,
        channel_axis=2 if a.ndim == 3 else None,
    )


def show(name, value):
    print(f"{name:<22} {value:.15f}")


a = rgb(37, 29)
# The host-path test of the committed component compares these two files.
Image.fromarray(a.astype(np.uint8)).save(HERE / "pattern.png")
Image.fromarray(noisy(a).astype(np.uint8)).save(HERE / "noisy.png")
show("rgb_noise", distance(a, noisy(a)))
show("rgb_inverted", distance(a, 255 - a))
show("rgb_red_blue_swapped", distance(a, a[:, :, ::-1]))
gray = pattern(37, 29, 0)
show("gray_brighter", distance(gray, np.clip(gray + 20, 0, 255)))
small = rgb(11, 11)
show("one_window", distance(small, noisy(small)))
alpha = pattern(37, 29, 3)[:, :, None]
opaque = np.full_like(alpha, 255)
show("alpha_only", distance(np.concatenate([a, opaque], axis=2), np.concatenate([a, alpha], axis=2)))
# Gray with alpha is compared as its RGBA form: gray three times, then alpha.
g = pattern(37, 29, 0)[:, :, None]
show(
    "gray_alpha",
    distance(
        np.concatenate([g, g, g, opaque], axis=2),
        np.concatenate([noisy(g)] * 3 + [alpha], axis=2),
    ),
)
# 16-bit samples are read as value / 257.
deep = pattern(37, 29, 0) * 256 + pattern(37, 29, 1)
show("gray_16_bit", distance(deep / 257.0, (pattern(37, 29, 0) * 257) / 257.0))


def jpeg(name, array, **options):
    mode = options.pop("mode", None)
    image = Image.fromarray(array.astype(np.uint8))
    if mode:
        image = image.convert(mode)
    out = io.BytesIO()
    image.save(out, "JPEG", **options)
    (HERE / name).write_bytes(out.getvalue())
    return np.asarray(Image.open(io.BytesIO(out.getvalue())))


# A smooth image: the two JPEG decoders then differ by very little.
y, x = np.mgrid[0:48, 0:64]
smooth = np.stack([x * 4, y * 5, (x + y) * 2], axis=2)
baseline = jpeg("baseline.jpg", smooth, quality=90, subsampling=0)
progressive = jpeg("progressive.jpg", smooth, quality=90, subsampling=0, progressive=True)
coarse = jpeg("coarse.jpg", smooth, quality=20)
gray_jpeg = jpeg("gray.jpg", x * 4, quality=90)
jpeg("cmyk.jpg", smooth, mode="CMYK")
show("jpeg_vs_source", distance(smooth, baseline))
show("jpeg_coarse_vs_source", distance(smooth, coarse))
show("jpeg_gray_vs_source", distance(x * 4, gray_jpeg))
show("progressive_vs_base", distance(baseline, progressive))
