# metric-image-ssim

A **`SemanticEquivalent` metric** (spec §7.5) for image outputs: **one minus
the mean structural similarity (SSIM)** of the two decoded images.

* Implements `entangle:integrity/metric@0.1.0` — `compare(a, b) -> f64` — in
  the `metric-plugin` world. Not a `run` plugin.
* **Tier 2**, `runtime = "wasm"`, no capabilities. Runs only on the submitter,
  once per replica pair.

## Input

Each output is one **PNG** or **JPEG** file. The two may differ in format.
The images are decoded inside the component with the pure Rust `png` and
`zune-jpeg` crates (no SIMD). A raw pixel format was not needed: with both
decoders the component is under 500 kB.

* PNG: any color type and bit depth; palettes and `tRNS` are expanded.
  Animated PNG is refused. Gamma, color profile and EXIF orientation data are
  ignored: the stored samples are compared.
* JPEG: grayscale, YCbCr or RGB, baseline or progressive. CMYK and YCCK are
  refused.
* Limits: 16 MiB encoded, 16384 pixels per side, 8 Mi (8 388 608) pixels. The
  size is checked from the header before pixels are allocated.

## Distance

Samples are on the scale 0 to 255 (`L = 255`); a 16-bit sample is divided by
257 and not rounded. SSIM as in Wang et al. (2004): an 11 x 11 Gaussian window
with `sigma = 1.5`, `K1 = 0.01`, `K2 = 0.03`, weighted (population) variances,
one value for each position where the window lies inside the image, then the
mean. This matches `skimage.metrics.structural_similarity` with
`gaussian_weights=True, sigma=1.5, use_sample_covariance=False,
data_range=255`.

The channels are red, green and blue; a gray image is read as equal red, green
and blue. Alpha is one more channel when either image has a pixel that is not
opaque. Color is not premultiplied, so color under transparent pixels counts.

```text
d(a, b) = 1 - mean over channels of SSIM,  in [0, 2]
```

This also holds when both images are gray: gray is computed once and counted as
three channels, so with alpha the mean is `(3 * gray + alpha) / 4`, not the mean
of the two stored channels. A gray image therefore has the same distances as its
RGB or RGBA form.

`d` is `0` for equal samples and `+inf` (never agrees) when an output is
refused, the dimensions differ, or a side is under 11 pixels and the images
differ. It is never `NaN` or negative. The result is not rounded.

The arithmetic is IEEE binary64 `+ - * /` in a fixed order, with constant
window weights and no fused operations, so it is the same on every machine.

A threshold around `0.05` accepts re-encodings and small rendering noise; tune
it for the workload.

## Cost

A 3840 x 2160 RGB pair takes about 2 to 3 seconds on one x86_64 core under
wasmtime; 16-bit RGBA at that size about 4 seconds. The default metric time
limit is 10 seconds, so a much slower submitter can exceed it, which counts as
incomparable.

## Tests

`cargo test` runs the decoders and the math natively. The expected values come
from `testdata/reference.py` (scikit-image), which also writes the PNG and JPEG
test files. JPEG decoders round differently, so those values are compared with a
tolerance.
