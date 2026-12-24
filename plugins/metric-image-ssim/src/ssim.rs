//! The structural similarity index (Wang, Bovik, Sheikh and Simoncelli, 2004)
//! and the distance built on it.
//!
//! All arithmetic is IEEE 754 binary64 with `+ - * /` only, in a fixed order.
//! WebAssembly has no fused multiply-add and the window weights are constants,
//! so every node computes the same bits.

use crate::decode::{decode, Image};

/// Side of the square window.
pub const WINDOW: usize = 11;

/// The one-dimensional Gaussian window: `exp(-(i - 5)^2 / (2 * 1.5^2))` for
/// `i` in `0..11`, divided by their sum. The two-dimensional window is its
/// outer product with itself.
const WEIGHTS: [f64; WINDOW] = [
    0.00102838008447911,
    0.007598758135239185,
    0.03600077212843083,
    0.10936068950970002,
    0.2130055377112537,
    0.26601172486179436,
    0.2130055377112537,
    0.10936068950970002,
    0.03600077212843083,
    0.007598758135239185,
    0.00102838008447911,
];

/// `(K1 * L)^2` with `K1 = 0.01` and `L = 255`.
const C1: f64 = (0.01 * 255.0) * (0.01 * 255.0);
/// `(K2 * L)^2` with `K2 = 0.03`.
const C2: f64 = (0.03 * 255.0) * (0.03 * 255.0);

/// Window-weighted means of `x`, `y`, `x*x`, `y*y` and `x*y`.
type Moments = [f64; 5];

/// Sum and number of the local SSIM values of one channel: one for every
/// position at which the window lies inside the image.
fn channel_ssim(a: &Image, b: &Image, channel: usize) -> (f64, usize) {
    let (width, height) = (a.width(), a.height());
    let columns = width - WINDOW + 1;
    let (mut x, mut y) = (vec![0.0; width], vec![0.0; width]);
    // The horizontally filtered moments of the last WINDOW rows.
    let mut ring = vec![[0.0_f64; 5]; columns * WINDOW];
    let mut sum = 0.0;
    for row in 0..height {
        a.read_row(row, channel, &mut x);
        b.read_row(row, channel, &mut y);
        let filtered = &mut ring[(row % WINDOW) * columns..][..columns];
        for (column, out) in filtered.iter_mut().enumerate() {
            let mut m: Moments = [0.0; 5];
            let xs = &x[column..column + WINDOW];
            let ys = &y[column..column + WINDOW];
            for ((&p, &q), &w) in xs.iter().zip(ys).zip(&WEIGHTS) {
                m[0] += w * p;
                m[1] += w * q;
                m[2] += w * (p * p);
                m[3] += w * (q * q);
                m[4] += w * (p * q);
            }
            *out = m;
        }
        if row + 1 < WINDOW {
            continue;
        }
        let top = row + 1 - WINDOW;
        for column in 0..columns {
            let mut m: Moments = [0.0; 5];
            for (i, &w) in WEIGHTS.iter().enumerate() {
                let h = &ring[((top + i) % WINDOW) * columns + column];
                for (acc, v) in m.iter_mut().zip(h) {
                    *acc += w * v;
                }
            }
            sum += local_ssim(m);
        }
    }
    (sum, columns * (height - WINDOW + 1))
}

fn local_ssim([mx, my, mxx, myy, mxy]: Moments) -> f64 {
    let (vx, vy, cov) = (mxx - mx * mx, myy - my * my, mxy - mx * my);
    ((2.0 * mx * my + C1) * (2.0 * cov + C2)) / ((mx * mx + my * my + C1) * (vx + vy + C2))
}

/// The channels to compare with their weights: red, green and blue (one of
/// them, counted three times, when both images are gray), and alpha when
/// either image has a pixel that is not opaque.
fn channels(a: &Image, b: &Image) -> Vec<(usize, u8)> {
    let mut out = if a.is_gray() && b.is_gray() {
        vec![(0, 3)]
    } else {
        vec![(0, 1), (1, 1), (2, 1)]
    };
    if a.has_transparency() || b.has_transparency() {
        out.push((3, 1));
    }
    out
}

fn same_samples(a: &Image, b: &Image, channels: &[(usize, u8)]) -> bool {
    let (mut x, mut y) = (vec![0.0; a.width()], vec![0.0; a.width()]);
    (0..a.height()).all(|row| {
        channels.iter().all(|&(c, _)| {
            a.read_row(row, c, &mut x);
            b.read_row(row, c, &mut y);
            x == y
        })
    })
}

/// `1 - SSIM` of two decoded images, in `[0, 2]`, or `+inf` when they cannot
/// be compared: different dimensions, or different images with a side shorter
/// than the window.
pub fn ssim_distance(a: &Image, b: &Image) -> f64 {
    if (a.width(), a.height()) != (b.width(), b.height()) {
        return f64::INFINITY;
    }
    let channels = channels(a, b);
    if same_samples(a, b, &channels) {
        return 0.0;
    }
    if a.width() < WINDOW || a.height() < WINDOW {
        return f64::INFINITY;
    }
    let (mut total, mut weight) = (0.0, 0.0);
    for (channel, w) in channels {
        let (sum, count) = channel_ssim(a, b, channel);
        total += f64::from(w) * (sum / count as f64);
        weight += f64::from(w);
    }
    (1.0 - total / weight).clamp(0.0, 2.0)
}

/// [`ssim_distance`] of two encoded outputs; `+inf` if either is refused by
/// the decoder.
pub fn distance(a: &[u8], b: &[u8]) -> f64 {
    match (decode(a), decode(b)) {
        (Ok(a), Ok(b)) => ssim_distance(&a, &b),
        _ => f64::INFINITY,
    }
}

#[cfg(test)]
mod tests;
