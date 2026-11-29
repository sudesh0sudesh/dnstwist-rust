//! The screenshot pHash, ported from upstream's `pHash` class (L406-426).
//!
//! Upstream opens the PNG with Pillow, converts it to `L` and resizes it to
//! 8x8 with `Image.LANCZOS`; each pixel above the mean sets a bit. This
//! module decodes the PNG with the `image` crate and reimplements the Pillow
//! 13.0.0 steps that decide the result:
//!
//! - `convert('L')` (`Convert.c`): RGB goes through `L24`,
//!   `(r*19595 + g*38470 + b*7471 + 0x8000) >> 16`; alpha is ignored; a
//!   palette image goes through its palette; `1` gives 0 or 255; `I;16`
//!   (16-bit grayscale, with or without `tRNS`) is clamped to 255; other
//!   16-bit PNGs keep the high byte (Pillow's `;16B` raw modes).
//! - `resize` (`Resample.c`): the horizontal pass, then the vertical one,
//!   each only if that dimension changes; Lanczos coefficients
//!   (support 3) normalised to sum 1 and stored as 22-bit fixed point,
//!   rounded half away from zero; each pass clipped to `u8`.
//!
//! Decoding is limited to 8192x8192 pixels and a 256 MiB allocation
//! (deviation 4; the `png` decoder's internal buffers have a separate
//! 256 MiB budget of their own); Pillow refuses only above 178,956,970
//! pixels (`DecompressionBombError`).
//!
//! The Lanczos weights use the platform's libm `sin` and the score its
//! `powf`, as CPython's `math`/`**` and Pillow's C code use the C
//! library's: a libm whose results differ in the last bit could move a
//! weight's 22-bit rounding or a score across an integer (the goldens
//! were recorded and pass on macOS).

use image::{DynamicImage, ImageError, ImageFormat, ImageReader, Limits};
use std::fmt;
use std::io::Cursor;

/// Side of the hash grid (upstream's `hsize`).
const SIDE: usize = 8;
/// Largest accepted width and height, in pixels (deviation 4).
const MAX_SIDE: u32 = 8192;
/// Largest decode allocation, in bytes (deviation 4).
const MAX_ALLOC: u64 = 256 * 1024 * 1024;
/// Pillow's `PRECISION_BITS` for 8-bit resampling: `32 - 8 - 2`.
const PRECISION_BITS: u32 = 22;

/// A 64-bit perceptual hash of a PNG, as upstream's `pHash` computes it.
///
/// Bit 63 is the first pixel of the 8x8 grid (row-major): upstream's
/// `'1'`/`'0'` string read as a binary number. `Display` and `{:x}` give
/// upstream's `repr`, lower-case hex without padding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PHash(u64);

/// Why [`PHash::from_png`] failed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PhashError {
    /// Not a PNG, or a corrupt or truncated one; the decoder's message.
    Invalid(String),
    /// Wider or taller than 8192 pixels, or needs more than 256 MiB to
    /// decode (deviation 4).
    TooLarge,
}

impl fmt::Display for PhashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PhashError::Invalid(msg) => write!(f, "invalid PNG: {msg}"),
            PhashError::TooLarge => {
                f.write_str("PNG exceeds the decode limits (8192x8192 pixels, 256 MiB)")
            }
        }
    }
}

impl std::error::Error for PhashError {}

impl PHash {
    /// The pHash of a PNG (upstream's `pHash(BytesIO(png))`).
    pub fn from_png(png: &[u8]) -> Result<PHash, PhashError> {
        let mut reader = ImageReader::with_format(Cursor::new(png), ImageFormat::Png);
        let mut limits = Limits::default();
        limits.max_image_width = Some(MAX_SIDE);
        limits.max_image_height = Some(MAX_SIDE);
        limits.max_alloc = Some(MAX_ALLOC);
        reader.limits(limits);
        let image = reader.decode().map_err(|e| match e {
            ImageError::Limits(_) => PhashError::TooLarge,
            e => PhashError::Invalid(e.to_string()),
        })?;
        // A 16-bit grayscale PNG is Pillow's `I;16` even with a `tRNS`
        // chunk, which the decoder expands to gray + alpha (IHDR: bit depth
        // at byte 24, colour type at byte 25; the decoder checked it).
        let gray16 = png.get(24..26) == Some(&[16, 0]);
        let width = image.width() as usize;
        let height = image.height() as usize;
        let columns = (width != SIDE).then(|| coefficients(width));
        let rows = (height != SIDE).then(|| coefficients(height));

        // horizontal pass, one source row at a time: `height` rows of 8
        let mut horizontal = Vec::with_capacity(height * SIDE);
        let mut line = vec![0u8; width];
        for y in 0..height {
            gray_row(&image, gray16, y, &mut line)?;
            match &columns {
                Some(columns) => {
                    horizontal.extend(columns.iter().map(|k| k.apply(|x| line[x])));
                }
                // already 8 wide
                None => horizontal.extend_from_slice(&line),
            }
        }
        drop(image);

        // vertical pass
        let pixels: Vec<u8> = match &rows {
            Some(rows) => rows
                .iter()
                .flat_map(|k| {
                    let horizontal = &horizontal;
                    (0..SIDE).map(move |x| k.apply(|y| horizontal[y * SIDE + x]))
                })
                .collect(),
            None => horizontal,
        };
        debug_assert_eq!(pixels.len(), SIDE * SIDE);
        // `p > sum / 64` with Python's true division is `p * 64 > sum`
        let sum: u32 = pixels.iter().map(|&p| u32::from(p)).sum();
        Ok(PHash(pixels.iter().fold(0, |hash, &p| {
            (hash << 1) | u64::from(u32::from(p) * 64 > sum)
        })))
    }

    /// Upstream's `phash_init - phash` (`__sub__`, L417-422): the
    /// similarity of `candidate` to this (reference) hash, 0-100.
    pub fn score(&self, candidate: &PHash) -> u8 {
        // upstream's literal 2.718281828459045 is this same f64
        use std::f64::consts::E;
        let ham = (self.0 ^ candidate.0).count_ones();
        // int((1 + e**((bc - ham) / bc) - e) * 100), left to right
        let sub = ((1.0 + E.powf(f64::from(64 - ham) / 64.0) - E) * 100.0) as i64;
        sub.clamp(0, 100) as u8
    }
}

impl fmt::LowerHex for PHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::LowerHex::fmt(&self.0, f)
    }
}

impl fmt::Display for PHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:x}", self.0)
    }
}

/// A `PHash` with these bits (for the tests).
#[doc(hidden)]
pub fn phash_from_bits(bits: u64) -> PHash {
    PHash(bits)
}

/// Row `y` of the image as Pillow's `convert('L')` gives it.
fn gray_row(
    image: &DynamicImage,
    gray16: bool,
    y: usize,
    out: &mut [u8],
) -> Result<(), PhashError> {
    fn l24(r: u8, g: u8, b: u8) -> u8 {
        ((u32::from(r) * 19_595 + u32::from(g) * 38_470 + u32::from(b) * 7_471 + 0x8000) >> 16)
            as u8
    }
    fn clamp16(v: u16) -> u8 {
        v.min(255) as u8
    }
    fn high(v: u16) -> u8 {
        (v >> 8) as u8
    }
    match image {
        DynamicImage::ImageLuma8(im) => map_row::<_, 1>(im.as_raw(), y, out, |&[l]| l),
        DynamicImage::ImageLumaA8(im) => map_row::<_, 2>(im.as_raw(), y, out, |&[l, _]| l),
        DynamicImage::ImageRgb8(im) => {
            map_row::<_, 3>(im.as_raw(), y, out, |&[r, g, b]| l24(r, g, b))
        }
        DynamicImage::ImageRgba8(im) => {
            map_row::<_, 4>(im.as_raw(), y, out, |&[r, g, b, _]| l24(r, g, b))
        }
        DynamicImage::ImageLuma16(im) => map_row::<_, 1>(im.as_raw(), y, out, |&[l]| clamp16(l)),
        DynamicImage::ImageLumaA16(im) if gray16 => {
            map_row::<_, 2>(im.as_raw(), y, out, |&[l, _]| clamp16(l))
        }
        DynamicImage::ImageLumaA16(im) => map_row::<_, 2>(im.as_raw(), y, out, |&[l, _]| high(l)),
        DynamicImage::ImageRgb16(im) => map_row::<_, 3>(im.as_raw(), y, out, |&[r, g, b]| {
            l24(high(r), high(g), high(b))
        }),
        DynamicImage::ImageRgba16(im) => map_row::<_, 4>(im.as_raw(), y, out, |&[r, g, b, _]| {
            l24(high(r), high(g), high(b))
        }),
        // the PNG decoder produces none of the others
        _ => return Err(PhashError::Invalid("unsupported colour type".into())),
    }
    Ok(())
}

/// `f` of each pixel (`N` samples) of row `y` of `raw`, into `out`.
fn map_row<T, const N: usize>(raw: &[T], y: usize, out: &mut [u8], f: impl Fn(&[T; N]) -> u8) {
    let w = out.len();
    let (pixels, _) = raw[y * w * N..][..w * N].as_chunks::<N>();
    for (o, p) in out.iter_mut().zip(pixels) {
        *o = f(p);
    }
}

/// One output pixel's Lanczos coefficients: 22-bit fixed point for the
/// input pixels `first..first + weights.len()`.
struct Coefficients {
    first: usize,
    weights: Vec<i32>,
}

impl Coefficients {
    /// `ImagingResample{Horizontal,Vertical}_8bpc` for one output pixel.
    fn apply(&self, pixel: impl Fn(usize) -> u8) -> u8 {
        let mut ss = 1i64 << (PRECISION_BITS - 1);
        for (i, &k) in self.weights.iter().enumerate() {
            ss += i64::from(pixel(self.first + i)) * i64::from(k);
        }
        // clip8
        if ss >= 1 << PRECISION_BITS << 8 {
            255
        } else if ss <= 0 {
            0
        } else {
            (ss >> PRECISION_BITS) as u8
        }
    }
}

/// Pillow's `lanczos_filter`: a sinc windowed by a sinc, support 3.
fn lanczos(x: f64) -> f64 {
    fn sinc(x: f64) -> f64 {
        if x == 0.0 {
            return 1.0;
        }
        let x = x * std::f64::consts::PI;
        x.sin() / x
    }
    if (-3.0..3.0).contains(&x) {
        sinc(x) * sinc(x / 3.0)
    } else {
        0.0
    }
}

/// Pillow's `precompute_coeffs` and `normalize_coeffs_8bpc` for resizing
/// `in_size` pixels (the whole box) to 8.
fn coefficients(in_size: usize) -> Vec<Coefficients> {
    let scale = in_size as f64 / SIDE as f64;
    let filterscale = scale.max(1.0);
    let support = 3.0 * filterscale;
    let ss = 1.0 / filterscale;
    (0..SIDE)
        .map(|xx| {
            let center = (xx as f64 + 0.5) * scale;
            // C's (int) cast truncates toward zero
            let xmin = ((center - support + 0.5) as i64).max(0);
            let xmax = ((center + support + 0.5) as i64).min(in_size as i64) - xmin;
            let mut k: Vec<f64> = (0..xmax)
                .map(|x| lanczos(((x + xmin) as f64 - center + 0.5) * ss))
                .collect();
            let ww: f64 = k.iter().fold(0.0, |sum, w| sum + w);
            if ww != 0.0 {
                for w in &mut k {
                    *w /= ww;
                }
            }
            let unit = f64::from(1u32 << PRECISION_BITS);
            Coefficients {
                first: xmin as usize,
                weights: k
                    .into_iter()
                    .map(|w| {
                        if w < 0.0 {
                            (-0.5 + w * unit) as i32
                        } else {
                            (0.5 + w * unit) as i32
                        }
                    })
                    .collect(),
            }
        })
        .collect()
}
