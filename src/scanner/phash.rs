//! The screenshot pHash, ported from upstream's `pHash` class (L406-426),
//! and the opt-in DCT hash (`--phash-algo dct`, deviation 31).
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
//! The DCT hash ([`PhashAlgorithm::Dct`]) is Python imagehash 4.3.2's
//! `phash(image, 8)`: the same `convert('L')`, a LANCZOS resize to 32x32,
//! scipy's unnormalised 2-D DCT-II (`dct(dct(pixels, axis=0), axis=1)`),
//! its top-left 8x8 block, and a bit for each coefficient above the
//! block's median. Both hashes also note whether the image is blank: the
//! 32x32 greyscale image has a population standard deviation below 3. A
//! blank image's DCT coefficients are floating-point noise, so a DCT hash
//! of one gives no score ([`PHash::score_checked`]).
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
/// Side of the DCT hash's greyscale image (imagehash's `hash_size *
/// highfreq_factor`), on which blankness is measured too.
const DCT_SIDE: usize = 32;
/// The squared standard deviation below which an image is blank.
const BLANK_VARIANCE: u64 = 9;
/// Largest accepted width and height, in pixels (deviation 4).
const MAX_SIDE: u32 = 8192;
/// Largest decode allocation, in bytes (deviation 4).
const MAX_ALLOC: u64 = 256 * 1024 * 1024;
/// Pillow's `PRECISION_BITS` for 8-bit resampling: `32 - 8 - 2`.
const PRECISION_BITS: u32 = 22;

/// The visual hash `--phash` scores with (`--phash-algo`, deviation 31).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum PhashAlgorithm {
    /// Upstream's `pHash`: an average hash of the 8x8 LANCZOS greyscale
    /// image. The default.
    #[default]
    Ahash,
    /// Python imagehash's `phash`: the DCT of the 32x32 greyscale image,
    /// median threshold. It separates visual clones from other pages
    /// better than upstream's hash on the Plan 4 S1 corpus (AUC 0.961
    /// against 0.922; a score of 28 or more held no false positive there)
    /// and gives no score when either image is blank.
    Dct,
}

impl PhashAlgorithm {
    /// The CLI name: `ahash` or `dct`.
    pub fn as_str(self) -> &'static str {
        match self {
            PhashAlgorithm::Ahash => "ahash",
            PhashAlgorithm::Dct => "dct",
        }
    }
}

impl fmt::Display for PhashAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for PhashAlgorithm {
    type Err = ();

    /// `ahash` or `dct`, exactly.
    fn from_str(s: &str) -> Result<PhashAlgorithm, ()> {
        match s {
            "ahash" => Ok(PhashAlgorithm::Ahash),
            "dct" => Ok(PhashAlgorithm::Dct),
            _ => Err(()),
        }
    }
}

/// A 64-bit perceptual hash of a PNG, as upstream's `pHash` computes it
/// (or, with [`PhashAlgorithm::Dct`], as imagehash's `phash` does).
///
/// Bit 63 is the first pixel (or coefficient) of the 8x8 grid
/// (row-major): upstream's `'1'`/`'0'` string read as a binary number.
/// `Display` and `{:x}` give upstream's `repr`, lower-case hex without
/// padding. Two hashes are equal when their bits and algorithm are.
#[derive(Clone, Copy, Debug)]
pub struct PHash {
    bits: u64,
    algorithm: PhashAlgorithm,
    /// The image's 32x32 greyscale standard deviation is below 3.
    blank: bool,
}

impl PartialEq for PHash {
    fn eq(&self, other: &PHash) -> bool {
        self.bits == other.bits && self.algorithm == other.algorithm
    }
}

impl Eq for PHash {}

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
        PHash::from_png_with(png, PhashAlgorithm::Ahash)
    }

    /// The `algorithm` hash of a PNG.
    pub fn from_png_with(png: &[u8], algorithm: PhashAlgorithm) -> Result<PHash, PhashError> {
        let grids = grey_grids(png, algorithm == PhashAlgorithm::Ahash)?;
        let blank = is_blank(&grids.dct);
        let bits = match algorithm {
            PhashAlgorithm::Ahash => {
                let pixels = &grids.small;
                debug_assert_eq!(pixels.len(), SIDE * SIDE);
                // `p > sum / 64` with Python's true division is `p * 64 > sum`
                let sum: u32 = pixels.iter().map(|&p| u32::from(p)).sum();
                pixels.iter().fold(0, |hash, &p| {
                    (hash << 1) | u64::from(u32::from(p) * 64 > sum)
                })
            }
            PhashAlgorithm::Dct => dct_bits(&grids.dct),
        };
        Ok(PHash {
            bits,
            algorithm,
            blank,
        })
    }

    /// The algorithm this hash was computed with.
    pub fn algorithm(&self) -> PhashAlgorithm {
        self.algorithm
    }

    /// Whether the image was blank: its 32x32 LANCZOS greyscale version
    /// has a population standard deviation below 3 (a blank or
    /// near-blank page, such as a white page or one still loading). A
    /// blank reference matches every blank candidate.
    pub fn is_blank(&self) -> bool {
        self.blank
    }

    /// Upstream's `phash_init - phash` (`__sub__`, L417-422): the
    /// similarity of `candidate` to this (reference) hash, 0-100. It
    /// compares the bits whatever the algorithms and blankness; see
    /// [`score_checked`](Self::score_checked).
    pub fn score(&self, candidate: &PHash) -> u8 {
        // upstream's literal 2.718281828459045 is this same f64
        use std::f64::consts::E;
        let ham = (self.bits ^ candidate.bits).count_ones();
        // int((1 + e**((bc - ham) / bc) - e) * 100), left to right
        let sub = ((1.0 + E.powf(f64::from(64 - ham) / 64.0) - E) * 100.0) as i64;
        sub.clamp(0, 100) as u8
    }

    /// [`score`](Self::score), or `None` when it means nothing: the two
    /// hashes use different algorithms, or they are DCT hashes and either
    /// image is blank (its bits are floating-point noise). Upstream's
    /// hash always scores.
    pub fn score_checked(&self, candidate: &PHash) -> Option<u8> {
        if self.algorithm != candidate.algorithm
            || (self.algorithm == PhashAlgorithm::Dct && (self.blank || candidate.blank))
        {
            return None;
        }
        Some(self.score(candidate))
    }
}

impl fmt::LowerHex for PHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::LowerHex::fmt(&self.bits, f)
    }
}

impl fmt::Display for PHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:x}", self.bits)
    }
}

/// An upstream (aHash) `PHash` with these bits, not blank (for the tests).
#[doc(hidden)]
pub fn phash_from_bits(bits: u64) -> PHash {
    PHash {
        bits,
        algorithm: PhashAlgorithm::Ahash,
        blank: false,
    }
}

/// The greyscale images a hash is computed from.
struct Grids {
    /// 8x8 (upstream's aHash), when asked for; else empty.
    small: Vec<u8>,
    /// 32x32 (the DCT hash and the blank check).
    dct: Vec<u8>,
}

/// The PNG decoded, converted to `L` and resized with LANCZOS to 32x32
/// and (with `small`) to 8x8, each from the full image as Pillow would.
fn grey_grids(png: &[u8], small: bool) -> Result<Grids, PhashError> {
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
    // 8x8 first (when asked for), then 32x32
    let mut passes: Vec<Resize> = small
        .then_some(SIDE)
        .into_iter()
        .chain([DCT_SIDE])
        .map(|side| Resize::new(width, height, side))
        .collect();

    // horizontal passes, one source row at a time
    let mut line = vec![0u8; width];
    for y in 0..height {
        gray_row(&image, gray16, y, &mut line)?;
        for pass in &mut passes {
            pass.push_row(&line);
        }
    }
    drop(image);

    let mut grids: Vec<Vec<u8>> = passes.into_iter().map(Resize::finish).collect();
    let dct = grids.pop().unwrap_or_default();
    let small = grids.pop().unwrap_or_default();
    Ok(Grids { small, dct })
}

/// One LANCZOS resize of a `width`x`height` image to `side`x`side`.
struct Resize {
    side: usize,
    columns: Option<Vec<Coefficients>>,
    rows: Option<Vec<Coefficients>>,
    /// The horizontal pass: `height` rows of `side` pixels.
    horizontal: Vec<u8>,
}

impl Resize {
    fn new(width: usize, height: usize, side: usize) -> Resize {
        Resize {
            side,
            columns: (width != side).then(|| coefficients(width, side)),
            rows: (height != side).then(|| coefficients(height, side)),
            horizontal: Vec::with_capacity(height * side),
        }
    }

    /// The horizontal pass of one source row.
    fn push_row(&mut self, line: &[u8]) {
        match &self.columns {
            Some(columns) => self
                .horizontal
                .extend(columns.iter().map(|k| k.apply(|x| line[x]))),
            // already `side` wide
            None => self.horizontal.extend_from_slice(line),
        }
    }

    /// The vertical pass: `side`x`side` pixels, row-major.
    fn finish(self) -> Vec<u8> {
        let side = self.side;
        let pixels: Vec<u8> = match &self.rows {
            Some(rows) => {
                let horizontal = &self.horizontal;
                rows.iter()
                    .flat_map(|k| (0..side).map(move |x| k.apply(|y| horizontal[y * side + x])))
                    .collect()
            }
            None => self.horizontal,
        };
        debug_assert_eq!(pixels.len(), side * side);
        pixels
    }
}

/// Population variance below 9 (standard deviation below 3), in integers:
/// `n * sum(p^2) - sum(p)^2 < 9 * n^2`.
fn is_blank(pixels: &[u8]) -> bool {
    let n = pixels.len() as u64;
    let sum: u64 = pixels.iter().map(|&p| u64::from(p)).sum();
    let squares: u64 = pixels.iter().map(|&p| u64::from(p) * u64::from(p)).sum();
    n * squares - sum * sum < BLANK_VARIANCE * n * n
}

/// imagehash's `phash` bits from its 32x32 greyscale image: scipy's
/// unnormalised DCT-II (`2 * sum(x[n] * cos(pi * k * (2n + 1) / 2N))`)
/// down the columns, then along the rows, keeping only the 8 lowest
/// frequencies of each; a bit for each of the 64 coefficients (row-major)
/// above their median (the mean of the middle two).
fn dct_bits(pixels: &[u8]) -> u64 {
    use std::f64::consts::PI;
    const N: usize = DCT_SIDE;
    debug_assert_eq!(pixels.len(), N * N);
    let mut cos = [[0.0f64; N]; SIDE];
    for (k, row) in cos.iter_mut().enumerate() {
        for (n, c) in row.iter_mut().enumerate() {
            *c = (PI * k as f64 * (2 * n + 1) as f64 / (2 * N) as f64).cos();
        }
    }
    // axis 0: low[k][c] for each column c
    let mut columns = [[0.0f64; N]; SIDE];
    for (k, out) in columns.iter_mut().enumerate() {
        for (c, o) in out.iter_mut().enumerate() {
            let sum: f64 = (0..N)
                .map(|r| f64::from(pixels[r * N + c]) * cos[k][r])
                .sum();
            *o = 2.0 * sum;
        }
    }
    // axis 1
    let mut coefficients = [0.0f64; SIDE * SIDE];
    for k in 0..SIDE {
        for l in 0..SIDE {
            let sum: f64 = (0..N).map(|c| columns[k][c] * cos[l][c]).sum();
            coefficients[k * SIDE + l] = 2.0 * sum;
        }
    }
    let mut sorted = coefficients;
    sorted.sort_by(f64::total_cmp);
    let median = (sorted[31] + sorted[32]) / 2.0;
    coefficients
        .iter()
        .fold(0, |hash, &v| (hash << 1) | u64::from(v > median))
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
/// `in_size` pixels (the whole box) to `out_size`.
fn coefficients(in_size: usize, out_size: usize) -> Vec<Coefficients> {
    let scale = in_size as f64 / out_size as f64;
    let filterscale = scale.max(1.0);
    let support = 3.0 * filterscale;
    let ss = 1.0 / filterscale;
    (0..out_size)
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
