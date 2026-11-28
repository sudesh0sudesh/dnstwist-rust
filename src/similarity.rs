mod ssdeep;

use crate::{Result, input};
use clap::ValueEnum;
use image::{DynamicImage, ImageFormat, ImageReader, Limits};
use regex::bytes::{Captures, Regex};
use serde::Serialize;
use std::io::Cursor;
use std::path::Path;
use std::sync::LazyLock;
use tlsh::FuzzyHashType as _;

pub(crate) const HTML_LIMIT: usize = 4 * 1024 * 1024;
pub(crate) const PNG_LIMIT: usize = 16 * 1024 * 1024;
const HASH_SIDE: usize = 8;

#[derive(Clone, Copy, Debug, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum SimilarityAlgorithm {
    Ssdeep,
    Tlsh,
    Phash,
}

#[derive(Debug, Serialize)]
pub struct Similarity {
    pub algorithm: SimilarityAlgorithm,
    pub score: Option<u32>,
}

/// Compare two local HTML snapshots or PNG screenshots using the selected algorithm.
pub fn compare_files(
    algorithm: SimilarityAlgorithm,
    reference: &Path,
    candidate: &Path,
) -> Result<Similarity> {
    let limit = match algorithm {
        SimilarityAlgorithm::Phash => PNG_LIMIT,
        _ => HTML_LIMIT,
    };
    let reference = input::bounded(input::regular_file(reference)?, limit, "reference snapshot")?;
    let candidate = input::bounded(input::regular_file(candidate)?, limit, "candidate snapshot")?;
    compare_bytes(algorithm, &reference, &candidate)
}

pub(crate) fn compare_bytes(
    algorithm: SimilarityAlgorithm,
    reference: &[u8],
    candidate: &[u8],
) -> Result<Similarity> {
    let score = match algorithm {
        SimilarityAlgorithm::Ssdeep => {
            ssdeep::compare(&normalize(reference), &normalize(candidate))
        }
        SimilarityAlgorithm::Tlsh => {
            let first = tlsh::hash_buf(&normalize(reference)).ok();
            let second = tlsh::hash_buf(&normalize(candidate)).ok();
            first
                .zip(second)
                .map(|(first, second)| (300 - first.compare(&second).min(300)) / 3)
        }
        SimilarityAlgorithm::Phash => {
            let distance = (visual_hash(reference)? ^ visual_hash(candidate)?).count_ones();
            let fraction = f64::from(64 - distance) / 64.0;
            Some(((1.0 + fraction.exp() - std::f64::consts::E) * 100.0).max(0.0) as u32)
        }
    };
    Ok(Similarity { algorithm, score })
}

fn normalize(bytes: &[u8]) -> Vec<u8> {
    static ATTRIBUTES: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i-u)(action|src|href)=".+""#).unwrap());
    static URL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i-u)url.+").unwrap());

    let whitespace = |byte: &u8| matches!(byte, 0x09..=0x0d | b' ');
    let compact = bytes
        .split(whitespace)
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(&b' ');
    let attributes = ATTRIBUTES.replace_all(&compact, |captures: &Captures<'_>| {
        let mut value = captures[1].to_vec();
        value.extend_from_slice(b"=\"\"");
        value
    });
    URL.replace_all(&attributes, b"url()".as_slice())
        .into_owned()
}

fn visual_hash(bytes: &[u8]) -> Result<u64> {
    let mut reader = ImageReader::with_format(Cursor::new(bytes), ImageFormat::Png);
    let mut limits = Limits::default();
    limits.max_image_width = Some(8192);
    limits.max_image_height = Some(8192);
    limits.max_alloc = Some(64 * 1024 * 1024);
    reader.limits(limits);
    let image = reader
        .decode()
        .map_err(|_| "invalid or oversized PNG snapshot")?;
    let width = image.width() as usize;
    let height = image.height() as usize;
    // PNG IHDR color type 0 remains Pillow I;16, even with a tRNS chunk.
    let grayscale = grayscale(image, bytes.get(24..26) == Some(&[16, 0]));
    let columns = lanczos_weights(width);
    let rows = lanczos_weights(height);
    let mut horizontal = Vec::with_capacity(height);
    for row in grayscale.chunks_exact(width) {
        horizontal.push(
            columns
                .each_ref()
                .map(|weights| sample(weights, |x| row[x])),
        );
    }
    let pixels = rows.each_ref().map(|weights| {
        std::array::from_fn::<_, HASH_SIDE, _>(|x| sample(weights, |y| horizontal[y][x]))
    });
    let sum: u32 = pixels.iter().flatten().map(|&pixel| u32::from(pixel)).sum();
    Ok(pixels.into_iter().flatten().fold(0, |hash, pixel| {
        (hash << 1) | u64::from(u32::from(pixel) * 64 > sum)
    }))
}

fn grayscale(image: DynamicImage, grayscale_16: bool) -> Vec<u8> {
    fn rgb(r: u8, g: u8, b: u8) -> u8 {
        ((19_595 * u32::from(r) + 38_470 * u32::from(g) + 7_471 * u32::from(b) + 32_768) >> 16)
            as u8
    }
    match image {
        DynamicImage::ImageLuma8(gray) => gray.into_raw(),
        DynamicImage::ImageLumaA8(gray) => gray.pixels().map(|pixel| pixel[0]).collect(),
        DynamicImage::ImageLuma16(gray) => {
            gray.pixels().map(|pixel| pixel[0].min(255) as u8).collect()
        }
        DynamicImage::ImageLumaA16(gray) if grayscale_16 => {
            gray.pixels().map(|pixel| pixel[0].min(255) as u8).collect()
        }
        DynamicImage::ImageLumaA16(gray) => {
            gray.pixels().map(|pixel| (pixel[0] >> 8) as u8).collect()
        }
        DynamicImage::ImageRgb16(color) => color
            .pixels()
            .map(|p| rgb((p[0] >> 8) as u8, (p[1] >> 8) as u8, (p[2] >> 8) as u8))
            .collect(),
        DynamicImage::ImageRgba16(color) => color
            .pixels()
            .map(|p| rgb((p[0] >> 8) as u8, (p[1] >> 8) as u8, (p[2] >> 8) as u8))
            .collect(),
        color => color
            .into_rgb8()
            .pixels()
            .map(|p| rgb(p[0], p[1], p[2]))
            .collect(),
    }
}

const WEIGHT_BITS: u32 = 22;

fn lanczos_weights(input: usize) -> [Vec<(usize, i64)>; HASH_SIDE] {
    fn sinc(x: f64) -> f64 {
        if x == 0.0 {
            return 1.0;
        }
        let angle = x * std::f64::consts::PI;
        angle.sin() / angle
    }

    let scale = input as f64 / HASH_SIDE as f64;
    let filter_scale = scale.max(1.0);
    let radius = 3.0 * filter_scale;
    std::array::from_fn(|output| {
        let center = (output as f64 + 0.5) * scale;
        let start = (center - radius + 0.5) as usize;
        let end = ((center + radius + 0.5) as usize).min(input);
        let weights: Vec<_> = (start..end)
            .map(|index| {
                let x = (index as f64 - center + 0.5) * filter_scale.recip();
                let weight = if (-3.0..3.0).contains(&x) {
                    sinc(x) * sinc(x / 3.0)
                } else {
                    0.0
                };
                (index, weight)
            })
            .collect();
        let sum: f64 = weights.iter().map(|(_, weight)| weight).sum();
        weights
            .into_iter()
            .map(|(index, weight)| {
                (
                    index,
                    (weight / sum * f64::from(1 << WEIGHT_BITS)).round() as i64,
                )
            })
            .collect()
    })
}

fn sample(weights: &[(usize, i64)], pixel: impl Fn(usize) -> u8) -> u8 {
    let weighted: i64 = weights
        .iter()
        .map(|&(index, weight)| i64::from(pixel(index)) * weight)
        .sum();
    ((weighted + (1 << (WEIGHT_BITS - 1))) >> WEIGHT_BITS).clamp(0, 255) as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalization_matches_python_byte_and_greedy_regex_rules() {
        assert_eq!(
            normalize(b" A\x0b\tHREF=\"a\" src=\"b\" Z Url(inside) \xff \r\n"),
            b"A HREF=\"\" Z url()"
        );
        assert_eq!(normalize(b"href=\"\xff\""), b"href=\"\"");
    }

    #[test]
    fn sixteen_bit_grayscale_transparency_preserves_pillow_luma() {
        let png = include_bytes!("../tests/fixtures/screenshot-gray16-transparent.png");
        assert_eq!(visual_hash(png).unwrap(), 0);
    }
}
