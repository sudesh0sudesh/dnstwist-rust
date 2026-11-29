//! Golden tests for the pHash against upstream dnstwist's `pHash` class
//! (Pillow 13.0.0's `convert('L')` and LANCZOS resize to 8x8) and its
//! `__sub__` score. Written by `tools/reference/golden.py --phash-only`.

use dnstwist::testing::phash_from_bits;
use dnstwist::{PHash, PhashError};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/phash")
}

fn load(name: &str) -> Vec<Value> {
    let text = fs::read_to_string(dir().join(name)).unwrap();
    let rows: Vec<Value> = serde_json::from_str(&text).unwrap();
    assert!(!rows.is_empty(), "{name} is empty");
    rows
}

fn report(what: &str, total: usize, failures: Vec<String>) {
    assert!(
        failures.is_empty(),
        "{what}: {} of {total} cases differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn phash_matches_pillow() {
    let rows = load("phash.json");
    assert!(rows.len() >= 300, "only {} images", rows.len());
    let mut failures = Vec::new();
    for row in &rows {
        let file = row["file"].as_str().unwrap();
        let mode = row["mode"].as_str().unwrap();
        let hex = row["hex"].as_str().unwrap();
        let bits = u64::from_str_radix(row["bits"].as_str().unwrap(), 2).unwrap();
        let png = fs::read(dir().join("images").join(file)).unwrap();
        match PHash::from_png(&png) {
            Ok(hash) => {
                if hash != phash_from_bits(bits) || hash.to_string() != hex {
                    failures.push(format!(
                        "{file} ({mode}): got {hash} ({hash:?}), want {hex} ({bits:064b})"
                    ));
                }
                assert_eq!(format!("{hash:x}"), hash.to_string());
            }
            Err(e) => failures.push(format!("{file} ({mode}): error {e}")),
        }
    }
    report("phash", rows.len(), failures);
}

/// `distance` bits spread over the word (a fixed permutation of 0..64).
fn spread_mask(distance: u32) -> u64 {
    (0..distance).fold(0, |mask, i| mask | 1 << ((i * 37) % 64))
}

#[test]
fn sub_matches_upstream() {
    let rows = load("sub.json");
    assert_eq!(rows.len(), 65);
    let mut failures = Vec::new();
    for row in &rows {
        let distance = row["distance"].as_u64().unwrap() as u32;
        let want = row["sub"].as_u64().unwrap();
        let mask = spread_mask(distance);
        assert_eq!(mask.count_ones(), distance);
        for base in [0, u64::MAX, 0x0123_4567_89ab_cdef] {
            let a = phash_from_bits(base);
            let b = phash_from_bits(base ^ mask);
            for (x, y) in [(a, b), (b, a)] {
                let got = x.score(&y);
                if u64::from(got) != want {
                    failures.push(format!(
                        "distance {distance} ({x} - {y}): {got}, want {want}"
                    ));
                }
            }
        }
    }
    report("sub", rows.len() * 6, failures);
}

#[test]
fn display_is_unpadded_lower_hex() {
    assert_eq!(phash_from_bits(0).to_string(), "0");
    assert_eq!(phash_from_bits(0xab).to_string(), "ab");
    assert_eq!(
        format!("{:x}", phash_from_bits(u64::MAX)),
        "ffffffffffffffff"
    );
}

// ------------------------------------------------------------ crafted PNGs

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let crc = crc32(&out[start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// A zlib stream of stored (uncompressed) deflate blocks.
fn zlib_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    let blocks: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(65_535).collect()
    };
    for (i, block) in blocks.iter().enumerate() {
        out.push(u8::from(i + 1 == blocks.len()));
        let len = block.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(block);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in data {
        a = (a + u32::from(byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    out.extend_from_slice(&((b << 16) | a).to_be_bytes());
    out
}

/// A PNG with the given IHDR and `raw` (filtered scanlines) as its IDAT.
fn png(width: u32, height: u32, depth: u8, color_type: u8, raw: &[u8]) -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[depth, color_type, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &zlib_stored(raw));
    chunk(&mut out, b"IEND", &[]);
    out
}

/// An 8-bit gray PNG, every pixel `value`.
fn flat_gray(width: u32, height: u32, value: u8) -> Vec<u8> {
    let row: Vec<u8> = std::iter::once(0)
        .chain(std::iter::repeat_n(value, width as usize))
        .collect();
    png(width, height, 8, 0, &row.repeat(height as usize))
}

#[test]
fn crafted_png_helper_is_valid() {
    assert_eq!(
        PHash::from_png(&flat_gray(9, 9, 200)).unwrap(),
        phash_from_bits(0)
    );
}

#[test]
fn rejects_non_png_and_truncated_png() {
    let good = fs::read(dir().join("images/64x64_RGB_page.png")).unwrap();
    assert!(PHash::from_png(&good).is_ok());
    let mut bad: Vec<(String, Vec<u8>)> = vec![
        ("empty".into(), Vec::new()),
        ("html".into(), b"<!doctype html><html></html>".to_vec()),
        (
            "gif".into(),
            b"GIF89a\x01\x00\x01\x00\x00\x00\x00;".to_vec(),
        ),
        ("jpeg".into(), b"\xff\xd8\xff\xe0\x00\x10JFIF\x00".to_vec()),
        ("signature only".into(), good[..8].to_vec()),
    ];
    // cut anywhere before the zlib checksum, IDAT CRC and IEND (the last
    // 20 bytes): the pixel data is incomplete
    for cut in (0..good.len() - 20).step_by(97) {
        bad.push((format!("cut at {cut}"), good[..cut].to_vec()));
    }
    let mut corrupt = good.clone();
    let idat = corrupt.windows(4).position(|w| w == b"IDAT").unwrap();
    for byte in &mut corrupt[idat + 10..idat + 40] {
        *byte ^= 0x5a;
    }
    bad.push(("corrupt IDAT".into(), corrupt));
    // an IHDR that claims more rows than the IDAT holds
    bad.push(("short IDAT".into(), png(16, 16, 8, 0, &[0; 17 * 4])));
    // zero width
    bad.push(("zero width".into(), png(0, 1, 8, 0, &[0])));
    for (name, data) in bad {
        let result = std::panic::catch_unwind(|| PHash::from_png(&data));
        match result {
            Ok(Err(e)) => assert!(!e.to_string().is_empty(), "{name}"),
            Ok(Ok(hash)) => panic!("{name}: accepted as {hash}"),
            Err(_) => panic!("{name}: panicked"),
        }
    }
}

#[test]
fn oversized_image_is_refused() {
    // only the IHDR's claim is large: refused before anything is allocated
    let started = Instant::now();
    for (width, height, depth, color_type) in [
        (100_000, 100_000, 8, 2),
        (8193, 1, 8, 0),
        (1, 8193, 8, 0),
        (u32::MAX >> 1, u32::MAX >> 1, 16, 6),
        // within 8192x8192, but 512 MiB as RGBA16: over the 256 MiB budget
        (8192, 8192, 16, 6),
    ] {
        let data = png(width, height, depth, color_type, &[0; 64]);
        match PHash::from_png(&data) {
            Err(PhashError::TooLarge) => {}
            other => panic!("{width}x{height}: {other:?}"),
        }
    }
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(!PhashError::TooLarge.to_string().is_empty());
    // the limits themselves are allowed
    assert_eq!(
        PHash::from_png(&flat_gray(8192, 1, 9)).unwrap(),
        phash_from_bits(0)
    );
    assert_eq!(
        PHash::from_png(&flat_gray(1, 8192, 9)).unwrap(),
        phash_from_bits(0)
    );
}
