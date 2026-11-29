//! `gzip.decompress` (CPython 3.12.16), as `UrlOpener` applies it to a
//! body that starts with `\x1f\x8b\x08` (L293-294): every member in turn,
//! NUL padding between members skipped, with Python's error texts. The
//! inflating is zlib's (flate2 on zlib-rs), so corrupt data fails as
//! `zlib.error` does: `Error -3 while decompressing data: <zlib's message>`.
//!
//! One difference (deviation 22): the output is capped; past the cap the
//! result is `TooLarge`, even where Python would go on to fail.

use super::super::CancelToken;
use super::client::FetchError;
use crate::py::py_bytes_repr;
use flate2::{Crc, Decompress, FlushDecompress, Status};

const FHCRC: u8 = 2;
const FEXTRA: u8 = 4;
const FNAME: u8 = 8;
const FCOMMENT: u8 = 16;

/// `EOFError`'s text in `_read_exact` and `decompress`.
const ENDED: &str = "Compressed file ended before the end-of-stream marker was reached";

/// How much output one inflate call may produce.
const CHUNK: usize = 64 * 1024;

fn raw(text: impl Into<String>) -> FetchError {
    FetchError::Decode(text.into())
}

/// `gzip.decompress(data)`, with at most `cap` bytes of output; cancel is
/// checked between members.
pub(crate) fn decompress(
    data: &[u8],
    cap: usize,
    cancel: &CancelToken,
) -> Result<Vec<u8>, FetchError> {
    let mut out = Vec::new();
    let mut data = data;
    let mut stream = Decompress::new(false);
    let mut buf = vec![0u8; CHUNK];
    loop {
        if cancel.is_cancelled() {
            return Err(FetchError::Cancelled);
        }
        let Some(start) = read_header(data)? else {
            return Ok(out);
        };
        let member_start = out.len();
        // a fresh `decompressobj` per member
        stream.reset(false);
        let consumed = inflate(&mut stream, &mut buf, &data[start..], &mut out, cap)?;
        let unused = &data[start + consumed..];
        let Some((trailer, rest)) = unused.split_first_chunk::<8>() else {
            return Err(raw(ENDED));
        };
        let crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
        let size = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
        let mut actual = Crc::new();
        actual.update(&out[member_start..]);
        if crc != actual.sum() {
            return Err(raw("CRC check failed"));
        }
        // `len(decompressed) & 0xffffffff`
        if size != (out.len() - member_start) as u32 {
            return Err(raw("Incorrect length of data produced"));
        }
        let skip = rest.iter().take_while(|&&b| b == 0).count();
        data = &rest[skip..];
    }
}

/// `_read_gzip_header`: `None` at the end of the data, else the offset of
/// the deflate stream.
fn read_header(data: &[u8]) -> Result<Option<usize>, FetchError> {
    if data.is_empty() {
        return Ok(None);
    }
    let magic = &data[..data.len().min(2)];
    if magic != b"\x1f\x8b" {
        return Err(raw(format!(
            "Not a gzipped file ({})",
            py_bytes_repr(magic)
        )));
    }
    // `_read_exact(fp, n)`
    let exact = |pos: usize, n: usize| -> Result<usize, FetchError> {
        if data.len() - pos < n {
            Err(raw(ENDED))
        } else {
            Ok(pos + n)
        }
    };
    let pos = exact(2, 8)?;
    let (method, flag) = (data[2], data[3]);
    if method != 8 {
        return Err(raw("Unknown compression method"));
    }
    let mut pos = pos;
    if flag & FEXTRA != 0 {
        let at = exact(pos, 2)?;
        let extra_len = usize::from(u16::from_le_bytes([data[pos], data[pos + 1]]));
        pos = exact(at, extra_len)?;
    }
    // a NUL-terminated string, or the rest of the data
    let skip_string = |pos: usize| match data[pos..].iter().position(|&b| b == 0) {
        Some(nul) => pos + nul + 1,
        None => data.len(),
    };
    if flag & FNAME != 0 {
        pos = skip_string(pos);
    }
    if flag & FCOMMENT != 0 {
        pos = skip_string(pos);
    }
    if flag & FHCRC != 0 {
        pos = exact(pos, 2)?;
    }
    Ok(Some(pos))
}

/// `zlib.decompressobj(wbits=-15).decompress(input)` appended to `out`:
/// the input bytes the stream used, once it ended. A stream that does not
/// end is `EOFError`; corrupt data is `zlib.error`; output past `cap` is
/// `TooLarge`.
fn inflate(
    stream: &mut Decompress,
    buf: &mut [u8],
    input: &[u8],
    out: &mut Vec<u8>,
    cap: usize,
) -> Result<usize, FetchError> {
    loop {
        let used = stream.total_in() as usize;
        let before = stream.total_out();
        let status = stream
            .decompress(&input[used..], buf, FlushDecompress::None)
            .map_err(|e| {
                raw(format!(
                    "Error -3 while decompressing data: {}",
                    e.message().unwrap_or("invalid input data")
                ))
            })?;
        let produced = (stream.total_out() - before) as usize;
        if out.len() + produced > cap {
            return Err(FetchError::TooLarge);
        }
        out.extend_from_slice(&buf[..produced]);
        match status {
            Status::StreamEnd => return Ok(stream.total_in() as usize),
            // no progress: the input ran out before the end of the stream
            _ if produced == 0 && stream.total_in() as usize == used => return Err(raw(ENDED)),
            _ => {}
        }
    }
}
