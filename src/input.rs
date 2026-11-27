use crate::Result;
use rustix::fs::OFlags;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub(crate) fn bounded(reader: impl Read, limit: usize, label: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| format!("could not read {label}"))?;
    if bytes.len() > limit {
        return Err(format!("{label} exceeds the {limit}-byte limit").into());
    }
    Ok(bytes)
}

pub(crate) fn regular_file(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .map_err(|_| "could not open input file")?;
    if !file.metadata()?.is_file() {
        return Err("input must be a regular file".into());
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn overflow_check_stops_reading_at_limit_plus_one() {
        let mut input = Cursor::new(vec![b'x'; 100]);
        assert!(bounded(&mut input, 8, "fixture").is_err());
        assert_eq!(input.position(), 9);
    }
}
