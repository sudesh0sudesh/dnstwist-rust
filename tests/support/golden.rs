//! Reading the golden fixtures. A JSON fixture over 200 KiB is stored
//! gzip-compressed as `<name>.json.gz` (`tools/reference/golden.py` and
//! `gzip_cases.py` write it so); every other one is plain. Callers name the
//! plain path, and get the same text either way.

use flate2::read::GzDecoder;
use serde_json::Value;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

/// The size over which a JSON fixture is stored compressed.
pub const GZ_THRESHOLD: usize = 200 * 1024;

/// `tests/golden/<sub>`.
pub fn dir(sub: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(sub)
}

/// `path` with `.gz` appended.
pub fn gz_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".gz");
    PathBuf::from(name)
}

/// The fixture `path` as stored: `path`, or `path.gz` decompressed when
/// only that exists.
pub fn read_bytes(path: &Path) -> Vec<u8> {
    let gz = gz_path(path);
    if path.exists() || !gz.exists() {
        return fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    }
    let file = fs::File::open(&gz).unwrap_or_else(|e| panic!("{}: {e}", gz.display()));
    let mut out = Vec::new();
    GzDecoder::new(file)
        .read_to_end(&mut out)
        .unwrap_or_else(|e| panic!("{}: {e}", gz.display()));
    out
}

/// The fixture `path` as UTF-8 text (see [`read_bytes`]).
pub fn read(path: &Path) -> String {
    String::from_utf8(read_bytes(path)).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The fixture `path` parsed as JSON (see [`read_bytes`]).
pub fn json(path: &Path) -> Value {
    serde_json::from_str(&read(path)).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The JSON fixtures in `dir`, plain or compressed, by their plain paths,
/// sorted.
pub fn json_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter_map(|p| {
            let name = p.file_name()?.to_str()?;
            if name.ends_with(".json") {
                Some(p)
            } else {
                name.strip_suffix(".gz")
                    .filter(|n| n.ends_with(".json"))
                    .map(|n| p.with_file_name(n))
            }
        })
        .collect();
    files.sort();
    files
}
