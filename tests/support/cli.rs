//! The CLI fixtures (`tests/golden/cli`) and their placeholder files.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

/// Placeholder files, created as `tools/reference/golden.py` creates them.
pub struct Placeholders {
    dir: PathBuf,
    tokens: Vec<(&'static str, String)>,
}

impl Placeholders {
    pub fn new(tag: &str) -> Placeholders {
        let dir = std::env::temp_dir().join(format!("dnstwist-cli-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let files: [(&str, &str, Option<&[u8]>); 6] = [
            ("{EXISTING}", "existing", Some(b"")),
            ("{MISSING}", "missing", None),
            ("{INVALIDUTF8}", "invalid-utf8", Some(b"ab\xffcd\n")),
            ("{DICT}", "dict", Some(b"foo\nbar\n")),
            ("{TLDS}", "tlds", Some(b"net\norg\n")),
            ("{PSL}", "psl", Some(b"zz\nexample.zz\n")),
        ];
        let mut tokens = Vec::new();
        for (token, name, data) in files {
            let path = dir.join(name);
            if let Some(data) = data {
                fs::write(&path, data).unwrap();
            }
            tokens.push((token, path.to_str().unwrap().to_string()));
        }
        tokens.push((
            "{GEOIP_COUNTRY}",
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/data/GeoIP2-Country-Test.mmdb")
                .to_str()
                .unwrap()
                .to_string(),
        ));
        Placeholders { dir, tokens }
    }

    pub fn subst(&self, s: &str) -> String {
        let mut s = s.to_string();
        for (token, path) in &self.tokens {
            s = s.replace(token, path);
        }
        s
    }
}

impl Drop for Placeholders {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Every `tests/golden/cli` case, by file stem, sorted.
pub fn fixtures() -> Vec<(String, Value)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/cli");
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    files
        .into_iter()
        .map(|p| {
            let name = p.file_stem().unwrap().to_str().unwrap().to_string();
            let value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
            (name, value)
        })
        .collect()
}
