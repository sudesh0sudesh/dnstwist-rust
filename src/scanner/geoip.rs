//! GeoIP country lookups: upstream's `geoip` class (L78-103) over geoip2's
//! `Reader.country(ip).country.name`, on a MaxMind DB read into memory
//! once per run (ruling R12: no memory map, so a database file changed
//! on disk during the run cannot fault the process).
//!
//! geoip2 refuses `country()` on a database whose type does not contain
//! `Country` (a City database raises `TypeError`), raises
//! `AddressNotFoundError` for an address the database lacks, and returns
//! `None` for a record without an English country name. [`GeoIp::lookup`]
//! keeps those three outcomes apart, because upstream passes only the
//! exceptions to `_debug` and skips a missing name silently.
//!
//! The legacy `GeoIP` C library fallback is not ported (deviation 3).

use super::ScanError;
use maxminddb::{Reader, path};
use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

/// The GeoIP database the CLI uses: `$GEOLITE2_MMDB`, else
/// `GeoLite2-Country.mmdb` next to the executable (upstream uses
/// `dirname(__file__)`).
pub fn default_geoip_path() -> PathBuf {
    geoip_path_from(
        std::env::var_os("GEOLITE2_MMDB"),
        std::env::current_exe().ok(),
    )
}

/// [`default_geoip_path`] over a given variable and executable.
pub(crate) fn geoip_path_from(var: Option<OsString>, exe: Option<PathBuf>) -> PathBuf {
    if let Some(path) = var {
        return PathBuf::from(path);
    }
    let dir = exe
        .as_deref()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or_default();
    dir.join("GeoLite2-Country.mmdb")
}

/// An open GeoIP database.
pub(crate) struct GeoIp {
    reader: Reader<Vec<u8>>,
}

impl GeoIp {
    /// Reads `path` into memory, failing as `geoip2.database.Reader` does
    /// on a missing or malformed file.
    pub(crate) fn open(path: &Path) -> Result<GeoIp, ScanError> {
        let reader = Reader::open_readfile(path)
            .map_err(|e| ScanError::GeoipDatabase(format!("{}: {e}", path.display())))?;
        Ok(GeoIp { reader })
    }

    /// `country(ip).country.name`: `Ok(Some(name))`, `Ok(None)` when the
    /// record has no English country name, `Err(message)` where geoip2
    /// raises (with geoip2's message).
    pub(crate) fn lookup(&self, ip: Ipv4Addr) -> Result<Option<String>, String> {
        let db_type = &self.reader.metadata.database_type;
        if !db_type.contains("Country") {
            return Err(format!(
                "The country method cannot be used with the {db_type} database"
            ));
        }
        let result = self
            .reader
            .lookup(IpAddr::V4(ip))
            .map_err(|e| e.to_string())?;
        if !result.has_data() {
            return Err(format!("The address {ip} is not in the database."));
        }
        result
            .decode_path::<String>(&path!["country", "names", "en"])
            .map_err(|e| e.to_string())
    }

    /// The country for `ip` as upstream stores it (`.split(',')[0]`), or
    /// `None` for no name or a failed lookup.
    #[allow(dead_code)] // the scan pipeline uses `lookup`
    pub(crate) fn country(&self, ip: Ipv4Addr) -> Option<String> {
        let name = self.lookup(ip).ok().flatten()?;
        let first = name.split(',').next().unwrap_or_default();
        (!name.is_empty()).then(|| first.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data")
            .join(name)
    }

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn country_database_tri_state() {
        let geo = GeoIp::open(&db("GeoIP2-Country-Test.mmdb")).unwrap();
        assert_eq!(
            geo.lookup(ip("81.2.69.142")),
            Ok(Some("United Kingdom".into()))
        );
        // A record without `country` (only `registered_country`).
        assert_eq!(geo.lookup(ip("5.83.124.9")), Ok(None));
        assert_eq!(
            geo.lookup(ip("192.0.2.77")),
            Err("The address 192.0.2.77 is not in the database.".into())
        );
        assert_eq!(geo.country(ip("89.160.20.115")).as_deref(), Some("Sweden"));
        assert_eq!(geo.country(ip("192.0.2.77")), None);
    }

    #[test]
    fn city_database_has_no_country() {
        let geo = GeoIp::open(&db("GeoIP2-City-Test.mmdb")).unwrap();
        assert_eq!(
            geo.lookup(ip("81.2.69.142")),
            Err("The country method cannot be used with the GeoIP2-City database".into())
        );
        assert_eq!(geo.country(ip("81.2.69.142")), None);
    }

    #[test]
    fn bad_files_fail_to_open() {
        let empty =
            std::env::temp_dir().join(format!("dnstwist-empty-{}.mmdb", std::process::id()));
        std::fs::write(&empty, b"").unwrap();
        for path in [
            db("missing.mmdb"),
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"),
            empty.clone(),
        ] {
            assert!(
                matches!(GeoIp::open(&path), Err(ScanError::GeoipDatabase(_))),
                "{}",
                path.display()
            );
        }
        let _ = std::fs::remove_file(empty);
    }

    #[test]
    fn default_path() {
        assert_eq!(
            geoip_path_from(Some("/db/x.mmdb".into()), Some("/bin/dt".into())),
            PathBuf::from("/db/x.mmdb")
        );
        // Set but empty is used as given, like os.environ.get.
        assert_eq!(geoip_path_from(Some("".into()), None), PathBuf::from(""));
        assert_eq!(
            geoip_path_from(None, Some("/opt/dt/bin/dnstwist-rust".into())),
            PathBuf::from("/opt/dt/bin/GeoLite2-Country.mmdb")
        );
        assert_eq!(
            geoip_path_from(None, None),
            PathBuf::from("GeoLite2-Country.mmdb")
        );
    }
}
