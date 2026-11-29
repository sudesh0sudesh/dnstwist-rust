//! GeoIP country lookups: upstream's `geoip` class (L78-103) over geoip2's
//! `Reader.country(ip).country.name`, on a memory-mapped MaxMind DB.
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
use std::fs::File;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::AsRawFd;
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
fn geoip_path_from(var: Option<OsString>, exe: Option<PathBuf>) -> PathBuf {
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
    reader: Reader<Mapped>,
}

impl GeoIp {
    /// Opens and memory-maps `path`, failing as `geoip2.database.Reader`
    /// does on a missing or malformed file.
    pub(crate) fn open(path: &Path) -> Result<GeoIp, ScanError> {
        let fail = |e: &dyn std::fmt::Display| {
            ScanError::GeoipDatabase(format!("{}: {e}", path.display()))
        };
        let file = File::open(path).map_err(|e| fail(&e))?;
        let mapped = Mapped::new(&file).map_err(|e| fail(&e))?;
        let reader = Reader::from_source(mapped).map_err(|e| fail(&e))?;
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

/// A read-only private memory mapping of a whole file.
struct Mapped {
    ptr: *mut libc::c_void,
    len: usize,
}

// SAFETY: the mapping is read-only and owned; nothing mutates it.
unsafe impl Send for Mapped {}
// SAFETY: as above; shared reads of immutable memory are fine.
unsafe impl Sync for Mapped {}

impl Mapped {
    fn new(file: &File) -> io::Result<Mapped> {
        let len = usize::try_from(file.metadata()?.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "file too large"))?;
        if len == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "empty file"));
        }
        // SAFETY: a fresh read-only private mapping of `len` bytes of an
        // open file; the result is checked against MAP_FAILED. As with
        // memmap2 (maxminddb's `open_mmap`), the file must not be
        // truncated while mapped.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Mapped { ptr, len })
    }
}

impl AsRef<[u8]> for Mapped {
    fn as_ref(&self) -> &[u8] {
        // SAFETY: `ptr` maps `len` readable bytes for the life of `self`.
        unsafe { std::slice::from_raw_parts(self.ptr.cast::<u8>(), self.len) }
    }
}

impl Drop for Mapped {
    fn drop(&mut self) {
        // SAFETY: unmaps exactly the mapping made in `new`.
        unsafe {
            libc::munmap(self.ptr, self.len);
        }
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
