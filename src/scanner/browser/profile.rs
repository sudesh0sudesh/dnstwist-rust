//! A browser's directories ([`ChromeDirs`]): its profile, filled by
//! [`prepare_profile`], and Chrome's temporary directory.

use nix::unistd::Uid;
use serde_json::json;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

/// The profile directory's name prefix.
const PROFILE_PREFIX: &str = "dnstwist-chrome-";
/// The download directory, in the profile (see `prepare_profile`).
const PROFILE_DOWNLOADS: &str = "Downloads";
/// Chrome's temporary directory, in the profile (see `prepare_profile`).
const PROFILE_TMP: &str = "tmp";
/// Where Chrome's temporary directory goes when the profile's is too long
/// (see [`ChromeDirs`]).
const SHORT_TMP_BASE: &str = "/tmp";

/// The directories of one browser, removed together once it is dead.
///
/// Chrome's temporary directory is the profile's `tmp` (see
/// `prepare_profile`), unless its singleton socket would not fit there
/// (`singleton_socket_fits`: Linux with a long `TMPDIR`). Then it is
/// `short_tmp`, a directory of its own in `/tmp` with a random name and
/// mode 0700, as the profile is ([`make_private_dir`]). Where that cannot
/// be made safely, Chrome keeps the system temporary directory and leaves
/// its singleton directory there.
pub(super) struct ChromeDirs {
    pub(super) profile: PathBuf,
    short_tmp: Option<PathBuf>,
    /// What Chrome gets as its temporary directory; `None`: the system's.
    pub(super) tmp: Option<PathBuf>,
}

impl ChromeDirs {
    pub(super) fn create() -> io::Result<ChromeDirs> {
        ChromeDirs::create_with(singleton_socket_fits, Path::new(SHORT_TMP_BASE))
    }

    /// [`create`](Self::create) with its test for a temporary directory
    /// that is short enough and the base of `short_tmp`.
    fn create_with(fits: impl Fn(&Path) -> bool, short_base: &Path) -> io::Result<ChromeDirs> {
        let profile = make_profile()?;
        let tmp = profile.join(PROFILE_TMP);
        if fits(&tmp) {
            return Ok(ChromeDirs {
                profile,
                short_tmp: None,
                tmp: Some(tmp),
            });
        }
        let short_tmp = make_short_tmp(short_base);
        Ok(ChromeDirs {
            profile,
            tmp: short_tmp.clone(),
            short_tmp,
        })
    }

    /// Removes them; Chrome's group must be dead (or never started).
    pub(super) fn remove(&self) {
        remove_dir(&self.profile);
        if let Some(dir) = &self.short_tmp {
            remove_dir(dir);
        }
    }
}

/// Removes a browser's directory once its group is dead, retrying briefly
/// (5 x 20 ms) while the file system still reports it busy or not empty.
fn remove_dir(dir: &Path) {
    for attempt in 0..5 {
        match std::fs::remove_dir_all(dir) {
            Err(e)
                if attempt < 4
                    && matches!(
                        e.kind(),
                        io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::ResourceBusy
                    ) =>
            {
                thread::sleep(Duration::from_millis(20));
            }
            _ => return,
        }
    }
}

/// A fresh profile directory: mode 0700, a random name, under the
/// temporary directory.
fn make_profile() -> io::Result<PathBuf> {
    let base = std::env::temp_dir();
    // The preferences name a directory in the profile, and JSON (and
    // Chrome) take only UTF-8 paths.
    if base.to_str().is_none() {
        return Err(io::Error::other(format!(
            "the temporary directory {} is not valid UTF-8; set TMPDIR to a UTF-8 path",
            base.display()
        )));
    }
    let dir = make_private_dir(&base)?;
    if let Err(e) = prepare_profile(&dir) {
        remove_dir(&dir);
        return Err(e);
    }
    Ok(dir)
}

/// Makes `<base>/dnstwist-chrome-<16 random hex>` with mode 0700. `mkdir`
/// fails if the name exists in any form (a symlink included), so the
/// directory is always new and ours.
fn make_private_dir(base: &Path) -> io::Result<PathBuf> {
    let mut last = None;
    for _ in 0..8 {
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
        let name: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let dir = base.join(format!("{PROFILE_PREFIX}{name}"));
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("no unused directory name")))
}

/// A private directory in `base` for Chrome's temporary files, or `None`
/// when `base` is not [`safe_parent`], the directory cannot be made, or
/// its path is too long as well.
fn make_short_tmp(base: &Path) -> Option<PathBuf> {
    if !safe_parent(base) {
        return None;
    }
    let dir = make_private_dir(base).ok()?;
    if !socket_path_fits(&dir) {
        remove_dir(&dir);
        return None;
    }
    Some(dir)
}

/// Whether no other user (root aside) can rename or replace a directory
/// of ours in `base`: `base` is a directory of root's or ours, and either
/// only its owner can write to it or it is sticky, as `/tmp` is.
fn safe_parent(base: &Path) -> bool {
    std::fs::metadata(base).is_ok_and(|m| {
        m.is_dir()
            && (m.uid() == 0 || m.uid() == Uid::effective().as_raw())
            && (m.mode() & 0o022 == 0 || m.mode() & 0o1000 != 0)
    })
}

/// Whether Chrome's singleton socket fits a Unix socket path when its
/// temporary directory is `tmp`. Chrome binds
/// `<tmp>/org.chromium.Chromium.XXXXXX/SingletonSocket` (Google Chrome's
/// `com.google.Chrome.XXXXXX` is shorter), and on Linux a path longer than
/// `sun_path` (107 bytes and the NUL) makes Chrome exit at startup; Chrome
/// on macOS binds longer ones (measured: 126 bytes). When it does not fit,
/// Chrome gets a shorter one (see [`ChromeDirs`]).
fn singleton_socket_fits(tmp: &Path) -> bool {
    cfg!(target_os = "macos") || socket_path_fits(tmp)
}

/// [`singleton_socket_fits`] by Linux's limit, on any system.
fn socket_path_fits(tmp: &Path) -> bool {
    const SUFFIX: usize = "/org.chromium.Chromium.XXXXXX/SingletonSocket".len();
    tmp.as_os_str().len() + SUFFIX <= 107
}

/// Fills a new profile: `Downloads`, `tmp` and `Default/Preferences`.
///
/// **Downloads** stay in the profile (deviation 23). A candidate page can
/// start a download (an attachment, `net::ERR_ABORTED`); headless Chrome
/// 158 cancels it, but first writes the bytes received into a temporary
/// file (`.com.google.Chrome.XXXXXX`, `.org.chromium.Chromium.XXXXXX`) in
/// the download directory, which is the user's `~/Downloads` by default.
/// The profile's `download.default_directory` (which its off-the-record
/// context shares) moves that directory to `<profile>/Downloads`, removed
/// with the profile, and `download_restrictions` 3 blocks every download.
/// DevTools' `setDownloadBehavior` does not do: the browser-level command
/// reaches only the default context (the off-the-record context is unknown
/// to it by id), and with the page-level one (`deny`) Chrome still creates
/// the temporary file, then in `~/Downloads` whatever the preference says,
/// and may write bytes to it before the denial lands (measured with Chrome
/// 158 on macOS and Linux).
///
/// **`tmp`** is Chrome's temporary directory (`TMPDIR`, `TMP`, `TEMP` and,
/// read on macOS, `MAC_CHROMIUM_TMPDIR` in its environment): Chrome creates its process-singleton directory
/// (`com.google.Chrome.XXXXXX`, `org.chromium.Chromium.XXXXXX`) there,
/// which a killed Chrome leaves behind; in the profile it goes with it.
/// (Unless the socket path would be too long: see [`ChromeDirs`].)
fn prepare_profile(profile: &Path) -> io::Result<()> {
    let downloads = profile.join(PROFILE_DOWNLOADS);
    let default = profile.join("Default");
    for dir in [&downloads, &default, &profile.join(PROFILE_TMP)] {
        std::fs::DirBuilder::new().mode(0o700).create(dir)?;
    }
    let downloads = downloads
        .to_str()
        .ok_or_else(|| io::Error::other("the profile path is not valid UTF-8"))?;
    let prefs = json!({
        "download": {
            "default_directory": downloads,
            "prompt_for_download": false,
        },
        "download_restrictions": 3,
        "savefile": {"default_directory": downloads},
    });
    std::fs::write(default.join("Preferences"), prefs.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::browser::BrowserRegistry;
    use crate::scanner::browser::registry::Entry;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    #[test]
    fn singleton_socket_fits_sun_path() {
        let tmp = |n: usize| PathBuf::from(format!("/{}", "a".repeat(n - 1)));
        // `/tmp/dnstwist-chrome-<16 hex>/tmp`: 41 bytes.
        assert!(singleton_socket_fits(Path::new(
            "/tmp/dnstwist-chrome-0123456789abcdef/tmp"
        )));
        assert!(singleton_socket_fits(&tmp(62)));
        assert_eq!(singleton_socket_fits(&tmp(63)), cfg!(target_os = "macos"));
        assert!(socket_path_fits(&tmp(62)) && !socket_path_fits(&tmp(63)));
    }

    /// The directory Chrome gets on Linux when `TMPDIR` is long, made here
    /// on any system.
    #[test]
    fn short_tmp_is_private_random_and_short() {
        let base = Path::new(SHORT_TMP_BASE);
        assert!(safe_parent(base));
        let dirs = [(); 2].map(|()| make_short_tmp(base).expect("a directory"));
        assert_ne!(dirs[0], dirs[1]);
        for dir in &dirs {
            let meta = std::fs::symlink_metadata(dir).unwrap();
            assert!(meta.is_dir());
            assert_eq!(meta.mode() & 0o7777, 0o700);
            assert_eq!(meta.uid(), Uid::effective().as_raw());
            assert_eq!(dir.parent(), Some(base));
            let name = dir.file_name().unwrap().to_str().unwrap();
            let hex = name.strip_prefix(PROFILE_PREFIX).unwrap();
            assert!(hex.len() == 16 && hex.bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(socket_path_fits(dir), "{dir:?}");
            remove_dir(dir);
            assert!(!dir.exists());
        }
    }

    /// A parent where another user could replace the directory is not
    /// used, nor is one that is missing or not a directory.
    #[test]
    fn short_tmp_needs_a_safe_parent() {
        let dir = make_private_dir(&std::env::temp_dir()).unwrap();
        let base = dir.join("base");
        std::fs::create_dir(&base).unwrap();
        for (mode, safe) in [
            (0o700, true),
            (0o755, true),
            (0o1777, true),
            (0o777, false),
            (0o775, false),
            (0o757, false),
        ] {
            std::fs::set_permissions(&base, PermissionsExt::from_mode(mode)).unwrap();
            assert_eq!(safe_parent(&base), safe, "{mode:o}");
            if !safe {
                assert_eq!(make_short_tmp(&base), None, "{mode:o}");
            }
        }
        let file = dir.join("file");
        std::fs::write(&file, "").unwrap();
        assert_eq!(make_short_tmp(&file), None);
        assert_eq!(make_short_tmp(&dir.join("missing")), None);
        // Nothing was left in it.
        assert_eq!(std::fs::read_dir(&base).unwrap().count(), 0);
        // Without one, Chrome keeps the system temporary directory.
        let dirs = ChromeDirs::create_with(|_| false, &dir.join("missing")).unwrap();
        assert_eq!((&dirs.short_tmp, &dirs.tmp), (&None, &None));
        dirs.remove();
        assert!(!dirs.profile.exists());
        remove_dir(&dir);
    }

    /// The fallback: when the profile's `tmp` is too long and the base of
    /// `short_tmp` is an existing directory that another user could write
    /// to (short enough that a directory in it would fit), nothing is made
    /// in it and Chrome keeps the system temporary directory.
    #[test]
    fn unsafe_short_tmp_base_keeps_the_system_temp_dir() {
        let base = nix::unistd::mkdtemp("/tmp/dt-XXXXXX").unwrap();
        std::fs::set_permissions(&base, PermissionsExt::from_mode(0o777)).unwrap();
        assert!(!safe_parent(&base));
        // A directory of ours in it would be short enough.
        assert!(socket_path_fits(
            &base.join("dnstwist-chrome-0123456789abcdef")
        ));
        let dirs = ChromeDirs::create_with(|_| false, &base).unwrap();
        let made = std::fs::read_dir(&base).unwrap().count();
        let got = (dirs.short_tmp.clone(), dirs.tmp.clone());
        dirs.remove();
        remove_dir(&base);
        assert_eq!(got, (None, None));
        assert_eq!(made, 0);
        assert!(!dirs.profile.exists());
    }

    /// A browser that ends (`Drop`) and `kill_all` remove both directories,
    /// with what Chrome left in them.
    #[test]
    fn short_tmp_goes_with_the_browser() {
        for kill_all in [false, true] {
            let registry = BrowserRegistry::default();
            let dirs = ChromeDirs::create_with(|_| false, Path::new(SHORT_TMP_BASE)).unwrap();
            let short = dirs.short_tmp.clone().expect("a short directory");
            assert_eq!(dirs.tmp.as_ref(), Some(&short));
            let profile = dirs.profile.clone();
            let left = short.join("org.chromium.Chromium.AbCdEf");
            std::fs::create_dir(&left).unwrap();
            std::fs::write(left.join("SingletonSocket"), "").unwrap();
            let child = Command::new("sleep")
                .arg("60")
                .process_group(0)
                .spawn()
                .unwrap();
            registry.lock().live.insert(7, Entry { child, dirs });
            if kill_all {
                registry.kill_all();
            } else {
                registry.end(7).expect("still registered").remove();
            }
            assert_eq!(registry.live(), 0);
            assert!(!short.exists(), "{short:?}, kill_all {kill_all}");
            assert!(!profile.exists(), "{profile:?}, kill_all {kill_all}");
        }
    }
}
