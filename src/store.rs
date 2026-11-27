use crate::{Result, input::bounded, name::Name, permissions::require_no_acl};
use rustix::{
    fs::{AtFlags, Mode, OFlags, open, openat, renameat, unlinkat},
    io::Errno,
    process::geteuid,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::Path;

const MAX_STATE_BYTES: usize = 256 * 1024;
const MAX_DOMAINS: usize = 256;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Period {
    pub(crate) issued_at: u64,
    pub(crate) expires_at: u64,
}

impl Period {
    pub(crate) fn new(now: u64, ttl: u64) -> Result<Self> {
        let expires_at = now.checked_add(ttl).ok_or("invalid validity period")?;
        Ok(Self {
            issued_at: now,
            expires_at,
        })
    }

    pub(crate) fn valid_at(&self, now: u64, ttl: u64) -> bool {
        self.issued_at <= now
            && now < self.expires_at
            && self.issued_at.checked_add(ttl) == Some(self.expires_at)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pending {
    pub(crate) token: String,
    pub(crate) period: Period,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    pub(crate) challenge: Option<Pending>,
    pub(crate) receipt: Option<Period>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct State {
    version: u8,
    pub(crate) entries: BTreeMap<String, Entry>,
}

impl State {
    fn empty() -> Self {
        Self {
            version: 1,
            entries: BTreeMap::new(),
        }
    }

    pub(crate) fn prune_expired(&mut self, now: u64) {
        self.entries.retain(|_, entry| {
            if entry
                .challenge
                .as_ref()
                .is_some_and(|pending| pending.period.expires_at <= now)
            {
                entry.challenge = None;
            }
            if entry
                .receipt
                .as_ref()
                .is_some_and(|receipt| receipt.expires_at <= now)
            {
                entry.receipt = None;
            }
            entry.challenge.is_some() || entry.receipt.is_some()
        });
    }
}

#[derive(Debug)]
pub(crate) struct Receipt {
    name: Name,
    period: Period,
}

impl Receipt {
    pub(crate) fn from_successful_verification(name: Name, period: Period) -> Self {
        Self { name, period }
    }

    pub(crate) fn name(&self) -> &Name {
        &self.name
    }

    pub(crate) fn expires_at(&self) -> u64 {
        self.period.expires_at
    }

    pub(crate) fn require_live(&self, now: u64) -> Result<()> {
        if !self.period.valid_at(now, crate::proof::RECEIPT_TTL) {
            return Err("scope verification receipt expired or is not yet valid".into());
        }
        Ok(())
    }
}

pub(crate) struct Store(File);

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteStage {
    BeforeRename,
    BeforeDirectorySync,
}

impl Store {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        match DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(_) => return Err("could not create the state directory".into()),
        }
        let directory = open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map(File::from)
        .map_err(|_| "could not open the private state directory")?;
        check_directory(&directory)?;
        let store = Self(directory);
        let lock = match openat(
            &store.0,
            "state.lock",
            open_flags() | OFlags::RDWR | OFlags::CREATE | OFlags::EXCL,
            Mode::RUSR | Mode::WUSR,
        ) {
            Ok(file) => File::from(file),
            Err(Errno::EXIST) => store.open_lock()?,
            Err(_) => return Err("could not initialize the private state lock".into()),
        };
        check_file(&lock)?;
        Ok(store)
    }

    pub(crate) fn read<T>(&self, f: impl FnOnce(&State) -> Result<T>) -> Result<T> {
        let _lock = self.lock()?;
        f(&self.load()?)
    }

    pub(crate) fn update<T>(&self, f: impl FnOnce(&mut State) -> Result<T>) -> Result<T> {
        let _lock = self.lock()?;
        let mut state = self.load()?;
        let result = f(&mut state)?;
        self.save_with(&state, |_| Ok(()))?;
        Ok(result)
    }

    pub(crate) fn verified(
        &self,
        name: &Name,
        clock: impl FnOnce() -> Result<u64>,
    ) -> Result<Receipt> {
        self.read(|state| {
            let now = clock()?;
            let period = state
                .entries
                .get(name.as_str())
                .and_then(|entry| entry.receipt.as_ref())
                .filter(|period| period.valid_at(now, crate::proof::RECEIPT_TTL))
                .ok_or(
                    "scope has no valid verification receipt; run scope begin and scope verify",
                )?;
            Ok(Receipt {
                name: name.clone(),
                period: period.clone(),
            })
        })
    }

    fn lock(&self) -> Result<File> {
        check_directory(&self.0)?;
        let file = self.open_lock()?;
        check_file(&file)?;
        file.lock().map_err(|_| "could not lock the scope state")?;
        Ok(file)
    }

    fn open_lock(&self) -> Result<File> {
        openat(
            &self.0,
            "state.lock",
            open_flags() | OFlags::RDWR,
            Mode::empty(),
        )
        .map(File::from)
        .map_err(|_| "could not open the private state lock".into())
    }

    fn load(&self) -> Result<State> {
        let file = match openat(
            &self.0,
            "state.json",
            open_flags() | OFlags::RDONLY,
            Mode::empty(),
        ) {
            Ok(file) => File::from(file),
            Err(Errno::NOENT) => return Ok(State::empty()),
            Err(_) => return Err("could not open the private scope state".into()),
        };
        check_file(&file)?;
        let bytes = bounded(file, MAX_STATE_BYTES, "scope state")?;
        let state: State =
            serde_json::from_slice(&bytes).map_err(|_| "invalid scope state format")?;
        if state.version != 1 || state.entries.len() > MAX_DOMAINS {
            return Err("unsupported scope state version or entry count".into());
        }
        Ok(state)
    }

    fn save_with(&self, state: &State, hook: impl Fn(WriteStage) -> Result<()>) -> Result<()> {
        if state.entries.len() > MAX_DOMAINS {
            return Err("scope state holds the maximum number of active domains".into());
        }
        let bytes = serde_json::to_vec(state).map_err(|_| "could not encode scope state")?;
        if bytes.len() > MAX_STATE_BYTES {
            return Err("scope state exceeds its byte limit".into());
        }
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(|_| "operating system randomness unavailable")?;
        let suffix: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
        let temporary = format!(".scope-{suffix}.tmp");
        let mut file = openat(
            &self.0,
            &temporary,
            open_flags() | OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
            Mode::RUSR | Mode::WUSR,
        )
        .map(File::from)
        .map_err(|_| "could not create private temporary state")?;
        let result = (|| {
            check_file(&file)?;
            file.write_all(&bytes)
                .and_then(|_| file.sync_all())
                .map_err(|_| "could not sync temporary scope state")?;
            hook(WriteStage::BeforeRename)?;
            renameat(&self.0, &temporary, &self.0, "state.json")
                .map_err(|_| "could not replace scope state")?;
            hook(WriteStage::BeforeDirectorySync)?;
            self.0
                .sync_all()
                .map_err(|_| "could not sync the scope state directory")?;
            Ok(())
        })();
        if result.is_err() {
            let _ = unlinkat(&self.0, &temporary, AtFlags::empty());
        }
        result
    }
}

fn open_flags() -> OFlags {
    OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC
}

fn private(metadata: &fs::Metadata) -> bool {
    metadata.uid() == geteuid().as_raw() && metadata.mode() & 0o077 == 0
}

fn check_directory(file: &File) -> Result<()> {
    let metadata = file
        .metadata()
        .map_err(|_| "state directory is unreadable")?;
    if !metadata.is_dir() || !private(&metadata) {
        return Err("state directory must be owned by the current account and private".into());
    }
    require_no_acl(file)
}

fn check_file(file: &File) -> Result<()> {
    let metadata = file
        .metadata()
        .map_err(|_| "could not inspect private state file")?;
    if !metadata.is_file() || !private(&metadata) || metadata.nlink() != 1 {
        return Err(
            "state files must be regular, private, and owned by the current account".into(),
        );
    }
    require_no_acl(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn a_failed_write_leaves_an_entire_old_or_new_record() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::open(&root.path().join("state")).unwrap();
        let name = "example.com";
        let mut after = State::empty();
        after.entries.insert(
            name.into(),
            Entry {
                challenge: None,
                receipt: Some(Period::new(20, crate::proof::RECEIPT_TTL).unwrap()),
            },
        );
        store
            .update(|state| {
                state.entries.entry(name.into()).or_default().challenge = Some(Pending {
                    token: "old challenge".into(),
                    period: Period::new(10, 900)?,
                });
                Ok(())
            })
            .unwrap();
        for stage in [WriteStage::BeforeRename, WriteStage::BeforeDirectorySync] {
            let result = store.save_with(&after, |current| {
                if current == stage {
                    Err("injected persistence failure".into())
                } else {
                    Ok(())
                }
            });
            assert!(result.is_err());
            let observed = store.load().unwrap();
            let entry = &observed.entries[name];
            assert_eq!(entry.challenge.is_some(), stage == WriteStage::BeforeRename);
            assert_eq!(
                entry.receipt.is_some(),
                stage == WriteStage::BeforeDirectorySync
            );
        }
    }

    #[test]
    fn rejects_nonprivate_symlink_and_oversized_state() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state");
        let store = Store::open(&path).unwrap();
        let state_path = path.join("state.json");
        symlink(root.path().join("absent"), &state_path).unwrap();
        assert!(store.load().is_err());
        fs::remove_file(&state_path).unwrap();
        fs::write(&state_path, vec![b' '; MAX_STATE_BYTES + 1]).unwrap();
        fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(store.load().unwrap_err().to_string().contains("byte limit"));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Store::open(&path).is_err());
    }

    #[test]
    fn writer_caps_serialized_bytes_without_overwriting_state() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::open(&root.path().join("state")).unwrap();
        store.update(|_| Ok(())).unwrap();
        let result = store.update(|state| {
            state
                .entries
                .entry("example.com".into())
                .or_default()
                .challenge = Some(Pending {
                token: "a".repeat(MAX_STATE_BYTES),
                period: Period::new(10, 900)?,
            });
            Ok(())
        });
        assert!(result.unwrap_err().to_string().contains("byte limit"));
        assert!(store.load().unwrap().entries.is_empty());
    }

    #[test]
    fn locked_transaction_remains_bound_to_its_directory_after_rename() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state");
        let previous = root.path().join("previous");
        let store = Store::open(&path).unwrap();
        store
            .update(|_| {
                fs::rename(&path, &previous)?;
                DirBuilder::new().mode(0o700).create(&path)?;
                Ok(())
            })
            .unwrap();
        assert!(previous.join("state.json").is_file());
        assert!(!path.join("state.json").exists());
        assert!(!path.join("state.lock").exists());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn rejects_darwin_acls_despite_owner_only_mode_bits() {
        fn add_acl(path: &Path, acl: &str) {
            let output = std::process::Command::new("/bin/chmod")
                .args(["+a", acl])
                .arg(path)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state");
        let store = Store::open(&path).unwrap();
        store.update(|_| Ok(())).unwrap();
        add_acl(&path.join("state.json"), "group:everyone allow write");
        assert!(store.read(|_| Ok(())).is_err());

        let inherited = root.path().join("parent");
        DirBuilder::new().mode(0o700).create(&inherited).unwrap();
        add_acl(
            &inherited,
            "group:everyone allow add_file,directory_inherit",
        );
        let child = inherited.join("child");
        DirBuilder::new().mode(0o700).create(&child).unwrap();
        assert_eq!(fs::metadata(&child).unwrap().mode() & 0o777, 0o700);
        assert!(Store::open(&child).is_err());
    }
}
