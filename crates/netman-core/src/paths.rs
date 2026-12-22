use crate::error::{Error, Result};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub struct Env {
    values: Option<BTreeMap<String, String>>,
}
impl Env {
    #[must_use]
    pub const fn process() -> Self {
        Self { values: None }
    }
    #[must_use]
    pub fn from_pairs(p: &[(&str, &str)]) -> Self {
        Self {
            values: Some(
                p.iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
            ),
        }
    }
    #[must_use]
    pub fn get(&self, k: &str) -> Option<String> {
        self.values
            .as_ref()
            .map_or_else(|| std::env::var(k).ok(), |v| v.get(k).cloned())
    }
}
fn base(env: &Env, key: &str, fallback: &str) -> Result<PathBuf> {
    if let Some(path) = env.get(key).map(PathBuf::from).filter(|p| p.is_absolute()) {
        return Ok(path);
    }
    let home = env
        .get("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| Error::Config("HOME must be an absolute path".into()))?;
    Ok(home.join(fallback))
}
/// Resolve the configuration path.
/// # Errors
/// Returns an error if no absolute base path is available.
pub fn config_path(env: &Env) -> Result<PathBuf> {
    Ok(base(env, "XDG_CONFIG_HOME", ".config")?.join("netman/config.toml.age"))
}
/// Resolve the enrolled keys path.
/// # Errors
/// Returns an error if no absolute base path is available.
pub fn keys_path(env: &Env) -> Result<PathBuf> {
    Ok(base(env, "XDG_CONFIG_HOME", ".config")?.join("netman/keys.toml"))
}
/// Resolve the service socket path.
/// # Errors
/// Returns an error if `XDG_RUNTIME_DIR` is absent or relative.
pub fn socket_path(env: &Env) -> Result<PathBuf> {
    env.get("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .map(|path| path.join("netman/netman.sock"))
        .ok_or_else(|| {
            Error::Config("set XDG_RUNTIME_DIR to an absolute path; run netman status".into())
        })
}
/// Resolve the database path.
/// # Errors
/// Returns an error if no absolute base path is available.
pub fn db_path(env: &Env) -> Result<PathBuf> {
    Ok(base(env, "XDG_DATA_HOME", ".local/share")?.join("netman/netman.db"))
}
/// Create or secure one of netman's own default XDG directories.
///
/// Do not use this for an existing parent directory of an override path.
/// # Errors
/// Returns an error if directory creation fails.
pub fn create_private_dir(p: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)
        .map_err(|e| Error::Storage(e.to_string()))?;
    let metadata = fs::symlink_metadata(p).map_err(|e| Error::Storage(e.to_string()))?;
    if !metadata.file_type().is_dir() {
        return Err(Error::Storage(
            "private directory path is not a directory".into(),
        ));
    }
    fs::set_permissions(p, fs::Permissions::from_mode(0o700))
        .map_err(|e| Error::Storage(e.to_string()))
}
/// Create a private file without overwriting.
/// # Errors
/// Returns an error if creation or writing fails.
pub fn write_private_file(p: &Path, text: &str) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)
        .map_err(|e| Error::Storage(e.to_string()))?;
    f.write_all(text.as_bytes())
        .map_err(|e| Error::Storage(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn xdg_paths_win_over_home() {
        let e = Env::from_pairs(&[
            ("HOME", "/h"),
            ("XDG_CONFIG_HOME", "/c"),
            ("XDG_DATA_HOME", "/d"),
        ]);
        assert_eq!(
            config_path(&e).unwrap(),
            Path::new("/c/netman/config.toml.age")
        );
        assert_eq!(db_path(&e).unwrap(), Path::new("/d/netman/netman.db"));
    }
    #[test]
    fn enrolled_keys_and_socket_paths() {
        let env = Env::from_pairs(&[
            ("HOME", "/h"),
            ("XDG_CONFIG_HOME", "/c"),
            ("XDG_RUNTIME_DIR", "/run/example"),
        ]);
        assert_eq!(keys_path(&env).unwrap(), Path::new("/c/netman/keys.toml"));
        assert_eq!(
            socket_path(&env).unwrap(),
            Path::new("/run/example/netman/netman.sock")
        );
        assert!(matches!(
            socket_path(&Env::from_pairs(&[])),
            Err(Error::Config(_))
        ));
    }
    #[test]
    fn relative_or_empty_xdg_values_are_ignored() {
        let e = Env::from_pairs(&[
            ("HOME", "/h"),
            ("XDG_CONFIG_HOME", "rel"),
            ("XDG_DATA_HOME", ""),
        ]);
        assert_eq!(
            config_path(&e).unwrap(),
            Path::new("/h/.config/netman/config.toml.age")
        );
        assert_eq!(
            db_path(&e).unwrap(),
            Path::new("/h/.local/share/netman/netman.db")
        );
    }
    #[test]
    fn existing_directory_becomes_private() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("existing");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        create_private_dir(&dir).unwrap();
        assert_eq!(dir.metadata().unwrap().permissions().mode() & 0o777, 0o700);
    }

    #[test]
    fn symlink_is_rejected_without_changing_target() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("target");
        let link = temp.path().join("link");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(create_private_dir(&link).is_err());
        assert_eq!(
            target.metadata().unwrap().permissions().mode() & 0o777,
            0o755
        );
    }

    #[test]
    fn regular_file_is_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("file");
        std::fs::write(&file, "test").unwrap();
        assert!(create_private_dir(&file).is_err());
    }

    #[test]
    fn private_files_have_private_modes() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("private");
        let f = d.join("file");
        create_private_dir(&d).unwrap();
        write_private_file(&f, "test").unwrap();
        assert_eq!(d.metadata().unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(f.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        assert!(write_private_file(&f, "again").is_err());
    }
}
