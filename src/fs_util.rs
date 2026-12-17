use std::io::Write;
use std::path::Path;

/// Create a directory (recursively) and restrict it to owner-only access on
/// Unix. Only use this for directories agy-auth owns; shared parents such as
/// `~/.gemini` must keep their own mode and are only created (never chmod'd)
/// by [`atomic_write_private`].
pub fn ensure_private_dir(path: &Path) -> Result<(), String> {
    std::fs::create_dir_all(path)
        .map_err(|e| format!("Failed to create directory {}: {}", path.display(), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
            format!(
                "Failed to restrict permissions of {}: {}",
                path.display(),
                e
            )
        })?;
    }
    Ok(())
}

/// Atomically write `content` to `path` with owner-only permissions on Unix.
///
/// The parent directory is created when missing but its permissions are left
/// untouched, and the payload is staged in a same-directory temporary file
/// (mode 0600 on Unix) that is fsync'd before being renamed over the target:
/// readers never observe a truncated or world-readable token file.
pub fn atomic_write_private(path: &Path, content: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| format!("Invalid target path: {}", path.display()))?;
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("Failed to create directory {}: {}", parent.display(), e))?;

    let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(|e| {
        format!(
            "Failed to create temporary file in {}: {}",
            parent.display(),
            e
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // NamedTempFile already creates 0600 files on Unix; set it again to
        // stay safe under unusual umask / tempfile configurations.
        temporary
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                format!(
                    "Failed to restrict permissions of {}: {}",
                    temporary.path().display(),
                    e
                )
            })?;
    }
    temporary
        .write_all(content)
        .map_err(|e| format!("Failed to write {}: {}", path.display(), e))?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|e| format!("Failed to sync {}: {}", path.display(), e))?;
    temporary
        .persist(path)
        .map_err(|e| format!("Failed to replace {}: {}", path.display(), e.error))?;
    Ok(())
}

/// Reject account IDs that could escape the accounts directory (empty IDs,
/// path components like `.`/`..`, embedded separators) or confuse
/// filesystems and shells (control characters, whitespace-only IDs) before
/// they are ever joined into a path.
pub fn validate_account_id(account_id: &str) -> Result<(), String> {
    if account_id.is_empty() {
        return Err("Account ID is empty".to_string());
    }
    let unsafe_id = account_id == "."
        || account_id.contains("..")
        || account_id.contains('/')
        || account_id.contains('\\')
        || account_id.chars().any(std::path::is_separator)
        // `is_control` covers the Unicode Cc block, NUL included.
        || account_id.trim().is_empty()
        || account_id.chars().any(char::is_control);
    if unsafe_id {
        return Err(format!("Invalid account ID: {:?}", account_id));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_account_ids_are_accepted() {
        for id in [
            "0e0c1a26-6f7a-4d0d-9a5e-3b1f2c4d5e6f",
            "a",
            "user-at-example.com",
        ] {
            assert!(validate_account_id(id).is_ok(), "{:?}", id);
        }
    }

    #[test]
    fn unsafe_account_ids_are_rejected() {
        for id in ["", "a/b", "a\\b", "..", "../x", "a/../b", ".", "./x"] {
            assert!(validate_account_id(id).is_err(), "{:?}", id);
        }
    }

    #[test]
    fn control_and_whitespace_only_account_ids_are_rejected() {
        // Embedded control characters anywhere in the ID (Cc includes NUL,
        // LF, CR, TAB and DEL).
        for id in [
            "id\u{0}",
            "id\u{1}tail",
            "id\u{7f}",
            "line\nbreak",
            "tab\tid",
        ] {
            assert!(validate_account_id(id).is_err(), "{:?}", id);
        }
        // Whitespace-only IDs are unusable even though none is a separator.
        for id in [" ", "\u{a0}", "\u{3000}"] {
            assert!(validate_account_id(id).is_err(), "{:?}", id);
        }
        // An embedded plain space stays allowed: only the checks above reject.
        assert!(validate_account_id("user account").is_ok());
    }

    #[test]
    fn atomic_write_is_private_and_replaces_content() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("token.json");
        atomic_write_private(&path, b"first").unwrap();
        atomic_write_private(&path, b"second").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn atomic_write_rejects_paths_without_parent() {
        assert!(atomic_write_private(Path::new("bare.txt"), b"x").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn ensure_private_dir_sets_0700_even_when_it_already_exists() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&nested).unwrap();
        assert_eq!(
            std::fs::metadata(&nested).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
}
