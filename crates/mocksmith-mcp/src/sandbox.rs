use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

use mocksmith_core::is_parquet_magic;
use tempfile::NamedTempFile;

/// Opened input file handle backed by a verified, TOCTOU-hardened read descriptor.
pub enum OpenedInput {
    Parquet { file: File, path: PathBuf },
    Text { content: String, path: PathBuf },
}

/// Sibling temporary file staged inside a verified `--allow-write-dir` root.
pub struct StagedWrite {
    pub temp: NamedTempFile,
    target: PathBuf,
}

impl StagedWrite {
    /// Atomically persist the staged file after re-verifying the target is not a symlink.
    pub fn persist(self) -> Result<PathBuf, String> {
        if let Ok(meta) = std::fs::symlink_metadata(&self.target) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to overwrite symlink at '{}'",
                    self.target.display()
                ));
            }
            if meta.is_dir() {
                return Err(format!(
                    "target write path '{}' is a directory",
                    self.target.display()
                ));
            }
        }
        self.temp.persist(&self.target).map_err(|e| {
            format!(
                "failed to persist output file '{}': {}",
                self.target.display(),
                e.error
            )
        })?;
        Ok(self.target)
    }
}

/// Fail-closed canonical directory allowlist sandbox for MCP file reads and writes.
#[derive(Debug, Clone)]
pub struct PathSandbox {
    read_roots: Vec<PathBuf>,
    write_roots: Vec<PathBuf>,
    max_input_bytes: usize,
}

impl PathSandbox {
    pub fn new(
        read_dirs: &[PathBuf],
        write_dirs: &[PathBuf],
        max_input_bytes: usize,
    ) -> Result<Self, String> {
        let read_roots = canonicalize_roots(read_dirs, "--allow-dir")?;
        let write_roots = canonicalize_roots(write_dirs, "--allow-write-dir")?;
        Ok(Self {
            read_roots,
            write_roots,
            max_input_bytes,
        })
    }

    /// Open a regular file inside an `--allow-dir` root without following final-segment symlinks.
    pub fn open_allowed_read(&self, raw_path: &Path) -> Result<(File, PathBuf), String> {
        if self.read_roots.is_empty() {
            return Err(
                "filesystem reads are disabled (no --allow-dir configured); pass inline content instead"
                    .to_string(),
            );
        }
        let file_name = extract_final_normal_name(raw_path)?;
        let parent = raw_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let canon_parent = std::fs::canonicalize(parent).map_err(|e| {
            format!(
                "read path '{}' is not accessible inside an --allow-dir root: {e}",
                raw_path.display()
            )
        })?;
        if !is_under_any_root(&canon_parent, &self.read_roots) {
            return Err(format!(
                "read access denied for '{}': outside configured --allow-dir roots",
                raw_path.display()
            ));
        }

        let candidate = canon_parent.join(&file_name);
        let file = open_regular_nofollow(&candidate, raw_path)?;
        let meta = file.metadata().map_err(|e| {
            format!(
                "failed to inspect opened file '{}': {e}",
                raw_path.display()
            )
        })?;
        if !meta.is_file() {
            return Err(format!(
                "read access denied for '{}': path must be a regular file",
                raw_path.display()
            ));
        }

        // Re-verify canonical containment after opening to guard against parent rename races.
        let canon_file = std::fs::canonicalize(&candidate).map_err(|e| {
            format!(
                "failed to verify canonical path for '{}': {e}",
                raw_path.display()
            )
        })?;
        if !is_under_any_root(&canon_file, &self.read_roots) {
            return Err(format!(
                "read access denied for '{}': outside configured --allow-dir roots",
                raw_path.display()
            ));
        }

        Ok((file, canon_file))
    }

    /// Open a verified read handle and detect whether it is binary Parquet or UTF-8 text
    /// without re-opening the path.
    pub fn open_allowed_input(
        &self,
        raw_path: &Path,
        explicit_parquet: bool,
    ) -> Result<OpenedInput, String> {
        let (mut file, canon_path) = self.open_allowed_read(raw_path)?;
        let ext_parquet = canon_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("parquet"));

        let mut magic = [0u8; 4];
        let n = file
            .read(&mut magic)
            .map_err(|e| format!("failed to read '{}': {e}", raw_path.display()))?;
        file.seek(SeekFrom::Start(0))
            .map_err(|e| format!("failed to rewind '{}': {e}", raw_path.display()))?;

        if explicit_parquet || ext_parquet || (n == 4 && is_parquet_magic(&magic)) {
            Ok(OpenedInput::Parquet {
                file,
                path: canon_path,
            })
        } else {
            let content = read_bounded_utf8(file, self.max_input_bytes, raw_path)?;
            Ok(OpenedInput::Text {
                content,
                path: canon_path,
            })
        }
    }

    /// Read a verified UTF-8 text file directly from an `O_NOFOLLOW`-checked file descriptor,
    /// enforcing `max_input_bytes` at allocation/read time.
    pub fn read_allowed_text(&self, raw_path: &Path) -> Result<(String, PathBuf), String> {
        let (file, canon_path) = self.open_allowed_read(raw_path)?;
        let content = read_bounded_utf8(file, self.max_input_bytes, raw_path)?;
        Ok((content, canon_path))
    }

    /// Stage a sibling temporary file for writing inside an `--allow-write-dir` root.
    pub fn stage_allowed_write(&self, raw_path: &Path) -> Result<StagedWrite, String> {
        if self.write_roots.is_empty() {
            return Err(
                "filesystem writes are disabled (no --allow-write-dir configured)".to_string(),
            );
        }
        let file_name = extract_final_normal_name(raw_path)?;
        if let Ok(meta) = std::fs::symlink_metadata(raw_path) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "write access denied for '{}': target is a symlink",
                    raw_path.display()
                ));
            }
            if meta.is_dir() {
                return Err(format!(
                    "write access denied for '{}': target is a directory",
                    raw_path.display()
                ));
            }
        }

        let parent = raw_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let canon_parent = self.ensure_allowed_write_dir(parent)?;
        let target = canon_parent.join(&file_name);

        if let Ok(meta) = std::fs::symlink_metadata(&target) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "write access denied for '{}': target is a symlink",
                    raw_path.display()
                ));
            }
            if meta.is_dir() {
                return Err(format!(
                    "write access denied for '{}': target is a directory",
                    raw_path.display()
                ));
            }
        }

        let temp = tempfile::Builder::new()
            .prefix(".mocksmith-mcp-tmp-")
            .tempfile_in(&canon_parent)
            .map_err(|e| {
                format!(
                    "failed to stage temp file in '{}': {e}",
                    canon_parent.display()
                )
            })?;

        Ok(StagedWrite { temp, target })
    }

    /// Validate (and create if needed) an output directory inside `--allow-write-dir`.
    pub fn prepare_allowed_out_dir(&self, raw_dir: &Path) -> Result<PathBuf, String> {
        if self.write_roots.is_empty() {
            return Err(
                "filesystem writes are disabled (no --allow-write-dir configured)".to_string(),
            );
        }
        self.ensure_allowed_write_dir(raw_dir)
    }

    fn ensure_allowed_write_dir(&self, raw_dir: &Path) -> Result<PathBuf, String> {
        let abs_dir = if raw_dir.is_absolute() {
            raw_dir.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| format!("failed to resolve working directory: {e}"))?
                .join(raw_dir)
        };

        // Find the nearest existing ancestor while collecting missing tail segments.
        let mut cursor = abs_dir.as_path();
        let mut tail: Vec<OsString> = Vec::new();
        while !cursor.exists() {
            if let Ok(meta) = std::fs::symlink_metadata(cursor) {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "write access denied for '{}': path traverses a symlink",
                        raw_dir.display()
                    ));
                }
            }
            let Some(last) = cursor.components().next_back() else {
                return Err(format!(
                    "write access denied for '{}': no existing ancestor directory",
                    raw_dir.display()
                ));
            };
            match last {
                Component::Normal(seg) => tail.push(seg.to_os_string()),
                _ => {
                    return Err(format!(
                        "write access denied for '{}': non-normal path segment after missing directory",
                        raw_dir.display()
                    ));
                }
            }
            cursor = cursor.parent().ok_or_else(|| {
                format!(
                    "write access denied for '{}': cannot resolve parent directory",
                    raw_dir.display()
                )
            })?;
        }

        let canon_ancestor = std::fs::canonicalize(cursor).map_err(|e| {
            format!(
                "write access denied for '{}': failed to canonicalize ancestor: {e}",
                raw_dir.display()
            )
        })?;
        if !canon_ancestor.is_dir() {
            return Err(format!(
                "write access denied for '{}': ancestor is not a directory",
                raw_dir.display()
            ));
        }
        if !is_under_any_root(&canon_ancestor, &self.write_roots) {
            return Err(format!(
                "write access denied for '{}': outside configured --allow-write-dir roots",
                raw_dir.display()
            ));
        }

        let mut current = canon_ancestor;
        for seg in tail.into_iter().rev() {
            current.push(&seg);
            if let Ok(meta) = std::fs::symlink_metadata(&current) {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(format!(
                        "write access denied for '{}': intermediate path is not a real directory",
                        raw_dir.display()
                    ));
                }
            } else {
                std::fs::create_dir(&current).map_err(|e| {
                    format!(
                        "failed to create output directory '{}': {e}",
                        current.display()
                    )
                })?;
            }
        }

        let canon_final = std::fs::canonicalize(&current).map_err(|e| {
            format!(
                "failed to verify canonical write directory '{}': {e}",
                raw_dir.display()
            )
        })?;
        if !canon_final.is_dir() || !is_under_any_root(&canon_final, &self.write_roots) {
            return Err(format!(
                "write access denied for '{}': outside configured --allow-write-dir roots",
                raw_dir.display()
            ));
        }
        Ok(canon_final)
    }
}

fn read_bounded_utf8(mut file: File, limit: usize, raw_path: &Path) -> Result<String, String> {
    let mut buf = Vec::new();
    file.by_ref()
        .take(limit as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read '{}': {e}", raw_path.display()))?;
    if buf.len() > limit {
        return Err(format!(
            "input file '{}' exceeds --max-input-bytes limit ({limit} bytes)",
            raw_path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| {
        format!(
            "failed to read '{}' as UTF-8 text: {}",
            raw_path.display(),
            e.utf8_error()
        )
    })
}

fn canonicalize_roots(dirs: &[PathBuf], flag: &str) -> Result<Vec<PathBuf>, String> {
    let mut roots = Vec::with_capacity(dirs.len());
    for dir in dirs {
        let canon = std::fs::canonicalize(dir).map_err(|e| {
            format!(
                "{flag} '{}' does not exist or cannot be resolved: {e}",
                dir.display()
            )
        })?;
        if !canon.is_dir() {
            return Err(format!("{flag} '{}' is not a directory", dir.display()));
        }
        roots.push(canon);
    }
    Ok(roots)
}

fn is_under_any_root(candidate: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|root| candidate.starts_with(root))
}

fn extract_final_normal_name(raw_path: &Path) -> Result<OsString, String> {
    if raw_path.as_os_str().is_empty() {
        return Err("path cannot be empty".to_string());
    }
    match raw_path.components().next_back() {
        Some(Component::Normal(name)) => Ok(name.to_os_string()),
        _ => Err(format!(
            "invalid file path '{}': must end in a normal file name",
            raw_path.display()
        )),
    }
}

#[cfg(unix)]
fn open_regular_nofollow(candidate: &Path, raw_path: &Path) -> Result<File, String> {
    use std::os::unix::fs::OpenOptionsExt;

    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(candidate)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                format!(
                    "read access denied for '{}': symlinks are not permitted in allowlisted reads",
                    raw_path.display()
                )
            } else {
                format!("failed to open '{}': {e}", raw_path.display())
            }
        })
}

#[cfg(windows)]
fn open_regular_nofollow(candidate: &Path, raw_path: &Path) -> Result<File, String> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    // Win32 FILE_FLAG_OPEN_REPARSE_POINT opens the link itself rather than following it,
    // and inspecting file_attributes() on the opened handle avoids check-then-open TOCTOU.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(candidate)
        .map_err(|e| format!("failed to open '{}': {e}", raw_path.display()))?;
    let meta = file.metadata().map_err(|e| {
        format!(
            "failed to inspect opened file '{}': {e}",
            raw_path.display()
        )
    })?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || meta.file_type().is_symlink() {
        return Err(format!(
            "read access denied for '{}': symlinks/reparse points are not permitted in allowlisted reads",
            raw_path.display()
        ));
    }
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
fn open_regular_nofollow(candidate: &Path, raw_path: &Path) -> Result<File, String> {
    let meta = std::fs::symlink_metadata(candidate)
        .map_err(|e| format!("failed to inspect '{}': {e}", raw_path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "read access denied for '{}': symlinks are not permitted in allowlisted reads",
            raw_path.display()
        ));
    }
    OpenOptions::new()
        .read(true)
        .open(candidate)
        .map_err(|e| format!("failed to open '{}': {e}", raw_path.display()))
}
