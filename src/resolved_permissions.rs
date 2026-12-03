//! Resolved sandbox permissions (decoupled from `codex_protocol`).
//!
//! Upstream Codex builds this from a `PermissionProfile` / `FileSystemSandboxPolicy`.
//! This crate has no dependency on those types, so the same public surface
//! (`ResolvedSandboxPermissions`, `WindowsWritableRoot`, the
//! `*_for_cwd` accessors) is reproduced over a small self-contained
//! representation. Windows behaviour matches Codex's non-elevated path:
//!
//! * full-disk **read**; only **writes** are constrained,
//! * `:workspace_roots` are resolved *cwd-aware* — only the workspace root that
//!   contains the command's cwd is made writable,
//! * extra writable roots and (optionally) `TEMP`/`TMP` are always writable,
//! * `.git` / `.codex` / `.agents` inside any writable root stay read-only.

use std::collections::HashMap;
use std::path::Path;
use std::path::PathBuf;

use crate::path_normalization::canonicalize_path;
#[cfg(target_os = "macos")]
use crate::{
    absolute_path::AbsolutePathBuf,
    macos_permissions::{
        FileSystemSandboxPolicy, NetworkSandboxPolicy, PROTECTED_METADATA_PATH_NAMES,
        WritableRoot as MacosWritableRoot,
    },
};
use anyhow::Result;
use serde::Deserialize;
use serde::Serialize;

/// Subdirectories denied write inside every writable root, matching Codex.
const PROTECTED_SUBDIRS: &[&str] = &[".git", ".codex", ".agents"];

/// A writable root plus the subpaths beneath it that must stay read-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsWritableRoot {
    pub root: PathBuf,
    pub read_only_subpaths: Vec<PathBuf>,
}

/// Windows-local view of the runtime permission profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSandboxPermissions {
    /// Explicitly readable roots for the elevated backend.
    readable_roots: Vec<PathBuf>,
    /// Whether reads are unrestricted. The legacy backend requires this.
    full_disk_read: bool,
    /// Include the Windows platform roots used by upstream Codex.
    include_platform_defaults: bool,
    /// Workspace/project roots; only the one containing the cwd becomes writable.
    workspace_roots: Vec<PathBuf>,
    /// Roots that are writable regardless of cwd.
    extra_writable_roots: Vec<PathBuf>,
    /// Treat `TEMP`/`TMP` as writable.
    include_temp: bool,
    /// Block network access (env-based soft block).
    block_network: bool,
}

/// Backwards-compatible name for the originally Windows-only public API.
pub type ResolvedWindowsSandboxPermissions = ResolvedSandboxPermissions;

/// Restricted-token family needed to enforce a Windows permission profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsSandboxTokenMode {
    ReadOnlyCapability,
    WritableRootsCapability,
}

impl ResolvedSandboxPermissions {
    /// Full-disk read, no writes anywhere.
    pub fn read_only(block_network: bool) -> Self {
        Self {
            readable_roots: Vec::new(),
            full_disk_read: true,
            include_platform_defaults: true,
            workspace_roots: Vec::new(),
            extra_writable_roots: Vec::new(),
            include_temp: false,
            block_network,
        }
    }

    /// Full-disk read; writes limited to the workspace root containing the cwd,
    /// plus `extra_writable_roots` and (when `include_temp`) the temp dirs.
    pub fn workspace_write(
        workspace_roots: Vec<PathBuf>,
        extra_writable_roots: Vec<PathBuf>,
        include_temp: bool,
        block_network: bool,
    ) -> Self {
        Self {
            readable_roots: Vec::new(),
            full_disk_read: true,
            include_platform_defaults: true,
            workspace_roots,
            extra_writable_roots,
            include_temp,
            block_network,
        }
    }

    /// Restricted reads plus the same cwd-aware writable-root model.
    pub fn restricted(
        readable_roots: Vec<PathBuf>,
        workspace_roots: Vec<PathBuf>,
        extra_writable_roots: Vec<PathBuf>,
        include_temp: bool,
        block_network: bool,
        include_platform_defaults: bool,
    ) -> Self {
        Self {
            readable_roots,
            full_disk_read: false,
            include_platform_defaults,
            workspace_roots,
            extra_writable_roots,
            include_temp,
            block_network,
        }
    }

    /// The restricted token grants full-disk read in every supported profile.
    pub fn has_full_disk_read_access(&self) -> bool {
        self.full_disk_read
    }

    /// Whether to apply the env-based network block.
    pub fn should_apply_network_block(&self) -> bool {
        self.block_network
    }

    pub(crate) fn is_enforceable_by_windows_sandbox(&self) -> bool {
        true
    }

    pub(crate) fn include_platform_defaults(&self) -> bool {
        self.include_platform_defaults
    }

    pub(crate) fn readable_roots_for_cwd(&self, cwd: &Path) -> Vec<PathBuf> {
        self.readable_roots
            .iter()
            .map(|root| {
                if root.is_absolute() {
                    root.clone()
                } else {
                    cwd.join(root)
                }
            })
            .map(|root| canonicalize_path(&root))
            .collect()
    }

    pub fn token_mode_for_cwd(
        &self,
        cwd: &Path,
        env_map: &HashMap<String, String>,
    ) -> Result<WindowsSandboxTokenMode> {
        if self.writable_roots_for_cwd(cwd, env_map).is_empty() {
            Ok(WindowsSandboxTokenMode::ReadOnlyCapability)
        } else {
            Ok(WindowsSandboxTokenMode::WritableRootsCapability)
        }
    }

    /// Whether any write capability is in effect for this invocation.
    pub fn uses_write_capabilities_for_cwd(
        &self,
        cwd: &Path,
        env_map: &HashMap<String, String>,
    ) -> bool {
        !self.writable_roots_for_cwd(cwd, env_map).is_empty()
    }

    /// Effective writable roots for `cwd`, each annotated with read-only subpaths.
    ///
    /// Workspace roots are filtered to those containing `cwd`; extra roots and
    /// temp dirs are always included. Deduped by canonical path.
    pub fn writable_roots_for_cwd(
        &self,
        cwd: &Path,
        env_map: &HashMap<String, String>,
    ) -> Vec<WindowsWritableRoot> {
        let canonical_cwd = canonicalize_path(cwd);
        let mut out: Vec<WindowsWritableRoot> = Vec::new();

        for root in &self.workspace_roots {
            let canonical = canonicalize_path(root);
            if canonical_cwd.starts_with(&canonical) {
                self.push_root(&mut out, canonical);
            }
        }
        for root in &self.extra_writable_roots {
            self.push_root(&mut out, canonicalize_path(root));
        }
        if self.include_temp {
            for temp_root in windows_temp_env_roots(env_map) {
                self.push_root(&mut out, temp_root);
            }
        }

        out
    }

    fn push_root(&self, out: &mut Vec<WindowsWritableRoot>, root: PathBuf) {
        if out.iter().any(|existing| existing.root == root) {
            return;
        }
        let read_only_subpaths = protected_subpaths(&root);
        out.push(WindowsWritableRoot {
            root,
            read_only_subpaths,
        });
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn macos_file_system_policy_for_cwd(
        &self,
        cwd: &Path,
        env_map: &HashMap<String, String>,
    ) -> FileSystemSandboxPolicy {
        let writable_roots = self.macos_writable_roots_for_cwd(cwd, env_map);
        if writable_roots.is_empty() {
            FileSystemSandboxPolicy::read_only_full_disk()
        } else {
            FileSystemSandboxPolicy::workspace_write_full_read(writable_roots)
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn macos_network_policy(&self) -> NetworkSandboxPolicy {
        if self.block_network {
            NetworkSandboxPolicy::Restricted
        } else {
            NetworkSandboxPolicy::Enabled
        }
    }

    #[cfg(target_os = "macos")]
    fn macos_writable_roots_for_cwd(
        &self,
        cwd: &Path,
        env_map: &HashMap<String, String>,
    ) -> Vec<MacosWritableRoot> {
        let cwd_abs = absolute_cwd(cwd);
        let canonical_cwd = canonicalize_path(&cwd_abs);
        let mut out = Vec::new();

        for root in &self.workspace_roots {
            let root = absolute_for_cwd(root, &canonical_cwd);
            let canonical = canonicalize_path(&root);
            if canonical_cwd.starts_with(&canonical) {
                push_macos_root(&mut out, canonical);
            }
        }
        for root in &self.extra_writable_roots {
            let root = absolute_for_cwd(root, &canonical_cwd);
            push_macos_root(&mut out, canonicalize_path(&root));
        }
        if self.include_temp {
            for temp_root in macos_temp_env_roots(env_map) {
                push_macos_root(&mut out, canonicalize_path(&temp_root));
            }
        }

        out
    }
}

/// `.git` / `.codex` / `.agents` under `root`, when they exist on disk.
fn protected_subpaths(root: &Path) -> Vec<PathBuf> {
    PROTECTED_SUBDIRS
        .iter()
        .map(|name| root.join(name))
        .filter(|path| path.exists())
        .collect()
}

/// Resolve absolute `TEMP`/`TMP` directories from the child env (falling back to
/// the parent process env).
pub(crate) fn windows_temp_env_roots(env_map: &HashMap<String, String>) -> Vec<PathBuf> {
    ["TEMP", "TMP"]
        .into_iter()
        .filter_map(|key| {
            env_map
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(key))
                .map(|(_, value)| PathBuf::from(value.as_str()))
                .or_else(|| std::env::var_os(key).map(PathBuf::from))
        })
        .filter(|path| path.is_absolute())
        .collect()
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::windows_temp_env_roots;
    use std::collections::HashMap;
    use std::path::PathBuf;

    #[test]
    fn temp_roots_use_case_insensitive_child_environment() {
        let expected = PathBuf::from(r"C:\sandbox-temp");
        let env_map = HashMap::from([("temp".to_string(), expected.display().to_string())]);

        assert_eq!(windows_temp_env_roots(&env_map).first(), Some(&expected));
    }
}

#[cfg(target_os = "macos")]
fn macos_temp_env_roots(env_map: &HashMap<String, String>) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(tmpdir) = env_map
        .get("TMPDIR")
        .map(|value| PathBuf::from(value.as_str()))
        .or_else(|| std::env::var_os("TMPDIR").map(PathBuf::from))
        .filter(|path| path.is_absolute())
    {
        roots.push(tmpdir);
    }
    roots.push(PathBuf::from("/tmp"));
    roots
}

#[cfg(target_os = "macos")]
fn absolute_cwd(cwd: &Path) -> PathBuf {
    if cwd.is_absolute() {
        cwd.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(cwd)
    }
}

#[cfg(target_os = "macos")]
fn absolute_for_cwd(path: &Path, cwd: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
}

#[cfg(target_os = "macos")]
fn push_macos_root(out: &mut Vec<MacosWritableRoot>, root: PathBuf) {
    if out.iter().any(|existing| existing.root.as_path() == root) {
        return;
    }
    let Ok(root) = AbsolutePathBuf::from_absolute_path(root) else {
        return;
    };
    let read_only_subpaths = PROTECTED_METADATA_PATH_NAMES
        .iter()
        .map(|name| root.join(name))
        .filter(|path| path.as_path().exists())
        .collect();
    out.push(MacosWritableRoot {
        root,
        read_only_subpaths,
        protected_metadata_names: PROTECTED_METADATA_PATH_NAMES
            .iter()
            .map(|name| (*name).to_string())
            .collect(),
    });
}
