// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Cross-process durable audit store for [`AuditLogger`](crate::audit::AuditLogger).
//!
//! Design: append-only JSONL store at `<path>`, sidecar lock `<path>.lock`
//! (created once, never deleted) providing the cross-process lock, and
//! quarantine-based explicit repair.
//!
//! Locking rules:
//!
//! * The sidecar file lock is acquired *before* the logger state mutex.
//! * No operation acquires the sidecar lock while already holding the state
//!   mutex.
//! * The sidecar handle is opened per operation; cores never re-enter it.
//!
//! Repair sequence: scan the store → capture the invalid tail to
//! `<path>.part` → content sync → directory fsync → rename to
//! `<path>.quarantine-<unix_ts>` → directory fsync → validate both
//! post-images (the store prefix and the captured tail) → only then
//! `set_len` truncation → re-verify → publish the report. Truncation is
//! only ever reachable through a passing validation.

use crate::types::AuditEntry;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Seek, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Maximum number of validation cycles before repair aborts with
/// [`PersistenceError::RepairRace`].
pub(crate) const MAX_REPAIR_ATTEMPTS: usize = 3;

/// Default bound on a single store-lock acquisition. The lock only guards
/// short append/repair critical sections, and `log()` sits on the governed
/// path, so waiting is capped by default and configurable through
/// [`StoreOptions::lock_timeout`].
pub(crate) const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

// ─────────────────────────── Public status types ───────────────────────────

/// Persistence state of a single audit entry, derived from the store
/// watermarks (`durable_up_to`, `on_disk_up_to`) for persistent loggers, or
/// [`EntryStatus::MemoryOnly`] for memory-only loggers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EntryStatus {
    /// No persistence configured (memory-only logger).
    MemoryOnly,
    /// Allocated in memory; not (yet) present in the store file.
    Pending,
    /// Written to the store file; not confirmed by `sync_all`.
    Written,
    /// Written and confirmed by `sync_all` (or reloaded from disk on open).
    Durable,
}

/// High-level persistence mode of an [`AuditLogger`](crate::audit::AuditLogger).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PersistenceMode {
    /// Default: no store configured; `verify()` checks the in-memory chain only.
    MemoryOnly,
    /// Persistent store configured, no pending entries, no conflicts.
    Healthy,
    /// Some entries are not yet persisted (write failures, closed logger, or
    /// an unrepairable store). `verify()` reports integrity, not durability.
    Pending {
        /// Number of entries with [`EntryStatus::Pending`].
        pending: usize,
    },
    /// The store contains a contradicting chain island; `verify()` is `false`.
    Conflicted,
    /// `close()` completed; further appends are not persisted.
    Closed,
}

/// Origin of a verified quarantine artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ArtifactOrigin {
    /// Captured by the current `repair()` invocation.
    CurrentInvocation,
    /// Discovered on disk from an earlier invocation (readable, re-synced,
    /// hash recorded at discovery).
    PriorInvocation,
    /// A discovered `.part` file byte-equal to the invalid tail, promoted
    /// with a fresh `sync_all`.
    PromotedPart,
}

/// Why a quarantine artifact is not counted as preservation evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnverifiedReason {
    /// Partial write: shorter than the invalid tail with a matching prefix.
    PartialWrite,
    /// Content matches no known capture.
    ContentMismatch,
    /// No established sync state (e.g. a `.part` on a healthy store with no
    /// invalid region to compare against).
    SyncUnknown,
    /// Bytes changed after verification.
    ExternalModification,
}

/// A quarantine artifact verified complete: on-disk length and SHA-256 match
/// the recorded capture, and its sync state is established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedQuarantine {
    pub path: PathBuf,
    pub length: u64,
    /// Hex SHA-256 recorded at capture (or at discovery for prior artifacts).
    pub sha256: String,
    pub origin: ArtifactOrigin,
}

/// A retained quarantine artifact that does not count as preservation evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnverifiedQuarantine {
    pub path: PathBuf,
    pub reason: UnverifiedReason,
}

/// Result of a successful `repair()` call.
#[derive(Debug, Clone, Default)]
pub struct RestoreReport {
    /// Byte offset the store was truncated to (equal to the pre-repair valid
    /// prefix length when no truncation was needed).
    pub truncated_at: u64,
    /// Number of entries removed from the store file by truncation.
    pub entries_removed: u64,
    /// Every quarantine artifact classified as complete preservation evidence.
    pub quarantines: Vec<VerifiedQuarantine>,
    /// Retained artifacts that are not preservation evidence.
    pub unverified: Vec<UnverifiedQuarantine>,
}

/// Strategy for resolving a detected conflict island.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConflictResolution {
    /// Refuse to mutate the store; returns [`PersistenceError::ConflictUnresolved`]
    /// carrying the whole conflict set.
    Refuse,
    /// Quarantine the whole island, atomically rewrite the store without it,
    /// and return the discarded entries byte-identical.
    Discard,
}

/// Options for a persistent audit store.
///
/// `#[non_exhaustive]` so fields can be added without breaking callers:
/// start from [`StoreOptions::default`] and assign the fields you need.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct StoreOptions {
    /// When `true`, every append is followed by `sync_all` before the entry
    /// is reported [`EntryStatus::Durable`]. Default `false`: plain `log()`
    /// entries are `Written`, which is not power-loss durable.
    pub fsync_each_write: bool,
    /// When `true`, opening a logger fails instead of opening fail-closed:
    /// a damaged store returns [`PersistenceError::RepairRequired`] and an
    /// unresolved conflict returns [`PersistenceError::ConflictUnresolved`].
    /// Default `false`, which opens the logger with entries held in memory
    /// as `Pending` until `repair()`/`resolve_conflicts()` runs (callers can
    /// still detect this through `persistence_mode()` and `verify()`).
    pub strict_open: bool,
    /// Maximum time one store-lock acquisition waits before giving up.
    /// Default 5 seconds; a logger also stops retrying the lock for a growing
    /// backoff after a failure, so a held lock cannot stall every governed call.
    /// Size it to the store: opening a large store holds the lock while it scans.
    /// A failed fail-closed append (`try_log`) returns an error instead of
    /// retaining the entry as pending.
    pub lock_timeout: Duration,
}

impl Default for StoreOptions {
    fn default() -> Self {
        Self {
            fsync_each_write: false,
            strict_open: false,
            lock_timeout: DEFAULT_LOCK_TIMEOUT,
        }
    }
}

// ───────────────────────────── Error type ──────────────────────────────────

/// Errors surfaced by persistent audit operations.
///
/// Hand-implemented `Display` so [`PersistenceError::ConflictUnresolved`]
/// can report distinct sequence numbers (duplicate-seq islands included).
#[derive(Debug)]
#[non_exhaustive]
pub enum PersistenceError {
    /// Operation requires a persistent store; none is configured.
    NoStore,
    /// `log_durable()` could not allocate a durable entry.
    NotAllocated { reason: NotAllocatedReason },
    /// The logger has been closed; the operation is no longer available.
    Closed,
    /// The store bytes are damaged or truncated; `repair()` is required.
    /// Appends are fail-closed: no bytes are written while this is active.
    RepairRequired { detail: String },
    /// The store contains a contradicting chain island and the operation
    /// requires a clean chain.
    ConflictUnresolved { conflicts: Vec<AuditEntry> },
    /// `flush()` persisted part of the pending remainder.
    FlushIncomplete {
        resolved: usize,
        unresolved: usize,
        detail: String,
    },
    /// Repair aborted after exhausting its validation cycles without ever
    /// performing a destructive store operation.
    RepairRace {
        attempts: usize,
        last_offset: u64,
        complete: Vec<VerifiedQuarantine>,
        unverified: Vec<UnverifiedQuarantine>,
    },
    /// Any other I/O or store failure.
    Store(String),
}

/// Reason a durable allocation was not possible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotAllocatedReason {
    /// Memory-only logger: no store is configured.
    NoStore,
    /// Logger closed: further entries are not persisted.
    Closed,
    /// Store unavailable (locked or I/O failure). Infallible
    /// `log()` records the entry as `Pending` in memory; `try_log()` does not.
    Unavailable,
}

impl fmt::Display for PersistenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PersistenceError::NoStore => {
                write!(f, "audit persistence is not configured (memory-only logger)")
            }
            PersistenceError::NotAllocated { reason } => match reason {
                NotAllocatedReason::NoStore => write!(
                    f,
                    "durable logging requires a persistent audit store: none configured"
                ),
                NotAllocatedReason::Closed => {
                    write!(f, "durable logging requires an open audit logger: logger is closed")
                }
                NotAllocatedReason::Unavailable => write!(
                    f,
                    "audit store is unavailable (locked or I/O failure)"
                ),
            },
            PersistenceError::Closed => write!(f, "audit logger is closed"),
            PersistenceError::RepairRequired { detail } => {
                write!(f, "audit store is corrupt and requires repair: {detail}")
            }
            PersistenceError::ConflictUnresolved { conflicts } => {
                // Distinct sequence numbers only: duplicate-seq islands must not repeat.
                let mut seq_numbers: Vec<u64> = conflicts.iter().map(|e| e.seq).collect();
                seq_numbers.sort_unstable();
                seq_numbers.dedup();
                let listed: Vec<String> = seq_numbers.iter().map(u64::to_string).collect();
                write!(
                    f,
                    "audit store has unresolved conflicts at {} distinct seq(s): {}",
                    listed.len(),
                    listed.join(", ")
                )
            }
            PersistenceError::FlushIncomplete {
                resolved,
                unresolved,
                detail,
            } => write!(
                f,
                "flush incomplete: {resolved} entry/entries persisted, {unresolved} unresolved: {detail}"
            ),
            PersistenceError::RepairRace {
                attempts,
                complete,
                unverified,
                ..
            } => write!(
                f,
                "repair aborted after {attempts} attempts due to concurrent external modification; \
                 no truncation was performed; {} complete artifact(s) verified; \
                 {} incomplete/unverified artifact(s) retained — not counted as preserved evidence",
                complete.len(),
                unverified.len()
            ),
            PersistenceError::Store(msg) => write!(f, "audit store error: {msg}"),
        }
    }
}

impl std::error::Error for PersistenceError {}

impl From<std::io::Error> for PersistenceError {
    fn from(err: std::io::Error) -> Self {
        PersistenceError::Store(err.to_string())
    }
}

// ─────────────────────────── Sidecar lock ─────────────────────────────────

/// Path of the sidecar lock file for a store. The file is created once and
/// never deleted, so lock identity is stable across runs.
pub(crate) fn lock_path(store: &Path) -> PathBuf {
    let mut os = store.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

/// Refuse a symlinked store or lock path: opening through a symlink would
/// write outside the directory the operator chose. A missing path is fine
/// (it will be created normally).
pub(crate) fn reject_symlink(path: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing symlinked audit store path '{}'", path.display()),
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Open `path` for writing through `options` and, on Unix, force owner-only
/// permissions and confirm the handle still names `path` itself.
///
/// The check runs on every reopen, not only at logger construction: a path
/// swapped for a symlink (or a different file) after open must not be written
/// through. An existing file with loose permissions is tightened here too.
fn open_secure(path: &Path, options: &mut OpenOptions) -> std::io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        // Refuse a symlink before opening: for a dangling link the open
        // below would create its target first.
        if std::fs::symlink_metadata(path)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing symlinked audit store path '{}'", path.display()),
            ));
        }
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = file.metadata()?;
        match std::fs::symlink_metadata(path) {
            Ok(link)
                if !link.file_type().is_symlink()
                    && meta.dev() == link.dev()
                    && meta.ino() == link.ino() => {}
            Ok(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "refusing symlinked or replaced audit store path '{}'",
                        path.display()
                    ),
                ))
            }
            Err(err) => return Err(err),
        }
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// Cross-process exclusive lock over a store's sidecar file.
///
/// Acquisition waits at most `timeout` for the lock, so a process holding it
/// cannot stall `log()` on the governed path indefinitely. Dropping the guard
/// releases the lock; the sidecar file itself is never removed and is kept
/// owner-only (`0600`) on Unix.
pub(crate) struct SidecarLock {
    file: File,
}

impl SidecarLock {
    pub(crate) fn acquire(store: &Path, timeout: Duration) -> std::io::Result<Self> {
        let path = lock_path(store);
        let mut options = OpenOptions::new();
        options
            .create(true)
            .truncate(false) // never truncate an existing lock file
            .read(true)
            .write(true);
        let file = open_secure(&path, &mut options)?;

        let start = Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) => {
                    if start.elapsed() >= timeout {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::WouldBlock,
                            format!("timed out after {timeout:?} waiting for the audit store lock"),
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(std::fs::TryLockError::Error(err)) => return Err(err),
            }
        }
        Ok(Self { file })
    }
}

impl Drop for SidecarLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

// ───────────────────────────── Store scan ──────────────────────────────────

/// Role of a parsed line in the store's chain analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LineRole {
    /// Continues the accepted (healthy) chain.
    Accepted,
    /// Self-valid but contradicting: member of a conflict island.
    Island,
}

/// One parsed, self-consistent store line.
#[derive(Debug)]
pub(crate) struct ScannedLine {
    pub entry: AuditEntry,
    pub role: LineRole,
    /// Exact line bytes including the trailing newline, preserved for
    /// byte-identical conflict rewrites.
    pub raw: Vec<u8>,
}

/// Result of scanning store bytes.
#[derive(Debug)]
pub(crate) struct ScanResult {
    pub file_len: u64,
    pub state: ScanState,
    /// All self-consistent entries in file order, each classified.
    pub lines: Vec<ScannedLine>,
}

/// Health of a store as determined by a full scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ScanState {
    /// Store file does not exist yet.
    Missing,
    /// Whole file is a valid, linked, sequentially-numbered chain.
    Healthy,
    /// Bytes at offset `at` are damaged, truncated, or fail hash
    /// verification. Everything from `at` to EOF is uncertain.
    Corrupt { at: u64 },
    /// Entries from index `root` onward form a self-valid island that
    /// contradicts the accepted chain.
    Conflicted { root: usize },
}

/// SHA-256 hex of raw bytes (shared with `audit`).
pub(crate) fn sha256_hex_bytes(input: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(input);
    let result = hasher.finalize();
    result.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Recompute an entry's hash exactly as `audit::compute_hash` does.
/// `audit` owns the canonical implementation; this wrapper keeps the store
/// module free of a duplicated hashing algorithm.
pub(crate) fn entry_hash(entry: &AuditEntry) -> String {
    crate::audit::compute_hash_for_store(entry)
}

/// Read the whole store file; `Ok(None)` when the file does not exist.
pub(crate) fn read_store(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Full scan of store bytes (full verification on every open).
///
/// Classification rules:
///
/// * the first line must be the genesis entry (sequence 0, empty previous
///   hash): the store is append-only and only ever rewritten to a valid
///   prefix, so anything else means the head was deleted or replaced and is
///   reported as [`ScanState::Corrupt`] at offset 0 (truncation, not a
///   silently shorter chain);
/// * an unterminated final line is a torn write → [`ScanState::Corrupt`] at
///   its start offset (a missing trailing newline must not be appended to);
/// * unparseable line, empty line, or self-hash mismatch → [`ScanState::Corrupt`]
///   at that line's start offset (damage/truncation; repair quarantines from there);
/// * self-valid entry that fails link/sequence continuity against the accepted
///   tip → [`LineRole::Island`] (conflict, not damage); later entries are island
///   members when they descend from the island tip, and are accepted when they
///   chain from the accepted tip instead (membership by descent, not seq occupancy).
pub(crate) fn scan_bytes(bytes: &[u8]) -> ScanResult {
    let file_len = bytes.len() as u64;
    if bytes.is_empty() {
        // Zero-length file: a valid empty store.
        return ScanResult {
            file_len,
            state: ScanState::Healthy,
            lines: Vec::new(),
        };
    }

    let mut lines: Vec<ScannedLine> = Vec::new();
    let mut accepted_tip: Option<(String, u64)> = None; // (hash, seq)
    let mut island_root: Option<usize> = None;

    let mut line_start: usize = 0;
    while line_start < bytes.len() {
        let rel = match bytes[line_start..].iter().position(|&b| b == b'\n') {
            Some(idx) => line_start + idx,
            // A final line without its trailing newline is a torn write:
            // appending to it would join two entries into one unparseable
            // line. Fail closed so repair quarantines it.
            None => {
                return ScanResult {
                    file_len,
                    state: ScanState::Corrupt {
                        at: line_start as u64,
                    },
                    lines,
                }
            }
        };
        let raw = &bytes[line_start..rel];
        let end = if rel < bytes.len() {
            (rel + 1) as u64
        } else {
            rel as u64
        };
        let line_bytes = &bytes[line_start..end as usize];

        if raw.is_empty() {
            if rel == bytes.len() {
                break; // trailing newline: no more lines
            }
            // Blank line inside the file: damage.
            return ScanResult {
                file_len,
                state: ScanState::Corrupt {
                    at: line_start as u64,
                },
                lines,
            };
        }

        let entry: AuditEntry = match serde_json::from_slice(raw) {
            Ok(entry) => entry,
            Err(_) => {
                return ScanResult {
                    file_len,
                    state: ScanState::Corrupt {
                        at: line_start as u64,
                    },
                    lines,
                };
            }
        };

        // Self-consistency: the entry must hash to its recorded hash.
        if entry_hash(&entry) != entry.hash {
            return ScanResult {
                file_len,
                state: ScanState::Corrupt {
                    at: line_start as u64,
                },
                lines,
            };
        }

        let role = match accepted_tip {
            None => {
                // The store is append-only and is only ever rewritten to a
                // valid prefix, so the first line must be the genesis entry:
                // sequence 0 with an empty previous hash. Anything else means
                // the head lines were deleted (or the file replaced); fail
                // closed as truncation instead of trusting an arbitrary root.
                if entry.seq != 0 || !entry.previous_hash.is_empty() {
                    return ScanResult {
                        file_len,
                        state: ScanState::Corrupt {
                            at: line_start as u64,
                        },
                        lines,
                    };
                }
                LineRole::Accepted
            }
            Some((ref a_hash, a_seq)) => {
                // A line continues the accepted chain only when it links the
                // accepted tip exactly; everything else is island membership
                // (first contradiction becomes the island root, later members
                // join by descent from the island tip or by contradicting the
                // accepted tip while an island exists).
                if entry.previous_hash == *a_hash && a_seq.checked_add(1) == Some(entry.seq) {
                    LineRole::Accepted
                } else {
                    LineRole::Island
                }
            }
        };

        let index = lines.len();
        match role {
            LineRole::Accepted => {
                accepted_tip = Some((entry.hash.clone(), entry.seq));
            }
            LineRole::Island => {
                if island_root.is_none() {
                    island_root = Some(index);
                }
            }
        }

        lines.push(ScannedLine {
            entry,
            role,
            raw: line_bytes.to_vec(),
        });
        line_start = rel + 1;
    }

    let state = match island_root {
        Some(root) => ScanState::Conflicted { root },
        None => ScanState::Healthy,
    };
    ScanResult {
        file_len,
        state,
        lines,
    }
}

/// Convenience wrapper: read and scan the store file.
pub(crate) fn scan_store(path: &Path) -> std::io::Result<ScanResult> {
    Ok(match read_store(path)? {
        None => ScanResult {
            file_len: 0,
            state: ScanState::Missing,
            lines: Vec::new(),
        },
        Some(bytes) => scan_bytes(&bytes),
    })
}

// ─────────────────────────── Quarantine artifacts ─────────────────────────

/// A quarantine artifact created (or promoted) by the current repair call,
/// with its content recorded for later verification.
#[derive(Debug, Clone)]
pub(crate) struct CapturedQuarantine {
    pub path: PathBuf,
    pub content: Vec<u8>,
    pub origin: ArtifactOrigin,
}

impl CapturedQuarantine {
    fn verified(&self) -> VerifiedQuarantine {
        VerifiedQuarantine {
            path: self.path.clone(),
            length: self.content.len() as u64,
            sha256: sha256_hex_bytes(&self.content),
            origin: self.origin,
        }
    }
}

/// `(<part>, <final>)` quarantine names for `store`: `<store>.quarantine-<unix_ms>`
/// and the same with a `.part` suffix. The timestamp is bumped until both names
/// are free so attempts never overwrite earlier artifacts.
fn fresh_quarantine_paths(store: &Path) -> (PathBuf, PathBuf) {
    let file_name = store
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "store".to_string());
    let parent = store
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut ts = unix_millis_now();
    loop {
        let final_path = parent.join(format!("{file_name}.quarantine-{ts}"));
        let part_path = parent.join(format!("{file_name}.quarantine-{ts}.part"));
        if !final_path.exists() && !part_path.exists() {
            return (part_path, final_path);
        }
        ts += 1;
    }
}

fn unix_millis_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

/// List every quarantine artifact belonging to `store` (final names and
/// `.part` leftovers), sorted by path.
pub(crate) fn list_quarantine_artifacts(store: &Path) -> Vec<PathBuf> {
    let file_name = match store.file_name() {
        Some(name) => name.to_string_lossy().into_owned(),
        None => return Vec::new(),
    };
    let prefix = format!("{file_name}.quarantine-");
    let parent = store
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut found: Vec<PathBuf> = match std::fs::read_dir(parent) {
        Ok(entries) => entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .map(|n| n.to_string_lossy().starts_with(&prefix))
                    .unwrap_or(false)
            })
            .collect(),
        Err(_) => Vec::new(),
    };
    found.sort();
    found
}

fn is_part(path: &Path) -> bool {
    path.extension().map(|e| e == "part").unwrap_or(false)
}

/// Capture the invalid `tail` into a fresh quarantine artifact.
///
/// Write the `.part` file → content `sync_all` → directory fsync → rename to
/// the final name → directory fsync. Only after the final fsync does the
/// artifact count as complete preservation evidence.
pub(crate) fn capture_tail(store: &Path, tail: &[u8]) -> std::io::Result<CapturedQuarantine> {
    let (part_path, final_path) = fresh_quarantine_paths(store);
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    let mut file = open_secure(&part_path, &mut options)?;
    file.write_all(tail)?;
    file.sync_all()?;
    drop(file);
    sync_parent_dir(store);
    std::fs::rename(&part_path, &final_path)?;
    sync_parent_dir(store);
    Ok(CapturedQuarantine {
        path: final_path,
        content: tail.to_vec(),
        origin: ArtifactOrigin::CurrentInvocation,
    })
}

/// Promote a discovered `.part` that byte-equals `tail`: fresh content
/// `sync_all` (re-establishing durability), rename to the final name, and
/// directory fsync.
fn promote_part(part: &Path, content: &[u8]) -> std::io::Result<CapturedQuarantine> {
    let final_path = part.with_extension(""); // strips ".part"
    if final_path.exists() {
        // Never overwrite an existing artifact (no silent deletion rule).
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "quarantine target already exists",
        ));
    }
    let mut options = OpenOptions::new();
    options.write(true);
    let file = open_secure(part, &mut options)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(part, &final_path)?;
    sync_parent_dir(&final_path);
    Ok(CapturedQuarantine {
        path: final_path,
        content: content.to_vec(),
        origin: ArtifactOrigin::PromotedPart,
    })
}

/// Append a growth delta to an existing quarantine artifact and re-sync it.
/// The artifact stays complete only after the delta's `sync_all` and record
/// update.
pub(crate) fn append_delta(cap: &mut CapturedQuarantine, delta: &[u8]) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.append(true);
    let mut file = open_secure(&cap.path, &mut options)?;
    file.write_all(delta)?;
    file.sync_all()?;
    cap.content.extend_from_slice(delta);
    Ok(())
}

/// Two-tier artifact classification.
///
/// Returns `(complete, unverified)`: the lists are disjoint and exhaustive
/// over the store's quarantine directory. Only `complete` counts as
/// preservation evidence; `unverified` entries are retained (never deleted)
/// and reported with a reason.
pub(crate) fn classify_artifacts(
    store: &Path,
    current: &[CapturedQuarantine],
    expected_tail: Option<&[u8]>,
) -> (Vec<VerifiedQuarantine>, Vec<UnverifiedQuarantine>) {
    let mut complete = Vec::new();
    let mut unverified = Vec::new();

    for path in list_quarantine_artifacts(store) {
        // 1. Artifact captured by this invocation: re-read and verify against
        //    the recorded capture (length + content hash).
        if let Some(cap) = current.iter().find(|c| c.path == path) {
            match std::fs::read(&path) {
                Ok(bytes)
                    if bytes.len() == cap.content.len()
                        && sha256_hex_bytes(&bytes) == sha256_hex_bytes(&cap.content) =>
                {
                    complete.push(cap.verified());
                }
                Ok(_) => unverified.push(UnverifiedQuarantine {
                    path,
                    reason: UnverifiedReason::ExternalModification,
                }),
                Err(_) => unverified.push(UnverifiedQuarantine {
                    path,
                    reason: UnverifiedReason::ExternalModification,
                }),
            }
            continue;
        }

        // 2. Discovered `.part` leftovers.
        if is_part(&path) {
            let bytes = match std::fs::read(&path) {
                Ok(bytes) => bytes,
                Err(_) => {
                    unverified.push(UnverifiedQuarantine {
                        path,
                        reason: UnverifiedReason::SyncUnknown,
                    });
                    continue;
                }
            };
            match expected_tail {
                Some(tail) if bytes.as_slice() == tail => match promote_part(&path, &bytes) {
                    Ok(cap) => complete.push(cap.verified()),
                    Err(_) => unverified.push(UnverifiedQuarantine {
                        path,
                        reason: UnverifiedReason::SyncUnknown,
                    }),
                },
                Some(tail) if bytes.len() < tail.len() && tail.starts_with(bytes.as_slice()) => {
                    unverified.push(UnverifiedQuarantine {
                        path,
                        reason: UnverifiedReason::PartialWrite,
                    });
                }
                Some(_) => unverified.push(UnverifiedQuarantine {
                    path,
                    reason: UnverifiedReason::ContentMismatch,
                }),
                None => unverified.push(UnverifiedQuarantine {
                    path,
                    reason: UnverifiedReason::SyncUnknown,
                }),
            }
            continue;
        }

        // 3. Discovered final-named artifact from a prior invocation: the
        //    final name implies the content sync, rename, and directory fsync
        //    held; verify readable, re-sync, and
        //    record length + hash at discovery.
        match std::fs::read(&path) {
            Ok(bytes) => {
                let re_synced = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&path)
                    .and_then(|f| f.sync_all());
                if re_synced.is_ok() {
                    complete.push(VerifiedQuarantine {
                        length: bytes.len() as u64,
                        sha256: sha256_hex_bytes(&bytes),
                        path,
                        origin: ArtifactOrigin::PriorInvocation,
                    });
                } else {
                    unverified.push(UnverifiedQuarantine {
                        path,
                        reason: UnverifiedReason::ExternalModification,
                    });
                }
            }
            Err(_) => unverified.push(UnverifiedQuarantine {
                path,
                reason: UnverifiedReason::ExternalModification,
            }),
        }
    }

    (complete, unverified)
}

// ─────────────────────────── Repair engine ────────────────────────────────

/// Test-injection points for the repair loop (fault-injection tests only).
#[derive(Debug, Clone, Copy)]
pub(crate) enum RepairEvent {
    /// Fired immediately before each validation cycle, with the 1-based
    /// cycle number. Tests use this to inject external writers.
    BeforeValidation {
        #[allow(dead_code)] // read by the RA race tests
        cycle: usize,
    },
}

/// Count JSONL lines in a byte region (used for `entries_removed`).
fn count_lines(region: &[u8]) -> u64 {
    if region.is_empty() {
        return 0;
    }
    let newlines = region.iter().filter(|&&b| b == b'\n').count() as u64;
    if region[region.len() - 1] == b'\n' {
        newlines
    } else {
        newlines + 1
    }
}

/// Capture the invalid tail, preferring promotion of a discovered `.part`
/// that byte-equals it (crash-recovery state).
fn capture_or_promote(store: &Path, tail: &[u8]) -> Result<CapturedQuarantine, PersistenceError> {
    for path in list_quarantine_artifacts(store) {
        if is_part(&path) {
            if let Ok(bytes) = std::fs::read(&path) {
                if bytes == tail {
                    return promote_part(&path, &bytes).map_err(Into::into);
                }
            }
        }
    }
    capture_tail(store, tail).map_err(Into::into)
}

fn island_entries(scan: &ScanResult, root: usize) -> Vec<AuditEntry> {
    scan.lines[root..]
        .iter()
        .filter(|l| l.role == LineRole::Island)
        .map(|l| l.entry.clone())
        .collect()
}

/// `true` when the store's first line parses as an entry that does not start
/// at genesis: the head lines were deleted (or the file replaced). Repair
/// must refuse such a store: truncating would destroy the remaining evidence
/// and re-rooting would silently rewrite history.
fn head_is_missing(bytes: &[u8]) -> bool {
    let end = bytes
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(bytes.len());
    match serde_json::from_slice::<AuditEntry>(&bytes[..end]) {
        Ok(entry) => entry.seq != 0 || !entry.previous_hash.is_empty(),
        // Unparseable first line: an ordinary torn write, repairable.
        Err(_) => false,
    }
}

fn head_missing_error() -> PersistenceError {
    PersistenceError::Store(
        "audit store head is missing (first line is not the genesis entry); \
         restore the store before repairing"
            .to_string(),
    )
}

/// Explicit repair (the only operation that may mutate store bytes).
///
/// * Healthy/missing store → no-op report; quarantine artifacts are still
///   classified (never deleted).
/// * Conflict island → [`PersistenceError::ConflictUnresolved`] (repair is
///   not the conflict tool; no mutation).
/// * Corruption → scan, quarantine capture, then up to
///   [`MAX_REPAIR_ATTEMPTS`] validation cycles; truncation is
///   reachable only through a passing validation. Exhaustion aborts with
///   [`PersistenceError::RepairRace`] having performed zero destructive
///   store operations.
pub(crate) fn repair_store(
    store: &Path,
    mut hook: Option<&mut dyn FnMut(RepairEvent)>,
) -> Result<RestoreReport, PersistenceError> {
    // Scan the store.
    let bytes = read_store(store)?.unwrap_or_default();
    let scan = scan_bytes(&bytes);

    match scan.state {
        ScanState::Missing | ScanState::Healthy => {
            let (complete, unverified) = classify_artifacts(store, &[], None);
            Ok(RestoreReport {
                truncated_at: scan.file_len,
                entries_removed: 0,
                quarantines: complete,
                unverified,
            })
        }
        ScanState::Conflicted { root } => Err(PersistenceError::ConflictUnresolved {
            conflicts: island_entries(&scan, root),
        }),
        ScanState::Corrupt { mut at } => {
            if at == 0 && head_is_missing(&bytes) {
                return Err(head_missing_error());
            }
            let mut prefix_hash = sha256_hex_bytes(&bytes[..at as usize]);
            let mut tail_capture = bytes[at as usize..].to_vec();
            let mut current: Vec<CapturedQuarantine> = Vec::new();
            let mut quarantine = capture_or_promote(store, &tail_capture)?;
            current.push(quarantine.clone());
            let mut cycle: usize = 0;

            loop {
                if cycle >= MAX_REPAIR_ATTEMPTS {
                    // Abort: zero destructive store operations have run
                    // Truncation is unreachable without a passing validation.
                    let (complete, unverified) =
                        classify_artifacts(store, &current, Some(&tail_capture));
                    return Err(PersistenceError::RepairRace {
                        attempts: cycle,
                        last_offset: at,
                        complete,
                        unverified,
                    });
                }
                cycle += 1;
                if let Some(hook) = hook.as_deref_mut() {
                    hook(RepairEvent::BeforeValidation { cycle });
                }

                // Re-read the store for this validation cycle.
                let now = match read_store(store)? {
                    Some(now) => now,
                    None => {
                        // Store vanished externally: nothing to repair.
                        let (complete, unverified) = classify_artifacts(store, &current, None);
                        return Ok(RestoreReport {
                            truncated_at: 0,
                            entries_removed: 0,
                            quarantines: complete,
                            unverified,
                        });
                    }
                };

                // Validate BOTH post-images: the store prefix [0, at)
                // against the scan and the store tail [at, EOF) against the capture.
                let prefix_ok = now.len() >= at as usize
                    && sha256_hex_bytes(&now[..at as usize]) == prefix_hash;
                if !prefix_ok {
                    // Prefix mutated: full restart under a fresh quarantine
                    // name; prior artifacts stay retained and reported.
                    match restart_capture(
                        store,
                        &current,
                        &mut at,
                        &mut prefix_hash,
                        &mut tail_capture,
                    )? {
                        Restart::Continue(q) => {
                            current.push(q.clone());
                            quarantine = q;
                            continue;
                        }
                        Restart::Done(report) => return Ok(report),
                        Restart::Conflict(conflicts) => {
                            return Err(PersistenceError::ConflictUnresolved { conflicts })
                        }
                    }
                }

                let now_tail = &now[at as usize..];
                if now_tail == tail_capture.as_slice() {
                    // Exact match → truncation.
                    {
                        let mut options = OpenOptions::new();
                        options.write(true);
                        let file = open_secure(store, &mut options)?;
                        file.set_len(at)?;
                        file.sync_all()?;
                    }
                    // Re-verify after truncation.
                    let post = scan_store(store)?;
                    let entries_removed = count_lines(&tail_capture);
                    let (complete, unverified) = classify_artifacts(store, &current, None);
                    match post.state {
                        ScanState::Corrupt { .. } => {
                            return Err(PersistenceError::RepairRequired {
                                detail: "store still invalid after truncation".to_string(),
                            });
                        }
                        ScanState::Healthy | ScanState::Missing | ScanState::Conflicted { .. } => {
                            // Publish the report. A remaining conflict island
                            // (if any) stays detectable via `conflicts()`/`verify()`.
                            return Ok(RestoreReport {
                                truncated_at: at,
                                entries_removed,
                                quarantines: complete,
                                unverified,
                            });
                        }
                    }
                } else if now_tail.starts_with(&tail_capture) {
                    // Tail-only growth → delta-recapture: append the delta to
                    // the existing quarantine artifact and re-sync it.
                    let delta = now_tail[tail_capture.len()..].to_vec();
                    append_delta(&mut quarantine, &delta)?;
                    // Keep the invocation's capture in step with the artifact
                    // so the final report verifies the delta-extended content
                    // instead of flagging it as an external modification.
                    if let Some(cap) = current.iter_mut().find(|c| c.path == quarantine.path) {
                        cap.content.clone_from(&quarantine.content);
                    }
                    tail_capture = quarantine.content.clone();
                    continue;
                } else {
                    // Non-append tail change: full restart.
                    match restart_capture(
                        store,
                        &current,
                        &mut at,
                        &mut prefix_hash,
                        &mut tail_capture,
                    )? {
                        Restart::Continue(q) => {
                            current.push(q.clone());
                            quarantine = q;
                            continue;
                        }
                        Restart::Done(report) => return Ok(report),
                        Restart::Conflict(conflicts) => {
                            return Err(PersistenceError::ConflictUnresolved { conflicts })
                        }
                    }
                }
            }
        }
    }
}

enum Restart {
    /// Fresh capture created; loop continues under the new quarantine name.
    Continue(CapturedQuarantine),
    /// Store became healthy/missing externally: publish a no-op report.
    Done(RestoreReport),
    /// Store became conflicted: repair refuses to act.
    Conflict(Vec<AuditEntry>),
}

/// Full restart after a failed validation: re-scan and capture under a fresh
/// quarantine name, retaining all prior-attempt artifacts.
fn restart_capture(
    store: &Path,
    current: &[CapturedQuarantine],
    at: &mut u64,
    prefix_hash: &mut String,
    tail_capture: &mut Vec<u8>,
) -> Result<Restart, PersistenceError> {
    let fresh_bytes = read_store(store)?.unwrap_or_default();
    let fresh = scan_bytes(&fresh_bytes);
    match fresh.state {
        ScanState::Corrupt { at: at2 } => {
            if at2 == 0 && head_is_missing(&fresh_bytes) {
                return Err(head_missing_error());
            }
            *at = at2;
            *prefix_hash = sha256_hex_bytes(&fresh_bytes[..at2 as usize]);
            *tail_capture = fresh_bytes[at2 as usize..].to_vec();
            let q = capture_or_promote(store, tail_capture)?;
            Ok(Restart::Continue(q))
        }
        ScanState::Healthy | ScanState::Missing => {
            let (complete, unverified) = classify_artifacts(store, current, None);
            Ok(Restart::Done(RestoreReport {
                truncated_at: fresh.file_len,
                entries_removed: 0,
                quarantines: complete,
                unverified,
            }))
        }
        ScanState::Conflicted { root } => Ok(Restart::Conflict(island_entries(&fresh, root))),
    }
}

/// Atomically rewrite the store with `new_bytes` (conflict `Discard` only).
///
/// Temp file → content sync → rename over the store → directory fsync, so a
/// crash leaves either the old or the new store, never a torn mix.
pub(crate) fn rewrite_store(store: &Path, new_bytes: &[u8]) -> std::io::Result<()> {
    let file_name = store
        .file_name()
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "rewrite target must include a file name",
            )
        })?
        .to_string_lossy()
        .into_owned();
    let parent = store
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp = parent.join(format!(".{file_name}.rewrite-{}.tmp", std::process::id()));
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    let mut file = open_secure(&tmp, &mut options)?;
    file.write_all(new_bytes)?;
    file.sync_all()?;
    drop(file);
    if let Err(err) = std::fs::rename(&tmp, store) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    sync_parent_dir(store);
    Ok(())
}

/// Append one serialized JSONL line to the store, creating it if needed.
///
/// When `sync` is set the file is `sync_all`ed before returning, which is
/// what promotes an entry from `Written` to `Durable`.
pub(crate) fn append_line(path: &Path, line: &[u8], sync: bool) -> std::io::Result<u64> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    let mut file = open_secure(path, &mut options)?;
    file.write_all(line)?;
    let end = file.stream_position()?;
    if sync {
        file.sync_all()?;
    }
    Ok(end)
}

/// Byte offset after appending (used by store-backed appends); also syncs the
/// parent directory on Unix so a newly created store file is durable.
pub(crate) fn append_line_durable_dir(
    path: &Path,
    line: &[u8],
    sync: bool,
) -> std::io::Result<u64> {
    let existed = path.exists();
    let end = append_line(path, line, sync)?;
    if !existed {
        sync_parent_dir(path);
    }
    Ok(end)
}

/// Parent-directory sync where the platform exposes it (Unix); no-op
/// elsewhere, matching `governance_support::sync_parent_directory`.
pub(crate) fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}
