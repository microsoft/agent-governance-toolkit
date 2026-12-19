// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Append-only hash-chain audit log with SHA-256 integrity verification.

use crate::audit_store::{
    append_line_durable_dir, capture_tail, entry_hash, read_store, repair_store, rewrite_store,
    scan_bytes, LineRole, SidecarLock,
};
use crate::skill_audit::{
    build_skill_audit_metadata, SkillAuditMetadata, TrustedSkillMetadataSource,
};
use crate::types::{AuditEntry, AuditFilter};
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom};
use std::ops::{Deref, DerefMut};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

pub use crate::audit_store::{
    ArtifactOrigin, ConflictResolution, EntryStatus, NotAllocatedReason, PersistenceError,
    PersistenceMode, RestoreReport, StoreOptions, UnverifiedQuarantine, UnverifiedReason,
    VerifiedQuarantine,
};

/// Hash bridge for the store module (single canonical implementation).
pub(crate) fn compute_hash_for_store(entry: &AuditEntry) -> String {
    compute_hash(entry)
}

/// Append-only hash-chained audit logger.
///
/// Metadata-free entries retain the legacy `seq|timestamp|agent_id|action|decision|prev_hash`
/// encoding. Skill-aware entries use a separate length-prefixed hash version that also
/// covers the skill metadata.
///
/// By default the logger is memory-only (no persistence). [`AuditLogger::with_store`]
/// attaches a persistent JSONL store with cross-process locking, explicit
/// `flush()`/`repair()`/`close()` operations, and fail-closed verification.
pub struct AuditLogger {
    state: Mutex<AuditState>,
    max_entries: Option<usize>,
    /// `None` = memory-only (the default). `Some` = persistent store.
    persistence: Option<PersistenceConfig>,
    /// Unix-millis instant before which the store lock is not retried after
    /// a failed acquisition, so one held lock cannot stall every call.
    lock_retry_at: AtomicU64,
    /// Current backoff for failed lock acquisitions, in milliseconds.
    lock_backoff: AtomicU64,
}

/// Configuration of an attached persistent store.
struct PersistenceConfig {
    path: PathBuf,
    options: StoreOptions,
}

/// State mutex guard that latches the fail-closed poison flags when the
/// holding thread panics mid-update.
///
/// `std::sync::Mutex` poisoning is sticky: once panicked, every later
/// `lock()` returns `Err` for the mutex's lifetime. Latching on that `Err`
/// would re-fault the state forever and make `verify()` unrecoverable, so
/// the latch is recorded here — at panic time — and a re-acquisition after
/// a completed re-anchor trusts the rebuilt state again.
struct StateGuard<'a> {
    inner: MutexGuard<'a, AuditState>,
    /// Only persistent loggers have a store to re-anchor from, so only they
    /// latch the poison flags. A memory-only logger keeps verifying the
    /// chain it actually holds, even when an unrelated panic unwinds through
    /// a `Drop` that logs.
    persistent: bool,
    /// Whether the thread was already panicking when this guard was taken.
    /// A `Drop` that logs during an unrelated unwind must not latch the state:
    /// only a panic that starts while the guard is held is an interrupted
    /// critical section.
    panicking_on_entry: bool,
}

impl Deref for StateGuard<'_> {
    type Target = AuditState;

    fn deref(&self) -> &AuditState {
        &self.inner
    }
}

impl DerefMut for StateGuard<'_> {
    fn deref_mut(&mut self) -> &mut AuditState {
        &mut self.inner
    }
}

impl Drop for StateGuard<'_> {
    fn drop(&mut self) {
        // True only while unwinding from a panic that occurred while this
        // guard was held: the half-updated state is untrusted until the
        // next operation that takes the sidecar lock re-anchors it from the store. Memory-only
        // states have no re-anchor path, so they are never latched.
        if self.persistent && !self.panicking_on_entry && std::thread::panicking() {
            self.inner.faulted = true;
            self.inner.needs_re_anchor = true;
        }
    }
}

struct AuditState {
    entries: Vec<AuditEntry>,
    seam_hash: Option<String>,
    /// Sequence number the next appended entry receives. Kept separately from
    /// `entries.len()` so windowed loads, evictions, and conflict removals
    /// never reuse a sequence number (the store's chain check requires
    /// strictly increasing `seq`).
    next_seq: u64,
    /// `(hash, seq)` of the last entry confirmed present in the store file.
    /// Independent of the memory window so delta reads can validate links
    /// even after eviction. `None` = nothing on disk yet.
    disk_tip: Option<(String, u64)>,
    /// Highest `seq` written to the store file (prefix watermark).
    on_disk_up_to: Option<u64>,
    /// Highest `seq` confirmed by `sync_all` (prefix watermark).
    durable_up_to: Option<u64>,
    /// Byte offset after the last store byte this logger has verified or
    /// written; the starting point for delta reads.
    on_disk_end: u64,
    /// Derived conflict island (disk entries plus memory entries marked
    /// [`EntryStatus::Conflicted`]); empty when there is none.
    conflict_island: Vec<AuditEntry>,
    /// `Some(detail)` while store bytes are damaged: appends fail closed.
    store_broken: Option<String>,
    /// Number of in-memory entries not yet confirmed in the store file.
    /// Maintained incrementally so `log()` never re-scans the window.
    pending: usize,
    /// Set by a successful `close()`.
    closed: bool,
    /// Memory-only poison latch: `verify()` is permanently `false`.
    faulted: bool,
    /// Set when a poisoned state was revalidated away from the sidecar lock;
    /// the next operation holding that lock re-anchors from disk.
    needs_re_anchor: bool,
}

impl AuditState {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
            seam_hash: None,
            next_seq: 0,
            disk_tip: None,
            on_disk_up_to: None,
            durable_up_to: None,
            on_disk_end: 0,
            conflict_island: Vec::new(),
            store_broken: None,
            pending: 0,
            closed: false,
            faulted: false,
            needs_re_anchor: false,
        }
    }

    /// Status of an entry by `seq`, derived from the prefix watermarks.
    /// Returns `None` when `seq` is not part of the active chain (conflict
    /// island members are reported through `conflicts()`, not statuses).
    fn status_of(&self, seq: u64, persistent: bool) -> Option<EntryStatus> {
        if !self.entries.iter().any(|e| e.seq == seq) {
            return None;
        }
        if !persistent {
            return Some(EntryStatus::MemoryOnly);
        }
        // Fail-closed: while store bytes are damaged no entry counts as
        // persisted, regardless of earlier watermark state.
        if self.store_broken.is_some() {
            return Some(EntryStatus::Pending);
        }
        if self.durable_up_to.map(|d| seq <= d).unwrap_or(false) {
            Some(EntryStatus::Durable)
        } else if self.on_disk_up_to.map(|o| seq <= o).unwrap_or(false) {
            Some(EntryStatus::Written)
        } else {
            Some(EntryStatus::Pending)
        }
    }

    /// Number of entries not yet confirmed present in the store file.
    fn pending_count(&self, persistent: bool) -> usize {
        if !persistent {
            return 0;
        }
        if self.store_broken.is_some() {
            // Fail-closed: nothing counts as persisted while damaged.
            return self.entries.len();
        }
        debug_assert_eq!(
            self.pending,
            self.entries
                .iter()
                .filter(|e| !self.on_disk_up_to.map(|o| e.seq <= o).unwrap_or(false))
                .count(),
            "pending counter drifted from the window"
        );
        self.pending
    }

    /// The active chain's last entry hash (or the seam after eviction).
    fn tip_hash(&self) -> String {
        self.entries
            .last()
            .map(|e| e.hash.clone())
            .or_else(|| self.seam_hash.clone())
            .unwrap_or_default()
    }

    /// Evict the oldest entries beyond `max`, retaining the last evicted
    /// entry's hash as the seam so `verify()` can re-anchor the surviving
    /// chain.
    ///
    /// For persistent loggers eviction stops at the persisted prefix: an
    /// entry that is not yet in the store file must never be dropped from the
    /// window (it would be lost silently). The window may therefore exceed
    /// `max` during a store outage and shrinks again once entries are
    /// persisted.
    fn evict_overflow(&mut self, max: usize, persistent: bool) {
        if self.entries.len() <= max {
            return;
        }
        let overflow = self.entries.len() - max;
        let evict_count = if persistent {
            let up_to = self.on_disk_up_to;
            self.entries[..overflow]
                .iter()
                .take_while(|e| up_to.map(|u| e.seq <= u).unwrap_or(false))
                .count()
        } else {
            overflow
        };
        if evict_count > 0 {
            self.seam_hash = Some(self.entries[evict_count - 1].hash.clone());
            self.entries.drain(..evict_count);
        }
    }
}

impl AuditLogger {
    /// Default maximum entries when no explicit limit is provided.
    const DEFAULT_MAX_ENTRIES: usize = 100_000;
    /// First backoff after a failed store-lock acquisition.
    const INITIAL_LOCK_BACKOFF_MS: u64 = 1_000;
    /// Cap on the lock backoff.
    const MAX_LOCK_BACKOFF_MS: u64 = 60_000;

    /// Create an empty audit logger with a default entry limit.
    ///
    /// Memory-only: nothing is persisted (the default mode).
    pub fn new() -> Self {
        Self {
            state: Mutex::new(AuditState::new()),
            max_entries: Some(Self::DEFAULT_MAX_ENTRIES),
            persistence: None,
            lock_retry_at: AtomicU64::new(0),
            lock_backoff: AtomicU64::new(Self::INITIAL_LOCK_BACKOFF_MS),
        }
    }

    /// Create an audit logger that retains at most `max` entries,
    /// evicting the oldest when the limit is exceeded.
    pub fn with_max_entries(max: usize) -> Self {
        Self {
            state: Mutex::new(AuditState::new()),
            max_entries: Some(max),
            persistence: None,
            lock_retry_at: AtomicU64::new(0),
            lock_backoff: AtomicU64::new(Self::INITIAL_LOCK_BACKOFF_MS),
        }
    }

    /// Create an audit logger backed by a persistent JSONL store at `path`.
    ///
    /// The store is fully verified on open. A damaged store opens
    /// fail-closed: entries stay in memory as `Pending`, appends do not touch
    /// the bytes, and [`verify`](Self::verify) returns `false` until
    /// [`repair`](Self::repair) runs. Set [`StoreOptions::strict_open`] to
    /// make opening fail instead. The sidecar lock file `<path>.lock` is
    /// created on first use and never deleted; both files are created
    /// owner-only (`0600`) on Unix, symlinked paths are refused, and lock
    /// acquisition is bounded (it cannot block forever on a stale holder).
    pub fn with_store<P: AsRef<std::path::Path>>(path: P) -> Result<Self, PersistenceError> {
        Self::with_store_and_options(path, None, StoreOptions::default())
    }

    /// [`with_store`](Self::with_store) with an explicit entry window.
    pub fn with_store_and_max_entries<P: AsRef<std::path::Path>>(
        path: P,
        max: usize,
    ) -> Result<Self, PersistenceError> {
        Self::with_store_and_options(path, Some(max), StoreOptions::default())
    }

    /// [`with_store`](Self::with_store) with an entry window and store options.
    pub fn with_store_and_options<P: AsRef<std::path::Path>>(
        path: P,
        max: Option<usize>,
        options: StoreOptions,
    ) -> Result<Self, PersistenceError> {
        let path = path.as_ref();
        // Reject traversal components, matching `trust::persist_path`.
        if path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(PersistenceError::Store(
                "audit store path must not contain '..'".to_string(),
            ));
        }
        if path.as_os_str().is_empty() {
            return Err(PersistenceError::Store(
                "audit store path must not be empty".to_string(),
            ));
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|err| {
                    PersistenceError::Store(format!(
                        "cannot create audit store directory '{}': {err}",
                        parent.display()
                    ))
                })?;
            }
        }
        for guarded in [path.to_path_buf(), crate::audit_store::lock_path(path)] {
            crate::audit_store::reject_symlink(&guarded)
                .map_err(|err| PersistenceError::Store(err.to_string()))?;
        }

        let config = PersistenceConfig {
            path: path.to_path_buf(),
            options,
        };
        let mut state = AuditState::new();
        {
            let _guard =
                SidecarLock::acquire(&config.path, config.options.lock_timeout).map_err(|err| {
                    PersistenceError::Store(format!("cannot lock audit store: {err}"))
                })?;
            Self::load_disk_state(
                &config,
                &mut state,
                max.unwrap_or(Self::DEFAULT_MAX_ENTRIES),
                false,
            )?;
        }
        if config.options.strict_open {
            if let Some(detail) = state.store_broken.clone() {
                return Err(PersistenceError::RepairRequired { detail });
            }
            if !state.conflict_island.is_empty() {
                return Err(PersistenceError::ConflictUnresolved {
                    conflicts: Self::sorted(&state.conflict_island),
                });
            }
        }

        Ok(Self {
            state: Mutex::new(state),
            max_entries: max.or(Some(Self::DEFAULT_MAX_ENTRIES)),
            persistence: Some(config),
            lock_retry_at: AtomicU64::new(0),
            lock_backoff: AtomicU64::new(Self::INITIAL_LOCK_BACKOFF_MS),
        })
    }

    /// Rebuild the in-memory window from a full chain (disk entries plus any
    /// still-chainable pending entries), re-anchoring the seam. The store keeps
    /// full history, so only the newest `max` entries live in memory - except
    /// that entries not yet in the store file are never evicted.
    fn apply_window(chain: Vec<AuditEntry>, max: usize, state: &mut AuditState) {
        let overflow = chain.len().saturating_sub(max);
        let up_to = state.on_disk_up_to;
        let evict_count = chain[..overflow]
            .iter()
            .take_while(|e| up_to.map(|u| e.seq <= u).unwrap_or(false))
            .count();
        // The seam is the last evicted entry's hash. Deriving it from the
        // first surviving entry would lose it when the whole window is
        // evicted (max == 0), breaking the chain across a restart.
        state.seam_hash = (evict_count > 0).then(|| chain[evict_count - 1].hash.clone());
        state.entries = chain.into_iter().skip(evict_count).collect();
    }

    /// Read the store and rebuild the in-memory view: chain window, conflict
    /// island, pending revalidation, watermarks, and latches. Callers must hold
    /// the sidecar lock.
    ///
    /// * `shrink_ok` — set by `repair()` and `resolve_conflicts(Discard)`, whose
    ///   own validated operations legitimately shorten the store. Without it, a
    ///   file shorter than the recorded end offset is external truncation and
    ///   fails closed.
    ///
    /// Classification of current memory entries against the fresh disk view:
    ///
    /// * present on disk (same `seq` + `hash`) → represented by the disk chain;
    /// * `seq` at or below the accepted tip but absent → fork → conflict island;
    /// * above the accepted tip → pending, revalidated by chain walking; the
    ///   first non-linking pending and everything after it join the island.
    fn load_disk_state(
        config: &PersistenceConfig,
        state: &mut AuditState,
        max: usize,
        shrink_ok: bool,
    ) -> Result<(), PersistenceError> {
        let old_end = state.on_disk_end;
        let had_data = state.disk_tip.is_some() || old_end > 0;
        let bytes = match read_store(&config.path) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                if had_data {
                    return Err(PersistenceError::Store(
                        "audit store file was removed externally".to_string(),
                    ));
                }
                Vec::new() // fresh store: treat as an empty file
            }
            Err(err) => {
                return Err(PersistenceError::Store(format!(
                    "cannot read audit store: {err}"
                )))
            }
        };
        if (bytes.len() as u64) < old_end && !shrink_ok {
            return Err(PersistenceError::Store(format!(
                "audit store truncated externally (recorded {old_end} bytes, found {})",
                bytes.len()
            )));
        }

        let scan = scan_bytes(&bytes);
        let corrupt_at = match scan.state {
            crate::audit_store::ScanState::Corrupt { at } => Some(at),
            _ => None,
        };
        let mut chain: Vec<AuditEntry> = Vec::new();
        let mut disk_island: Vec<AuditEntry> = Vec::new();
        for line in &scan.lines {
            match line.role {
                crate::audit_store::LineRole::Accepted => chain.push(line.entry.clone()),
                crate::audit_store::LineRole::Island => disk_island.push(line.entry.clone()),
            }
        }

        // Re-classify the current memory chain against the fresh disk view.
        // Index by (seq, hash) once: linear searches over the whole disk
        // chain per memory entry made repair/resolve O(window x chain)
        // while holding the store lock.
        let mem_entries = std::mem::take(&mut state.entries);
        let prior_island = std::mem::take(&mut state.conflict_island);
        let disk_last = chain.last().cloned();
        let chain_set: std::collections::HashSet<(u64, String)> =
            chain.iter().map(|e| (e.seq, e.hash.clone())).collect();
        let mut island: Vec<AuditEntry> = disk_island;
        let mut island_set: std::collections::HashSet<(u64, String)> =
            island.iter().map(|e| (e.seq, e.hash.clone())).collect();
        for e in prior_island {
            let key = (e.seq, e.hash.clone());
            if !chain_set.contains(&key) && !island_set.contains(&key) {
                island_set.insert(key);
                island.push(e);
            }
        }

        let mut pending_entries: Vec<AuditEntry> = Vec::new();
        for e in mem_entries {
            if chain_set.contains(&(e.seq, e.hash.clone())) {
                continue; // already represented on disk
            }
            if disk_last.as_ref().map(|l| e.seq <= l.seq).unwrap_or(false) {
                island.push(e); // same seq on disk with different content: fork
            } else {
                pending_entries.push(e);
            }
        }

        // Revalidate pending entries in chain order against the accepted tip.
        let mut expected: Option<(String, u64)> =
            disk_last.as_ref().map(|l| (l.hash.clone(), l.seq));
        let mut forked = false;
        let mut chainable: Vec<AuditEntry> = Vec::new();
        for p in pending_entries {
            if forked {
                island.push(p);
                continue;
            }
            let link_ok = match &expected {
                Some((hash, seq)) => p.previous_hash == *hash && seq.checked_add(1) == Some(p.seq),
                // No disk chain: only a true genesis can be the first line
                // of a (possibly emptied) store. A seam from an evicted prefix
                // that is no longer on disk is stale: treating such an entry
                // as chainable would write a non-genesis first line and make
                // the next open fail closed. Fork it into the island instead.
                None => p.seq == 0 && p.previous_hash.is_empty(),
            };
            if link_ok {
                expected = Some((p.hash.clone(), p.seq));
                chainable.push(p);
            } else {
                forked = true;
                island.push(p);
            }
        }
        chain.extend(chainable);

        // Publish the rebuilt view.
        state.disk_tip = disk_last.map(|l| (l.hash, l.seq));
        state.on_disk_up_to = state.disk_tip.as_ref().map(|(_, seq)| *seq);
        // Reloaded bytes count as durable.
        state.durable_up_to = state.on_disk_up_to;
        state.on_disk_end = match corrupt_at {
            Some(at) => at, // stop before unverified damage
            None => bytes.len() as u64,
        };
        let (next_seq, seq_overflow) = match chain.last().map(|e| e.seq.checked_add(1)) {
            Some(Some(next)) => (next, None),
            // Sequence space exhausted: fail closed (appends stay pending).
            Some(None) => (
                0,
                Some("audit store sequence number overflow at u64::MAX".to_string()),
            ),
            None => (0, None),
        };
        state.next_seq = next_seq;
        state.conflict_island = island;
        state.store_broken = seq_overflow.or_else(|| {
            corrupt_at.map(|at| {
                format!("store bytes damaged starting at offset {at} (truncated or corrupt line)")
            })
        });
        // The state was fully rebuilt from the store: any poison latch from a
        // panicked critical section no longer applies.
        state.faulted = false;
        Self::apply_window(chain, max, state);
        // Recompute the incremental counter from the rebuilt window.
        state.pending = state
            .entries
            .iter()
            .filter(|e| !state.on_disk_up_to.map(|o| e.seq <= o).unwrap_or(false))
            .count();
        Ok(())
    }

    /// Append a new entry to the audit chain and return it.
    pub fn log(&self, agent_id: &str, action: &str, decision: &str) -> AuditEntry {
        self.log_with_skill_audit_metadata(agent_id, action, decision, None, None, None)
    }

    /// Fail-closed variant of [`log`](Self::log): returns an error when a
    /// persistent store is configured but the entry could not be written to
    /// it (lock unavailable, damaged store, unresolved conflict, or a write
    /// failure). A successful call means the bytes are written; they are
    /// synced only with `StoreOptions::fsync_each_write`.
    ///
    /// This method never leaves a record behind on failure and never skips
    /// the lock retry: while another process holds the store lock it waits
    /// up to `StoreOptions::lock_timeout` (5 s by default) before refusing,
    /// so latency-sensitive callers should size that timeout accordingly.
    /// Memory-only loggers always succeed, as with `log()`.
    ///
    /// Governance paths that must not proceed without an audit record should
    /// use this method through `AgentMeshClient::try_execute_with_governance`.
    pub fn try_log(
        &self,
        agent_id: &str,
        action: &str,
        decision: &str,
    ) -> Result<AuditEntry, PersistenceError> {
        let skill_audit_metadata = None;
        let (entry, failure) =
            self.log_inner(agent_id, action, decision, skill_audit_metadata, true);
        match failure {
            Some(err) => Err(err),
            None => Ok(entry),
        }
    }

    /// Preflight for fail-closed governance paths: fail if a configured
    /// store cannot currently accept an append (closed, damaged, conflicted,
    /// lock unavailable, or a pending backlog that cannot be drained).
    /// Buffered pending entries are drained first when possible. Memory-only
    /// loggers always pass. This check and the subsequent write are separate
    /// lock acquisitions, so an outage beginning between them is still
    /// reported by `try_log` itself.
    pub(crate) fn ensure_store_available(&self) -> Result<(), PersistenceError> {
        let Some(config) = self.persistence.as_ref() else {
            return Ok(());
        };
        // Fast closed check before taking the sidecar lock: waiting the full
        // lock timeout for a store that is already closed is wasted latency
        // and hides the real reason from the caller.
        if self.lock_state().closed {
            return Err(PersistenceError::Closed);
        }
        let _l0 =
            SidecarLock::acquire(&config.path, config.options.lock_timeout).map_err(|_| {
                PersistenceError::NotAllocated {
                    reason: NotAllocatedReason::Unavailable,
                }
            })?;
        let mut state = self.lock_state();
        if state.closed {
            return Err(PersistenceError::Closed);
        }
        // Mirror the write path: re-anchor, adopt external appends, and drain
        // buffered pending entries so a healthy store with pending records is not
        // reported unavailable.
        if state.pending > 0 && state.store_broken.is_none() && state.conflict_island.is_empty() {
            if let Err(detail) = sync_delta(config, &mut state, self.max_entries) {
                state.store_broken = Some(detail);
            }
        }
        if state.pending > 0 && state.store_broken.is_none() && state.conflict_island.is_empty() {
            let first_pending = state
                .entries
                .iter()
                .find(|e| !state.on_disk_up_to.map(|u| e.seq <= u).unwrap_or(false))
                .cloned();
            if let Some(entry) = first_pending {
                match append_entry_to_store(config, &mut state, &entry, true) {
                    Ok(true) => {
                        let _ = self.flush_locked(config, &mut state);
                    }
                    Ok(false) => {}
                    Err(detail) => state.store_broken = Some(detail),
                }
            }
        }
        if Self::prepare_append(config, &mut state, self.max_entries, self.window()) {
            return Ok(());
        }
        Err(if let Some(detail) = state.store_broken.clone() {
            PersistenceError::RepairRequired { detail }
        } else if !state.conflict_island.is_empty() {
            PersistenceError::ConflictUnresolved {
                conflicts: Self::sorted(&state.conflict_island),
            }
        } else {
            PersistenceError::NotAllocated {
                reason: NotAllocatedReason::Unavailable,
            }
        })
    }

    /// Append a skill-aware audit entry. Skill identity is taken only from the
    /// explicit trusted source; contexts are stored as hashes.
    pub fn log_with_skill_audit_metadata(
        &self,
        agent_id: &str,
        action: &str,
        decision: &str,
        trusted_source: Option<&TrustedSkillMetadataSource>,
        context_before: Option<&serde_json::Value>,
        context_after: Option<&serde_json::Value>,
    ) -> AuditEntry {
        let skill_audit_metadata =
            build_skill_audit_metadata(trusted_source, context_before, context_after);
        let (entry, _) = self.log_inner(agent_id, action, decision, skill_audit_metadata, false);
        entry
    }

    /// Lock the state mutex through [`StateGuard`], which latches the poison
    /// flags when a holder panics mid-update so `verify()` fails closed
    /// until re-anchoring. The re-anchor flag makes the next operation holding
    /// the sidecar lock rebuild the state from the store before trusting any
    /// watermark. Sticky std poisoning is absorbed here: the latch was
    /// already recorded by [`StateGuard::drop`] when the panic happened.
    fn lock_state(&self) -> StateGuard<'_> {
        let inner = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        StateGuard {
            inner,
            persistent: self.persistence.is_some(),
            panicking_on_entry: std::thread::panicking(),
        }
    }

    /// Window size for the in-memory chain.
    fn window(&self) -> usize {
        self.max_entries.unwrap_or(Self::DEFAULT_MAX_ENTRIES)
    }

    /// Grow the lock backoff after a failed acquisition and stop retrying
    /// the lock until it expires.
    fn back_off_lock(&self) {
        let backoff = self.lock_backoff.load(Ordering::Relaxed);
        self.lock_backoff.store(
            // Bound the backoff by the lock timeout: beyond that, callers are
            // better off actually trying the lock than refusing locally.
            backoff
                .saturating_mul(2)
                .min(Self::MAX_LOCK_BACKOFF_MS)
                .min(
                    self.persistence
                        .as_ref()
                        .map_or(Self::MAX_LOCK_BACKOFF_MS, |c| {
                            c.options
                                .lock_timeout
                                .as_millis()
                                .min(u128::from(Self::MAX_LOCK_BACKOFF_MS))
                                as u64
                        }),
                ),
            Ordering::Relaxed,
        );
        self.lock_retry_at
            .store(unix_millis_now().saturating_add(backoff), Ordering::Relaxed);
    }

    /// Build and hash an entry without changing state. The sequence number
    /// is only consumed when the entry is actually recorded by
    /// [`push_built_entry`], which lets fail-closed paths discard a refused
    /// entry without leaving a gap or a stale record.
    fn build_entry(
        state: &AuditState,
        agent_id: &str,
        action: &str,
        decision: &str,
        skill_audit_metadata: Option<SkillAuditMetadata>,
    ) -> AuditEntry {
        let mut entry = AuditEntry {
            seq: state.next_seq,
            timestamp: iso8601_now(),
            agent_id: agent_id.to_string(),
            action: action.to_string(),
            decision: decision.to_string(),
            previous_hash: state.tip_hash(),
            hash: String::new(),
            skill_audit_metadata,
        };
        entry.hash = compute_hash(&entry);
        entry
    }

    /// Record a built entry in the window, consuming its sequence number.
    /// `as_pending` is true for the infallible path (the write may not have
    /// succeeded) and false when the entry is already confirmed on disk.
    fn push_built_entry(
        state: &mut AuditState,
        entry: AuditEntry,
        persistent: bool,
        max_entries: Option<usize>,
        as_pending: bool,
    ) {
        state.next_seq = entry.seq.saturating_add(1);
        state.entries.push(entry);
        if as_pending && persistent {
            // commit_write clears this once the bytes are confirmed.
            state.pending += 1;
        }
        if let Some(max) = max_entries {
            state.evict_overflow(max, persistent);
        }
    }

    /// Build, record, and evict one entry. Shared by the store-backed and
    /// memory-only append paths.
    fn push_entry(
        state: &mut AuditState,
        persistent: bool,
        max_entries: Option<usize>,
        agent_id: &str,
        action: &str,
        decision: &str,
        skill_audit_metadata: Option<SkillAuditMetadata>,
    ) -> AuditEntry {
        let entry = Self::build_entry(state, agent_id, action, decision, skill_audit_metadata);
        Self::push_built_entry(state, entry.clone(), persistent, max_entries, true);
        entry
    }

    /// Implementation of `log` / `try_log`.
    ///
    /// Always returns the recorded entry (memory-only callers keep the
    /// infallible contract); `failure` is set when a persistent store could
    /// not durably accept the entry, which `try_log` surfaces as an error.
    fn log_inner(
        &self,
        agent_id: &str,
        action: &str,
        decision: &str,
        skill_audit_metadata: Option<SkillAuditMetadata>,
        fail_closed: bool,
    ) -> (AuditEntry, Option<PersistenceError>) {
        // Memory-only default: no store, no sidecar lock, no I/O.
        let Some(config) = self.persistence.as_ref() else {
            let mut state = self.lock_state();
            return (
                Self::push_entry(
                    &mut state,
                    false,
                    self.max_entries,
                    agent_id,
                    action,
                    decision,
                    skill_audit_metadata,
                ),
                None,
            );
        };

        if fail_closed {
            // A closed logger can be answered from state alone; taking the
            // sidecar lock first would waste the full lock timeout behind a
            // live holder and then still return NotAllocated. (The guard is
            // dropped before any sidecar acquisition, so lock order holds.)
            let closed = self.lock_state().closed;
            if closed {
                let state = self.lock_state();
                return (
                    Self::build_entry(&state, agent_id, action, decision, skill_audit_metadata),
                    Some(PersistenceError::Closed),
                );
            }
        }

        // Take the cross-process sidecar lock, then the state lock (that
        // order is never reversed in this file). While a failed acquisition
        // is backing off, the infallible path skips the lock entirely and
        // records the entry in memory as `Pending`: a held lock must not cost
        // the timeout on every governed call. The fail-closed path always
        // tries the lock so a freed lock is picked up immediately.
        if !fail_closed && unix_millis_now() < self.lock_retry_at.load(Ordering::Relaxed) {
            let mut state = self.lock_state();
            return (
                Self::push_entry(
                    &mut state,
                    true,
                    self.max_entries,
                    agent_id,
                    action,
                    decision,
                    skill_audit_metadata,
                ),
                None,
            );
        }
        let Ok(_l0) = SidecarLock::acquire(&config.path, config.options.lock_timeout) else {
            self.back_off_lock();
            let mut state = self.lock_state();
            return (
                if fail_closed {
                    // Build for the return value only; consume no sequence.
                    Self::build_entry(&state, agent_id, action, decision, skill_audit_metadata)
                } else {
                    Self::push_entry(
                        &mut state,
                        true,
                        self.max_entries,
                        agent_id,
                        action,
                        decision,
                        skill_audit_metadata,
                    )
                },
                fail_closed.then_some(PersistenceError::NotAllocated {
                    reason: NotAllocatedReason::Unavailable,
                }),
            );
        };
        self.lock_retry_at.store(0, Ordering::Relaxed);
        self.lock_backoff
            .store(Self::INITIAL_LOCK_BACKOFF_MS, Ordering::Relaxed);
        let mut state = self.lock_state();

        // Retry the oldest pending entry once the store may be usable again:
        // a transient write failure (read-only window, brief lock loss) must
        // not turn the logger memory-only for good. Adopt external appends
        // first (a pending sequence may have been taken by another writer,
        // which must surface as a conflict, not a fork), then probe one entry
        // per call so an outage stays cheap; on success the rest is drained
        // through flush. The O(1) pending counter gates the window scan.
        if state.pending > 0
            && !state.closed
            && state.store_broken.is_none()
            && state.conflict_island.is_empty()
        {
            if let Err(detail) = sync_delta(config, &mut state, self.max_entries) {
                state.store_broken = Some(detail);
            }
        }
        if state.pending > 0
            && !state.closed
            && state.store_broken.is_none()
            && state.conflict_island.is_empty()
        {
            let first_pending = state
                .entries
                .iter()
                .find(|e| !state.on_disk_up_to.map(|u| e.seq <= u).unwrap_or(false))
                .cloned();
            if let Some(entry) = first_pending {
                match append_entry_to_store(config, &mut state, &entry, true) {
                    Ok(true) => {
                        let _ = self.flush_locked(config, &mut state);
                    }
                    Ok(false) => {} // store still unusable: stay pending
                    Err(detail) => state.store_broken = Some(detail),
                }
            }
        }

        // Degraded states append memory-only: a closed logger, a damaged
        // store, an unresolved conflict, or outstanding pending entries
        // that could not be drained. prepare_append re-anchors a poisoned
        // state and delta-reads external appends first.
        let ready = !state.closed
            && Self::prepare_append(config, &mut state, self.max_entries, self.window());
        if !ready {
            let detail = if state.closed {
                PersistenceError::Closed
            } else if state.store_broken.is_some() {
                PersistenceError::RepairRequired {
                    detail: state
                        .store_broken
                        .clone()
                        .unwrap_or_else(|| "store damaged".to_string()),
                }
            } else if !state.conflict_island.is_empty() {
                PersistenceError::ConflictUnresolved {
                    conflicts: Self::sorted(&state.conflict_island),
                }
            } else {
                PersistenceError::NotAllocated {
                    reason: NotAllocatedReason::Unavailable,
                }
            };
            if fail_closed {
                // Build for the return value only; do not record it.
                let entry =
                    Self::build_entry(&state, agent_id, action, decision, skill_audit_metadata);
                return (entry, Some(detail));
            }
            return (
                Self::push_entry(
                    &mut state,
                    true,
                    self.max_entries,
                    agent_id,
                    action,
                    decision,
                    skill_audit_metadata,
                ),
                None,
            );
        }

        if fail_closed {
            // Reserve the sequence only after the bytes are confirmed.
            let entry = Self::build_entry(&state, agent_id, action, decision, skill_audit_metadata);
            return match append_entry_to_store(config, &mut state, &entry, false) {
                Ok(true) => {
                    Self::push_built_entry(
                        &mut state,
                        entry.clone(),
                        true,
                        self.max_entries,
                        false,
                    );
                    (entry, None)
                }
                Ok(false) => (
                    entry,
                    Some(PersistenceError::NotAllocated {
                        reason: NotAllocatedReason::Unavailable,
                    }),
                ),
                Err(detail) => {
                    state.store_broken = Some(detail.clone());
                    (entry, Some(PersistenceError::Store(detail)))
                }
            };
        }

        // Infallible path: the entry exists in memory first, so a failed
        // write still leaves it as `Pending` for a later flush to retry.
        let entry = Self::push_entry(
            &mut state,
            true,
            self.max_entries,
            agent_id,
            action,
            decision,
            skill_audit_metadata,
        );
        match append_entry_to_store(config, &mut state, &entry, true) {
            Err(detail) => {
                state.store_broken = Some(detail.clone());
                (entry, Some(PersistenceError::Store(detail)))
            }
            Ok(false) => (
                entry,
                Some(PersistenceError::NotAllocated {
                    reason: NotAllocatedReason::Unavailable,
                }),
            ),
            Ok(true) => (entry, None),
        }
    }

    /// Append preamble, called with the sidecar lock held and the state lock
    /// acquired:
    /// re-anchor a poisoned state from disk, then delta-read entries other
    /// processes appended. Returns `false` when the store is not ready for
    /// a direct append — damaged (latched), conflicted, or holding pending
    /// entries that only `flush()` may drain.
    fn prepare_append(
        config: &PersistenceConfig,
        state: &mut AuditState,
        max: Option<usize>,
        window: usize,
    ) -> bool {
        if state.needs_re_anchor {
            state.needs_re_anchor = false;
            if let Err(detail) = Self::load_disk_state(config, state, window, false) {
                state.store_broken = Some(detail.to_string());
            }
        }
        if state.store_broken.is_some()
            || !state.conflict_island.is_empty()
            || state.pending_count(true) > 0
        {
            return false;
        }
        if let Err(detail) = sync_delta(config, state, max) {
            state.store_broken = Some(detail);
            return false;
        }
        state.conflict_island.is_empty()
    }

    /// Verify the integrity of the audit chain.
    ///
    /// Memory-only loggers (the default) check the in-memory chain exactly
    /// as before. Persistent loggers additionally verify the store:
    ///
    /// * **D** — the store file is read and fully scanned (hash, link, and
    ///   sequence checks over every line);
    /// * **M** — the in-memory chain hashes and links correctly against its
    ///   seam;
    /// * **X** — the two views agree: watermarks never claim more than the
    ///   file holds, every `Written`/`Durable` entry is on disk with the
    ///   same bytes, and no `Pending` entry is present under its sequence.
    ///
    /// Fails closed (`false`) for damaged, truncated, conflicted, or
    /// externally removed stores, and after a poisoned state update that
    /// has not been re-anchored. Verification runs off-lock: it holds only
    /// the state mutex, never the sidecar lock, so a concurrent writer may
    /// cause a transient `false` (documented limitation).
    pub fn verify(&self) -> bool {
        let Some(config) = self.persistence.as_ref() else {
            let state = self.lock_state();
            if state.faulted {
                return false; // poisoned memory-only state: permanently false
            }
            return verify_audit_entries(&state.entries, state.seam_hash.as_deref());
        };
        self.verify_persistent(config)
    }

    fn verify_persistent(&self, config: &PersistenceConfig) -> bool {
        // Snapshot under the state lock, then verify off-lock: scanning a
        // large store must not hold up every `log()`.
        let (entries, seam, durable_up_to, on_disk_up_to, had_data) = {
            let state = self.lock_state();
            // Fail-closed latches short-circuit: repair() is required first.
            // A poisoned state update is untrusted until the next
            // lock-holding operation re-anchors it from the store.
            if state.store_broken.is_some() || !state.conflict_island.is_empty() || state.faulted {
                return false;
            }
            (
                state.entries.clone(),
                state.seam_hash.clone(),
                state.durable_up_to,
                state.on_disk_up_to,
                state.disk_tip.is_some() || state.on_disk_end > 0,
            )
        };

        // D: read and scan the store file.
        let bytes = match read_store(&config.path) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                // A vanished store contradicts any recorded persistence.
                if had_data {
                    return false;
                }
                Vec::new()
            }
            Err(_) => return false,
        };
        let scan = scan_bytes(&bytes);
        let disk_chain: Vec<&AuditEntry> = match scan.state {
            crate::audit_store::ScanState::Healthy => scan.lines.iter().map(|l| &l.entry).collect(),
            // Corrupt or conflicted store bytes: fail closed.
            _ => return false,
        };
        let disk_tip_seq = disk_chain.last().map(|e| e.seq);
        // Index the disk chain once: a per-entry linear search is O(n²).
        let disk_by_seq: std::collections::HashMap<u64, &AuditEntry> =
            disk_chain.iter().map(|e| (e.seq, *e)).collect();

        // M: in-memory chain.
        if !verify_audit_entries(&entries, seam.as_deref()) {
            return false;
        }

        // X: watermarks must not claim more than the file holds, and the
        // durable watermark must never exceed the written one.
        if durable_up_to > on_disk_up_to {
            return false;
        }
        if let Some(up_to) = on_disk_up_to {
            match disk_tip_seq {
                None => return false,                     // claimed writes, empty file
                Some(tip) if tip < up_to => return false, // claim beyond file
                Some(_) => {}
            }
            // Note: no requirement that the entry at `up_to` sits in the
            // memory window - with a small window and outstanding pending entries
            // it may already be evicted. Every in-memory entry is checked
            // against the file below, and the disk-tip check above bounds
            // the watermark, so an evicted watermark entry cannot hide an
            // inconsistency.
        }

        // X: entry-by-entry agreement between memory and disk.
        for entry in &entries {
            let on_disk = disk_by_seq.get(&entry.seq);
            let claimed = on_disk_up_to.map(|u| entry.seq <= u).unwrap_or(false);
            match on_disk {
                Some(disk_entry) => {
                    // The file holds this sequence: hashes must agree and
                    // the entry must be claimed as written.
                    if disk_entry.hash != entry.hash || !claimed {
                        return false;
                    }
                }
                None => {
                    if claimed {
                        return false; // claimed as written but absent
                    }
                    // Pending entry: correctly absent from the file.
                }
            }
        }
        true
    }

    /// Return all audit entries.
    pub fn entries(&self) -> Vec<AuditEntry> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .clone()
    }

    /// Serialise all audit entries to a JSON string.
    pub fn export_json(&self) -> String {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        serde_json::to_string(&state.entries).unwrap_or_else(|_| "[]".to_string())
    }

    /// Return entries matching the given filter.
    pub fn get_entries(&self, filter: &AuditFilter) -> Vec<AuditEntry> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .iter()
            .filter(|e| {
                if let Some(ref id) = filter.agent_id {
                    if e.agent_id != *id {
                        return false;
                    }
                }
                if let Some(ref action) = filter.action {
                    if e.action != *action {
                        return false;
                    }
                }
                if let Some(ref decision) = filter.decision {
                    if e.decision != *decision {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect()
    }

    /// Persistence state of the entry with `seq`, or `None` when `seq` is
    /// not part of the active chain (conflict-island members are reported
    /// through [`conflicts`](Self::conflicts)).
    pub fn entry_status(&self, seq: u64) -> Option<EntryStatus> {
        let state = self.lock_state();
        state.status_of(seq, self.persistence.is_some())
    }

    /// High-level persistence mode of this logger.
    ///
    /// Precedence: memory-only → damaged store (`Pending`, fail-closed) →
    /// unresolved conflict (`Conflicted`) → outstanding pending entries
    /// (`Pending`) → closed → healthy.
    pub fn persistence_mode(&self) -> PersistenceMode {
        if self.persistence.is_none() {
            return PersistenceMode::MemoryOnly;
        }
        let state = self.lock_state();
        if state.store_broken.is_some() {
            return PersistenceMode::Pending {
                pending: state.entries.len(),
            };
        }
        if !state.conflict_island.is_empty() {
            return PersistenceMode::Conflicted;
        }
        let pending = state.pending_count(true);
        if pending > 0 {
            return PersistenceMode::Pending { pending };
        }
        if state.closed {
            return PersistenceMode::Closed;
        }
        PersistenceMode::Healthy
    }

    /// `true` when entries exist that are not yet confirmed in the store
    /// file (including every entry while the store is damaged or closed).
    pub fn has_pending(&self) -> bool {
        let state = self.lock_state();
        if self.persistence.is_none() {
            return false;
        }
        state.pending_count(true) > 0
    }

    /// `true` when the store contains a contradicting chain island that has
    /// not been resolved through [`resolve_conflicts`](Self::resolve_conflicts).
    pub fn has_conflicts(&self) -> bool {
        !self.lock_state().conflict_island.is_empty()
    }

    /// `true` after a successful [`close`](Self::close).
    pub fn is_closed(&self) -> bool {
        self.lock_state().closed
    }

    /// The unresolved conflict set: self-valid entries that contradict the
    /// accepted chain, sorted by `(seq, hash)`. Empty for memory-only
    /// loggers and for stores without conflicts.
    pub fn conflicts(&self) -> Vec<AuditEntry> {
        let mut list = self.lock_state().conflict_island.clone();
        list.sort_by(|a, b| (a.seq, &a.hash).cmp(&(b.seq, &b.hash)));
        list
    }

    /// Persist outstanding pending entries and sync the store.
    ///
    /// Flush is strictly additive: it appends missing entries and syncs,
    /// never rewriting or removing bytes. External appends are adopted
    /// first, so pending entries that were forked by another writer surface as a
    /// conflict instead of being written. Returns the number of entries
    /// persisted.
    ///
    /// Errors: [`NoStore`](PersistenceError::NoStore) for memory-only
    /// loggers, [`Closed`](PersistenceError::Closed) after `close()`,
    /// [`RepairRequired`](PersistenceError::RepairRequired) for a damaged
    /// store, [`ConflictUnresolved`](PersistenceError::ConflictUnresolved)
    /// for an unresolved island, and [`FlushIncomplete`](PersistenceError::FlushIncomplete)
    /// when only part of the remainder could be persisted (retry after
    /// resolving the cause; already-written entries are never rewritten).
    pub fn flush(&self) -> Result<usize, PersistenceError> {
        let config = self.persistence.as_ref().ok_or(PersistenceError::NoStore)?;
        let _l0 = SidecarLock::acquire(&config.path, config.options.lock_timeout)
            .map_err(|err| PersistenceError::Store(format!("cannot lock audit store: {err}")))?;
        let mut state = self.lock_state();
        self.flush_locked(config, &mut state)
    }

    /// Flush body for callers that already hold the sidecar lock and the state
    /// lock (`flush`, `close`). Never re-acquires the sidecar lock.
    fn flush_locked(
        &self,
        config: &PersistenceConfig,
        state: &mut AuditState,
    ) -> Result<usize, PersistenceError> {
        if state.closed {
            return Err(PersistenceError::Closed);
        }
        if let Some(detail) = state.store_broken.clone() {
            return Err(PersistenceError::RepairRequired { detail });
        }
        // Re-anchor a poisoned state from the store before trusting its
        // watermarks for the drain.
        if state.needs_re_anchor {
            state.needs_re_anchor = false;
            if let Err(detail) = Self::load_disk_state(config, state, self.window(), false) {
                let detail = detail.to_string();
                state.store_broken = Some(detail.clone());
                return Err(PersistenceError::RepairRequired { detail });
            }
        }
        // Adopt external appends first: they decide whether our pending entries
        // still chain the accepted tip.
        if let Err(detail) = sync_delta(config, state, self.max_entries) {
            state.store_broken = Some(detail.clone());
            return Err(PersistenceError::RepairRequired { detail });
        }
        if !state.conflict_island.is_empty() {
            return Err(PersistenceError::ConflictUnresolved {
                conflicts: state.conflict_island.clone(),
            });
        }

        let pending_entries: Vec<AuditEntry> = state
            .entries
            .iter()
            .filter(|e| !state.on_disk_up_to.map(|u| e.seq <= u).unwrap_or(false))
            .cloned()
            .collect();

        let mut resolved = 0usize;
        let mut failure: Option<String> = None;
        for entry in &pending_entries {
            match append_entry_to_store(config, state, entry, true) {
                Ok(true) => resolved += 1,
                Ok(false) => {
                    failure = Some("store write had no effect (file unchanged)".to_string());
                    break;
                }
                Err(detail) => {
                    state.store_broken = Some(detail.clone());
                    failure = Some(detail);
                    break;
                }
            }
        }
        let unresolved = pending_entries.len() - resolved;
        if let Some(detail) = failure {
            return Err(PersistenceError::FlushIncomplete {
                resolved,
                unresolved,
                detail,
            });
        }

        // Final sync: everything written (including entries adopted from
        // other writers) becomes durable.
        if state.durable_up_to != state.on_disk_up_to {
            if let Err(err) = sync_store(&config.path) {
                return Err(PersistenceError::Store(format!(
                    "cannot sync audit store: {err}"
                )));
            }
            state.durable_up_to = state.on_disk_up_to;
        }
        // Entries are persisted now: the window can shrink back to its limit.
        state.evict_overflow(self.window(), true);
        Ok(resolved)
    }

    /// Append an entry and confirm it with `sync_all` before returning.
    ///
    /// Without a store, a closed logger, a damaged or conflicted store, or
    /// outstanding pending entries (drain with [`flush`](Self::flush) first) no
    /// durable entry can be allocated: the call fails with
    /// [`NotAllocated`](PersistenceError::NotAllocated). If a store write
    /// fails after the entry is reserved, the entry remains recorded in
    /// memory as `Pending` (never lost, never claimed durable).
    pub fn log_durable(
        &self,
        agent_id: &str,
        action: &str,
        decision: &str,
    ) -> Result<AuditEntry, PersistenceError> {
        let config = self
            .persistence
            .as_ref()
            .ok_or(PersistenceError::NotAllocated {
                reason: NotAllocatedReason::NoStore,
            })?;
        let _l0 = SidecarLock::acquire(&config.path, config.options.lock_timeout)
            .map_err(|err| PersistenceError::Store(format!("cannot lock audit store: {err}")))?;
        let mut state = self.lock_state();
        if state.closed {
            return Err(PersistenceError::NotAllocated {
                reason: NotAllocatedReason::Closed,
            });
        }
        if state.store_broken.is_some()
            || !state.conflict_island.is_empty()
            || state.pending_count(true) > 0
            || !Self::prepare_append(config, &mut state, self.max_entries, self.window())
        {
            return Err(PersistenceError::NotAllocated {
                reason: NotAllocatedReason::Unavailable,
            });
        }

        let entry = Self::push_entry(
            &mut state,
            true,
            self.max_entries,
            agent_id,
            action,
            decision,
            None,
        );
        match append_entry_to_store(config, &mut state, &entry, true) {
            Ok(true) => {
                if let Err(err) = sync_store(&config.path) {
                    return Err(PersistenceError::Store(format!(
                        "entry written but not synced: {err}"
                    )));
                }
                state.durable_up_to = Some(entry.seq);
                Ok(entry)
            }
            Ok(false) => Err(PersistenceError::NotAllocated {
                reason: NotAllocatedReason::Unavailable,
            }),
            Err(detail) => {
                state.store_broken = Some(detail.clone());
                Err(PersistenceError::Store(detail))
            }
        }
    }

    /// Finalize the logger: persist pending entries, sync, then refuse
    /// further durable appends.
    ///
    /// `close()` only latches when the final flush succeeds, so a failed
    /// close leaves the logger open for repair and retry; closing an
    /// already-closed logger is a no-op. After a successful close:
    /// `persistence_mode()` reports `Closed` (or `Pending` once new
    /// memory-only entries exist), `log()` still records entries as
    /// `Pending` but never persists them, `log_durable()` fails with
    /// `NotAllocated { Closed }`, and `flush()` fails with `Closed`.
    /// `verify()`, `entries()`, and `repair()` remain available.
    /// Memory-only loggers return `NoStore`.
    pub fn close(&self) -> Result<(), PersistenceError> {
        let config = self.persistence.as_ref().ok_or(PersistenceError::NoStore)?;
        let _l0 = SidecarLock::acquire(&config.path, config.options.lock_timeout)
            .map_err(|err| PersistenceError::Store(format!("cannot lock audit store: {err}")))?;
        let mut state = self.lock_state();
        if state.closed {
            return Ok(()); // idempotent
        }
        self.flush_locked(config, &mut state)?;
        state.closed = true;
        Ok(())
    }

    /// Explicit repair — the only operation that may mutate store bytes.
    ///
    /// * healthy or missing store → no-op report; existing quarantine
    ///   artifacts are still classified (never deleted);
    /// * conflict island → [`ConflictUnresolved`](PersistenceError::ConflictUnresolved)
    ///   (repair is not the conflict tool; no mutation);
    /// * corruption → scan, quarantine capture, up to three validation
    ///   cycles, truncation reachable only through a passing validation,
    ///   re-verify, report. Cycle exhaustion aborts
    ///   with [`RepairRace`](PersistenceError::RepairRace) having performed
    ///   no destructive store operation.
    ///
    /// On success the in-memory view is re-anchored from the repaired
    /// store and the damage latch is cleared. A store removed externally
    /// while data was recorded fails with an explicit error instead of
    /// reporting a false no-op repair.
    pub fn repair(&self) -> Result<RestoreReport, PersistenceError> {
        self.repair_inner(None)
    }

    /// Test-only variant that injects a hook before each validation
    /// cycle (repair race tests).
    #[cfg(test)]
    pub(crate) fn repair_with_hook(
        &self,
        hook: &mut dyn FnMut(crate::audit_store::RepairEvent),
    ) -> Result<RestoreReport, PersistenceError> {
        self.repair_inner(Some(hook))
    }

    fn repair_inner(
        &self,
        hook: Option<&mut dyn FnMut(crate::audit_store::RepairEvent)>,
    ) -> Result<RestoreReport, PersistenceError> {
        let config = self.persistence.as_ref().ok_or(PersistenceError::NoStore)?;
        let _l0 = SidecarLock::acquire(&config.path, config.options.lock_timeout)
            .map_err(|err| PersistenceError::Store(format!("cannot lock audit store: {err}")))?;
        let mut state = self.lock_state();

        if state.store_broken.is_none() && !state.conflict_island.is_empty() {
            return Err(PersistenceError::ConflictUnresolved {
                conflicts: Self::sorted(&state.conflict_island),
            });
        }
        if !config.path.exists() && state.disk_tip.is_some() {
            return Err(PersistenceError::Store(
                "audit store file was removed externally; restore it before repairing".to_string(),
            ));
        }

        let report = match repair_store(&config.path, hook) {
            Ok(report) => report,
            Err(PersistenceError::ConflictUnresolved { conflicts }) => {
                for conflict in conflicts {
                    if !state
                        .conflict_island
                        .iter()
                        .any(|c| c.seq == conflict.seq && c.hash == conflict.hash)
                    {
                        state.conflict_island.push(conflict);
                    }
                }
                return Err(PersistenceError::ConflictUnresolved {
                    conflicts: Self::sorted(&state.conflict_island),
                });
            }
            Err(err) => return Err(err),
        };

        // Re-anchor from the repaired store; truncation may have shrunk it.
        if let Err(detail) = Self::load_disk_state(config, &mut state, self.window(), true) {
            let detail = detail.to_string();
            state.store_broken = Some(detail.clone());
            return Err(PersistenceError::Store(detail));
        }
        Ok(report)
    }

    /// Conflict set sorted by `(seq, hash)` (canonical order).
    fn sorted(entries: &[AuditEntry]) -> Vec<AuditEntry> {
        let mut list = entries.to_vec();
        list.sort_by(|a, b| (a.seq, &a.hash).cmp(&(b.seq, &b.hash)));
        list
    }

    /// Resolve a detected conflict explicitly.
    ///
    /// * [`ConflictResolution::Refuse`] — never mutates the store; returns
    ///   the whole conflict set as
    ///   [`ConflictUnresolved`](PersistenceError::ConflictUnresolved).
    /// * [`ConflictResolution::Discard`] - drain chainable pending entries, capture
    ///   the island bytes as a quarantine artifact, atomically
    ///   rewrite the store with only accepted lines (temp file + rename),
    ///   re-anchor memory, and return the discarded entries.
    ///
    /// Resolving when there is no conflict is a no-op returning an empty
    /// vector. Memory-only loggers return
    /// [`NoStore`](PersistenceError::NoStore); a damaged store must be
    /// repaired first.
    pub fn resolve_conflicts(
        &self,
        resolution: ConflictResolution,
    ) -> Result<Vec<AuditEntry>, PersistenceError> {
        let config = self.persistence.as_ref().ok_or(PersistenceError::NoStore)?;
        let _l0 = SidecarLock::acquire(&config.path, config.options.lock_timeout)
            .map_err(|err| PersistenceError::Store(format!("cannot lock audit store: {err}")))?;
        let mut state = self.lock_state();

        if state.conflict_island.is_empty() {
            return Ok(Vec::new());
        }
        if let ConflictResolution::Refuse = resolution {
            return Err(PersistenceError::ConflictUnresolved {
                conflicts: Self::sorted(&state.conflict_island),
            });
        }

        // Discard: repair first — rewriting over damaged bytes would
        // silently destroy evidence.
        if let Some(detail) = state.store_broken.clone() {
            return Err(PersistenceError::RepairRequired { detail });
        }
        // Re-anchor a poisoned state before trusting its island contents.
        if state.needs_re_anchor {
            state.needs_re_anchor = false;
            if let Err(detail) = Self::load_disk_state(config, &mut state, self.window(), false) {
                let detail = detail.to_string();
                state.store_broken = Some(detail.clone());
                return Err(PersistenceError::RepairRequired { detail });
            }
        }
        // Adopt external appends; any new forks join the island.
        if let Err(detail) = sync_delta(config, &mut state, self.max_entries) {
            state.store_broken = Some(detail.clone());
            return Err(PersistenceError::RepairRequired { detail });
        }

        // 1. Drain chainable pending entries so they survive the rewrite as
        //    accepted lines (forked pending entries already sit in the island).
        let pending_entries: Vec<AuditEntry> = state
            .entries
            .iter()
            .filter(|e| !state.on_disk_up_to.map(|u| e.seq <= u).unwrap_or(false))
            .cloned()
            .collect();
        let mut drained = 0usize;
        for entry in &pending_entries {
            match append_entry_to_store(config, &mut state, entry, true) {
                Ok(true) => drained += 1,
                Ok(false) => break,
                Err(detail) => {
                    state.store_broken = Some(detail.clone());
                    return Err(PersistenceError::Store(detail));
                }
            }
        }
        if drained < pending_entries.len() {
            return Err(PersistenceError::FlushIncomplete {
                resolved: drained,
                unresolved: pending_entries.len() - drained,
                detail: "pending entries could not be drained before discarding".to_string(),
            });
        }

        // 2. Collect the island bytes: raw store lines for on-disk members,
        //    serialised JSONL for memory-only forks. Nothing is deleted.
        let bytes = read_store(&config.path)
            .map_err(|err| PersistenceError::Store(format!("cannot read audit store: {err}")))?
            .unwrap_or_default();
        let scan = scan_bytes(&bytes);
        if matches!(scan.state, crate::audit_store::ScanState::Corrupt { .. }) {
            return Err(PersistenceError::RepairRequired {
                detail: "store damaged during conflict resolution".to_string(),
            });
        }
        let mut island_bytes: Vec<u8> = Vec::new();
        let mut on_disk: Vec<(u64, String)> = Vec::new();
        for line in &scan.lines {
            if line.role == LineRole::Island {
                island_bytes.extend_from_slice(&line.raw);
                on_disk.push((line.entry.seq, line.entry.hash.clone()));
            }
        }
        for entry in &state.conflict_island {
            if !on_disk.contains(&(entry.seq, entry.hash.clone())) {
                let mut line = serde_json::to_string(entry)
                    .map_err(|err| PersistenceError::Store(err.to_string()))?;
                line.push('\n');
                island_bytes.extend_from_slice(line.as_bytes());
            }
        }

        // 3. Quarantine before any store mutation.
        let _captured = capture_tail(&config.path, &island_bytes)?;

        // 4. Atomic rewrite with accepted lines only (byte-identical).
        let mut accepted: Vec<u8> = Vec::new();
        for line in &scan.lines {
            if line.role == LineRole::Accepted {
                accepted.extend_from_slice(&line.raw);
            }
        }
        rewrite_store(&config.path, &accepted)?;

        // 5. Re-anchor from the rewritten store with the island cleared.
        let discarded = Self::sorted(&state.conflict_island);
        state.conflict_island.clear();
        if let Err(detail) = Self::load_disk_state(config, &mut state, self.window(), true) {
            let detail = detail.to_string();
            state.store_broken = Some(detail.clone());
            return Err(PersistenceError::Store(detail));
        }
        Ok(discarded)
    }
}

impl Default for AuditLogger {
    fn default() -> Self {
        Self::new()
    }
}

/// Delta-read from the recorded end offset: adopt entries another process
/// appended (validating hash and link), or record a contradicting fork in
/// the conflict island. Parse, hash, blank-line, or truncation damage fails
/// closed with the latch detail.
fn sync_delta(
    config: &PersistenceConfig,
    state: &mut AuditState,
    max: Option<usize>,
) -> Result<(), String> {
    // Read only from the recorded end offset: open, check the length, seek,
    // and read the delta. Reading the whole file here would make every append
    // O(file size) and the log O(n²).
    let mut file = match std::fs::File::open(&config.path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if state.disk_tip.is_some() || state.on_disk_end > 0 {
                return Err("audit store file was removed externally".to_string());
            }
            return Ok(()); // fresh store: nothing to adopt
        }
        Err(err) => return Err(format!("cannot read audit store: {err}")),
    };
    let file_len = file
        .metadata()
        .map_err(|err| format!("cannot stat audit store: {err}"))?
        .len();
    if file_len < state.on_disk_end {
        return Err(format!(
            "audit store truncated externally (recorded {} bytes, found {})",
            state.on_disk_end, file_len
        ));
    }
    file.seek(SeekFrom::Start(state.on_disk_end))
        .map_err(|err| format!("cannot seek audit store: {err}"))?;
    let mut delta = Vec::new();
    file.read_to_end(&mut delta)
        .map_err(|err| format!("cannot read audit store: {err}"))?;

    let delta = delta.as_slice();
    let mut pos = 0usize;
    while pos < delta.len() {
        let rel = match delta[pos..].iter().position(|&b| b == b'\n') {
            Some(idx) => idx,
            None => {
                return Err("incomplete line at end of store (partial external write)".to_string())
            }
        };
        let raw = &delta[pos..pos + rel];
        if raw.is_empty() {
            return Err("blank line in audit store".to_string());
        }
        let entry: AuditEntry = serde_json::from_slice(raw)
            .map_err(|_| "unparseable line in audit store".to_string())?;
        if entry_hash(&entry) != entry.hash {
            return Err("audit store entry hash mismatch".to_string());
        }

        let chains = match &state.disk_tip {
            Some((hash, seq)) => {
                entry.previous_hash == *hash && seq.checked_add(1) == Some(entry.seq)
            }
            // Store root: must be the genesis entry (head deletions fail).
            None => entry.seq == 0 && entry.previous_hash.is_empty(),
        };
        if chains {
            // A fork can only involve pending entries. With none, every
            // in-memory entry is already on disk below the new tip, so the
            // linear position scan is unnecessary — skip it entirely. This
            // keeps adoption O(delta) instead of O(delta x window).
            if state.pending > 0 {
                if let Some(idx) = state.entries.iter().position(|e| e.seq >= entry.seq) {
                    let forked: Vec<AuditEntry> = state.entries.drain(idx..).collect();
                    state.pending = state.pending.saturating_sub(forked.len());
                    if idx == 0 {
                        // The whole window was forked pending entries: re-anchor the
                        // seam on the entry preceding the new tip.
                        state.seam_hash = Some(entry.previous_hash.clone());
                    }
                    state.conflict_island.extend(forked);
                }
            }
            state.disk_tip = Some((entry.hash.clone(), entry.seq));
            state.on_disk_up_to = Some(entry.seq);
            state.next_seq = match entry.seq.checked_add(1) {
                Some(next) => next,
                None => return Err("audit store sequence number overflow at u64::MAX".to_string()),
            };
            state.entries.push(entry);
        } else {
            state.conflict_island.push(entry);
        }
        state.on_disk_end += (rel + 1) as u64;
        pos += rel + 1;
    }
    // Evict once for the whole delta: draining the front of a large window
    // once is far cheaper than once per adopted entry while holding the lock.
    if let Some(max) = max {
        state.evict_overflow(max, true);
    }
    Ok(())
}

/// Record a confirmed store write in the watermarks.
fn commit_write(state: &mut AuditState, entry: &AuditEntry, end: u64, synced: bool) {
    state.on_disk_end = end;
    state.disk_tip = Some((entry.hash.clone(), entry.seq));
    state.on_disk_up_to = Some(entry.seq);
    if synced {
        state.durable_up_to = Some(entry.seq);
    }
}

/// Append one entry's JSONL line to the store. Returns `Ok(true)` when the
/// bytes are confirmed in the file, `Ok(false)` when the write had no
/// effect (the store is intact and the entry stays `Pending`). If the write
/// reports an error the outcome is reconciled against the actual file
/// bytes:
///
/// * full line present → adopted as `Written` (a failed `sync_all` never
///   counts as durable);
/// * file unchanged → nothing written, no latch;
/// * anything else (partial or foreign bytes, vanished file with recorded
///   data) → fail closed with a latch for `repair()`.
fn append_entry_to_store(
    config: &PersistenceConfig,
    state: &mut AuditState,
    entry: &AuditEntry,
    pending_counted: bool,
) -> Result<bool, String> {
    let mut line =
        serde_json::to_string(entry).map_err(|err| format!("cannot serialise entry: {err}"))?;
    line.push('\n');
    let line = line.into_bytes();
    let old_end = state.on_disk_end;
    let expected_end = old_end + line.len() as u64;
    let sync = config.options.fsync_each_write;

    match append_line_durable_dir(&config.path, &line, sync) {
        Ok(end) => {
            commit_write(state, entry, end, sync);
            if pending_counted {
                state.pending = state.pending.saturating_sub(1);
            }
            Ok(true)
        }
        Err(err) => match std::fs::metadata(&config.path) {
            Ok(meta) if meta.len() == expected_end => {
                // The full line may be on disk despite the write error:
                // confirm by reading only the tail, never the whole store.
                let tail = (|| -> std::io::Result<Vec<u8>> {
                    let mut file = std::fs::File::open(&config.path)?;
                    file.seek(SeekFrom::Start(old_end))?;
                    let mut tail = Vec::new();
                    file.read_to_end(&mut tail)?;
                    Ok(tail)
                })();
                match tail {
                    Ok(tail) if tail == line[..] => {
                        commit_write(state, entry, expected_end, false);
                        if pending_counted {
                            state.pending = state.pending.saturating_sub(1);
                        }
                        Ok(true)
                    }
                    _ => Err(format!(
                        "store modified during append (foreign bytes; write error: {err})"
                    )),
                }
            }
            Ok(meta) if meta.len() == old_end => Ok(false),
            Ok(_) => Err(format!(
                "store modified during append (partial or foreign bytes; write error: {err})"
            )),
            Err(read_err) if read_err.kind() == std::io::ErrorKind::NotFound && old_end == 0 => {
                Ok(false) // fresh store, nothing written
            }
            Err(read_err) => Err(format!(
                "cannot re-read store after write failure: {read_err}"
            )),
        },
    }
}

/// `sync_all` the store file (used by `flush()` and `log_durable()`).
fn sync_store(path: &std::path::Path) -> std::io::Result<()> {
    OpenOptions::new().write(true).open(path)?.sync_all()
}

pub(crate) fn verify_audit_entries(entries: &[AuditEntry], seam_hash: Option<&str>) -> bool {
    for (i, entry) in entries.iter().enumerate() {
        let expected_prev = if i == 0 {
            seam_hash.map(str::to_owned).unwrap_or_default()
        } else {
            entries[i - 1].hash.clone()
        };
        if entry.previous_hash != expected_prev {
            return false;
        }
        if entry.hash != compute_hash(entry) {
            return false;
        }
    }
    true
}

fn compute_hash(entry: &AuditEntry) -> String {
    let Some(metadata) = &entry.skill_audit_metadata else {
        let legacy_input = format!(
            "{}|{}|{}|{}|{}|{}",
            entry.seq,
            entry.timestamp,
            entry.agent_id,
            entry.action,
            entry.decision,
            entry.previous_hash
        );
        return sha256_hex(&legacy_input);
    };

    let mut input = b"agentmesh.audit.skill.v2\0".to_vec();
    for field in [
        entry.seq.to_string(),
        entry.timestamp.clone(),
        entry.agent_id.clone(),
        entry.action.clone(),
        entry.decision.clone(),
        entry.previous_hash.clone(),
    ] {
        append_hash_field(&mut input, field.as_bytes());
    }
    append_optional_hash_field(&mut input, metadata.skill_name.as_deref());
    append_optional_hash_field(&mut input, metadata.skill_origin.as_deref());
    append_optional_hash_field(&mut input, metadata.provenance_source_trust.as_deref());
    append_optional_hash_field(&mut input, metadata.context_hash_before.as_deref());
    append_optional_hash_field(&mut input, metadata.context_hash_after.as_deref());
    sha256_hex_bytes(&input)
}

fn append_hash_field(input: &mut Vec<u8>, value: &[u8]) {
    input.extend_from_slice(&(value.len() as u64).to_be_bytes());
    input.extend_from_slice(value);
}

fn append_optional_hash_field(input: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(value) => {
            input.push(1);
            append_hash_field(input, value.as_bytes());
        }
        None => input.push(0),
    }
}

fn sha256_hex(input: &str) -> String {
    sha256_hex_bytes(input.as_bytes())
}

fn sha256_hex_bytes(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    let result = hasher.finalize();
    hex_encode(&result)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn iso8601_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    iso8601_from_unix_secs(secs)
}

/// Wall-clock milliseconds since the Unix epoch (used for lock backoff).
fn unix_millis_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

/// Format `secs` (seconds since the Unix epoch) as an ISO-8601 UTC timestamp
/// (`YYYY-MM-DDTHH:MM:SSZ`).
///
/// Split out from [`iso8601_now`] so the civil-date conversion can be tested
/// with fixed inputs.
fn iso8601_from_unix_secs(secs: u64) -> String {
    let days = secs / 86400;
    let time_of_day = secs % 86400;
    let hours = time_of_day / 3600;
    let minutes = (time_of_day % 3600) / 60;
    let seconds = time_of_day % 60;

    // Days since epoch → civil date (Howard Hinnant algorithm)
    let z = days as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d_val = doy - (153 * mp + 2) / 5 + 1;
    let m_val = if mp < 10 { mp + 3 } else { mp - 9 };
    let y_val = if m_val <= 2 { y + 1 } else { y };

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y_val, m_val, d_val, hours, minutes, seconds
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_append_and_verify() {
        let logger = AuditLogger::new();
        logger.log("agent-1", "data.read", "allow");
        logger.log("agent-1", "shell:rm", "deny");
        logger.log("agent-2", "deploy.prod", "requires_approval");
        assert!(logger.verify());
        assert_eq!(logger.entries().len(), 3);
    }

    #[test]
    fn skill_audit_metadata_is_hashed_and_keeps_context_private() {
        let logger = AuditLogger::new();
        let trusted = TrustedSkillMetadataSource::new(Some("search"), Some("framework"))
            .expect("trusted metadata");
        let before = serde_json::json!({
            "skill_name": "spoofed",
            "query": "private query"
        });
        let entry = logger.log_with_skill_audit_metadata(
            "agent-1",
            "tool.search",
            "allow",
            Some(&trusted),
            Some(&before),
            None,
        );

        let metadata = entry.skill_audit_metadata.as_ref().expect("skill metadata");
        assert_eq!(metadata.skill_name.as_deref(), Some("search"));
        assert_eq!(metadata.skill_origin.as_deref(), Some("framework"));
        assert_eq!(metadata.provenance_source_trust.as_deref(), Some("trusted"));
        assert!(metadata.context_hash_before.is_some());
        assert!(metadata.context_hash_after.is_none());
        assert!(entry.timestamp.ends_with('Z'));
        assert!(logger.verify());

        let serialized = serde_json::to_string(&entry).expect("entry should serialize");
        assert!(!serialized.contains("private query"));
        assert!(!serialized.contains("spoofed"));
    }

    #[test]
    fn tampering_with_skill_metadata_invalidates_the_audit_chain() {
        let logger = AuditLogger::new();
        let trusted =
            TrustedSkillMetadataSource::new(Some("search"), None).expect("trusted metadata");
        logger.log_with_skill_audit_metadata(
            "agent-1",
            "tool.search",
            "allow",
            Some(&trusted),
            None,
            None,
        );
        assert!(logger.verify());

        {
            let mut state = logger.state.lock().unwrap();
            state.entries[0]
                .skill_audit_metadata
                .as_mut()
                .expect("stored skill metadata")
                .skill_name = Some("tampered".to_string());
        }
        assert!(!logger.verify());
    }

    #[test]
    fn test_genesis_has_empty_prev_hash() {
        let logger = AuditLogger::new();
        let entry = logger.log("agent-1", "test", "allow");
        assert!(entry.previous_hash.is_empty());
    }

    #[test]
    fn test_chain_links() {
        let logger = AuditLogger::new();
        let e1 = logger.log("a", "action1", "allow");
        let e2 = logger.log("a", "action2", "deny");
        assert_eq!(e2.previous_hash, e1.hash);
    }

    #[test]
    fn test_tamper_detection() {
        let logger = AuditLogger::new();
        logger.log("agent-1", "data.read", "allow");
        logger.log("agent-1", "data.write", "allow");

        // Tamper with the first entry
        {
            let mut state = logger.state.lock().unwrap();
            state.entries[0].action = "tampered".to_string();
        }
        assert!(!logger.verify());
    }

    #[test]
    fn test_filter() {
        let logger = AuditLogger::new();
        logger.log("agent-1", "data.read", "allow");
        logger.log("agent-2", "data.write", "deny");
        logger.log("agent-1", "shell:ls", "deny");

        let filter = AuditFilter {
            agent_id: Some("agent-1".to_string()),
            ..Default::default()
        };
        let filtered = logger.get_entries(&filter);
        assert_eq!(filtered.len(), 2);

        let filter = AuditFilter {
            decision: Some("deny".to_string()),
            ..Default::default()
        };
        let filtered = logger.get_entries(&filter);
        assert_eq!(filtered.len(), 2);
    }

    #[test]
    fn test_sha256_not_placeholder() {
        let hash = sha256_hex("test");
        // SHA-256 of "test" is a known value
        assert_eq!(hash.len(), 64); // 32 bytes = 64 hex chars
        assert_eq!(
            hash,
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        );
    }

    #[test]
    fn test_export_json() {
        let logger = AuditLogger::new();
        logger.log("agent-1", "data.read", "allow");
        logger.log("agent-2", "shell:rm", "deny");
        let json = logger.export_json();
        let parsed: Vec<AuditEntry> = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].agent_id, "agent-1");
        assert_eq!(parsed[1].agent_id, "agent-2");
    }

    #[test]
    fn test_export_json_empty() {
        let logger = AuditLogger::new();
        let json = logger.export_json();
        assert_eq!(json, "[]");
    }

    #[test]
    fn test_max_entries_eviction() {
        let logger = AuditLogger::with_max_entries(3);
        for i in 0..5 {
            logger.log("agent", &format!("action-{}", i), "allow");
        }
        let entries = logger.entries();
        assert_eq!(entries.len(), 3);
        // Oldest entries (action-0, action-1) should have been evicted
        assert_eq!(entries[0].action, "action-2");
        assert_eq!(entries[1].action, "action-3");
        assert_eq!(entries[2].action, "action-4");
    }

    #[test]
    fn test_max_entries_not_exceeded() {
        let logger = AuditLogger::with_max_entries(10);
        logger.log("a", "x", "allow");
        logger.log("b", "y", "deny");
        assert_eq!(logger.entries().len(), 2);
    }

    #[test]
    fn test_no_limit_grows_unbounded() {
        let logger = AuditLogger::new();
        for i in 0..100 {
            logger.log("a", &format!("act-{}", i), "allow");
        }
        assert_eq!(logger.entries().len(), 100);
    }

    #[test]
    fn test_empty_log_verify_returns_true() {
        let logger = AuditLogger::new();
        assert!(logger.verify());
    }

    #[test]
    fn test_large_chain_verifies() {
        let logger = AuditLogger::new();
        for i in 0..50 {
            logger.log("agent", &format!("action.{}", i), "allow");
        }
        assert!(logger.verify());
        assert_eq!(logger.entries().len(), 50);
    }

    #[test]
    fn test_tamper_middle_of_chain() {
        let logger = AuditLogger::new();
        for i in 0..5 {
            logger.log("agent", &format!("action.{}", i), "allow");
        }
        {
            let mut state = logger.state.lock().unwrap();
            state.entries[2].action = "tampered".to_string();
        }
        assert!(!logger.verify());
    }

    #[test]
    fn test_tamper_previous_hash_field() {
        let logger = AuditLogger::new();
        logger.log("agent", "a", "allow");
        logger.log("agent", "b", "allow");
        logger.log("agent", "c", "allow");
        {
            let mut state = logger.state.lock().unwrap();
            state.entries[1].previous_hash =
                "0000000000000000000000000000000000000000000000000000000000000000".to_string();
        }
        assert!(!logger.verify());
    }

    #[test]
    fn test_verify_after_rollover_eviction() {
        let logger = AuditLogger::with_max_entries(3);
        for i in 0..10 {
            logger.log("agent", &format!("action-{}", i), "allow");
        }
        assert_eq!(logger.entries().len(), 3);
        assert!(logger.verify());
    }

    #[test]
    fn test_tamper_head_after_rollover_eviction() {
        let logger = AuditLogger::with_max_entries(3);
        for i in 0..10 {
            logger.log("agent", &format!("action-{}", i), "allow");
        }
        // Replace the surviving head's previous_hash with a bogus value — the
        // seam from the evicted prefix should still be checked.
        {
            let mut state = logger.state.lock().unwrap();
            state.entries[0].previous_hash =
                "0000000000000000000000000000000000000000000000000000000000000000".to_string();
        }
        assert!(!logger.verify());
    }

    #[test]
    fn test_filter_by_action_only() {
        let logger = AuditLogger::new();
        logger.log("agent-1", "data.read", "allow");
        logger.log("agent-2", "data.read", "deny");
        logger.log("agent-1", "data.write", "allow");
        let filter = AuditFilter {
            action: Some("data.read".to_string()),
            ..Default::default()
        };
        let filtered = logger.get_entries(&filter);
        assert_eq!(filtered.len(), 2);
        assert!(filtered.iter().all(|e| e.action == "data.read"));
    }

    #[test]
    fn test_filter_by_decision_only() {
        let logger = AuditLogger::new();
        logger.log("agent-1", "data.read", "allow");
        logger.log("agent-1", "shell:rm", "deny");
        logger.log("agent-2", "data.write", "allow");
        let filter = AuditFilter {
            decision: Some("allow".to_string()),
            ..Default::default()
        };
        let filtered = logger.get_entries(&filter);
        assert_eq!(filtered.len(), 2);
        assert!(filtered.iter().all(|e| e.decision == "allow"));
    }

    #[test]
    fn test_filter_multiple_criteria_and_logic() {
        let logger = AuditLogger::new();
        logger.log("agent-1", "data.read", "allow");
        logger.log("agent-1", "data.read", "deny");
        logger.log("agent-2", "data.read", "allow");
        let filter = AuditFilter {
            agent_id: Some("agent-1".to_string()),
            action: Some("data.read".to_string()),
            decision: Some("allow".to_string()),
        };
        let filtered = logger.get_entries(&filter);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].agent_id, "agent-1");
        assert_eq!(filtered[0].action, "data.read");
        assert_eq!(filtered[0].decision, "allow");
    }

    #[test]
    fn test_filter_matching_nothing_returns_empty() {
        let logger = AuditLogger::new();
        logger.log("agent-1", "data.read", "allow");
        let filter = AuditFilter {
            agent_id: Some("nonexistent".to_string()),
            ..Default::default()
        };
        let filtered = logger.get_entries(&filter);
        assert!(filtered.is_empty());
    }

    #[test]
    fn test_sequential_seq_numbers() {
        let logger = AuditLogger::new();
        for _ in 0..5 {
            logger.log("agent", "action", "allow");
        }
        let entries = logger.entries();
        for (i, entry) in entries.iter().enumerate() {
            assert_eq!(entry.seq, i as u64);
        }
    }

    #[test]
    fn test_hash_is_64_hex_characters() {
        let logger = AuditLogger::new();
        let entry = logger.log("agent", "action", "allow");
        assert_eq!(entry.hash.len(), 64);
        assert!(entry.hash.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_iso8601_now_format() {
        let ts = iso8601_now();
        // Should match YYYY-MM-DDTHH:MM:SSZ
        assert_eq!(ts.len(), 20);
        assert_eq!(&ts[4..5], "-");
        assert_eq!(&ts[7..8], "-");
        assert_eq!(&ts[10..11], "T");
        assert_eq!(&ts[13..14], ":");
        assert_eq!(&ts[16..17], ":");
        assert_eq!(&ts[19..20], "Z");
    }

    #[test]
    fn test_iso8601_from_unix_secs_known_values() {
        // Unix epoch.
        assert_eq!(iso8601_from_unix_secs(0), "1970-01-01T00:00:00Z");
        // 2000-01-01T00:00:00Z — century start, divisible-by-400 leap year.
        assert_eq!(iso8601_from_unix_secs(946_684_800), "2000-01-01T00:00:00Z");
        // 2000-02-29T00:00:00Z — leap day in a divisible-by-400 century year.
        assert_eq!(iso8601_from_unix_secs(951_782_400), "2000-02-29T00:00:00Z");
        // 2001-09-09T01:46:40Z — common reference timestamp (1e9 seconds).
        assert_eq!(
            iso8601_from_unix_secs(1_000_000_000),
            "2001-09-09T01:46:40Z"
        );
        // 2023-11-14T22:13:20Z (1.7e9 seconds) — sanity check in current era.
        assert_eq!(
            iso8601_from_unix_secs(1_700_000_000),
            "2023-11-14T22:13:20Z"
        );
        // 2024-02-29T00:00:00Z — leap day in an ordinary (divisible-by-4) leap year.
        assert_eq!(
            iso8601_from_unix_secs(1_709_164_800),
            "2024-02-29T00:00:00Z"
        );
        // 2024-03-01T00:00:00Z — day after the leap day, guards off-by-one.
        assert_eq!(
            iso8601_from_unix_secs(1_709_251_200),
            "2024-03-01T00:00:00Z"
        );
        // 2024-12-31T23:59:59Z — last second of a leap year.
        assert_eq!(
            iso8601_from_unix_secs(1_735_689_599),
            "2024-12-31T23:59:59Z"
        );
    }

    #[test]
    fn test_hex_encode_lowercase() {
        let bytes = [0xAB, 0xCD, 0xEF, 0x01];
        let hex = hex_encode(&bytes);
        assert_eq!(hex, "abcdef01");
        // Confirm all lowercase
        assert_eq!(hex, hex.to_lowercase());
    }
}

// ── Durable persistence tests (issue #4715) ────────────────────────────────
// Mutex poisoning and repair races against non-cooperator writers.

#[cfg(test)]
mod persistence_tests {
    use super::*;
    use crate::audit_store::RepairEvent;
    use std::io::Write as _;
    use std::path::Path;

    /// Poison the state mutex by panicking while holding it, simulating a
    /// failed in-flight state update. Goes through `lock_state()` so the
    /// guard's panic-time latch runs, exactly as for a real mid-update
    /// panic inside the logger.
    fn poison_state(logger: &AuditLogger) {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = logger.lock_state();
            panic!("injected panic while holding the audit state mutex");
        }));
        assert!(result.is_err(), "injection must panic");
    }

    fn temp_store() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        (dir, path)
    }

    /// Store holding two persisted entries plus a partial final line.
    /// Returns `(original_bytes, damaged_line_start)`.
    fn corrupt_store(path: &Path) -> (Vec<u8>, usize) {
        {
            let logger = AuditLogger::with_store(path).expect("open");
            logger.log("agent-1", "data.read", "allow");
            logger.log("agent-1", "shell:rm", "deny");
            logger.close().expect("close persists");
        }
        let original = std::fs::read(path).expect("store bytes");
        let at = line_start_after_last_newline(&original);
        let cut = original.len() - 10;
        assert!(cut > at, "tail must be longer than one line");
        std::fs::write(path, &original[..cut]).expect("truncate store");
        (original, at)
    }

    /// Offset where the final (newline-terminated) line starts.
    fn line_start_after_last_newline(bytes: &[u8]) -> usize {
        bytes
            .strip_suffix(b"\n")
            .and_then(|body| body.iter().rposition(|&b| b == b'\n'))
            .map(|i| i + 1)
            .unwrap_or(0)
    }

    // ── Mutex poisoning ───────────────────────────────────────────────────

    #[test]
    fn memory_only_state_is_not_latched_by_a_foreign_panic() {
        let logger = AuditLogger::new();
        logger.log("agent-1", "action", "allow");
        poison_state(&logger);
        // The injected panic never mutated the chain, and a memory-only
        // logger has no store to re-anchor from: it keeps verifying exactly
        // the chain it holds instead of latching a permanent failure.
        assert!(
            logger.verify(),
            "an unrelated panic must not fault memory-only state"
        );
        let entry = logger.log("agent-1", "action", "deny");
        assert_eq!(entry.seq, 1, "logging still recovers the guard");
        assert!(logger.verify());
        assert_eq!(logger.entries().len(), 2, "entries stay readable");
    }

    #[test]
    fn persistent_poison_re_anchors_on_next_append() {
        let (_dir, path) = temp_store();
        let logger = AuditLogger::with_store(&path).expect("open");
        logger.log("agent-1", "action", "allow");
        poison_state(&logger);
        assert!(!logger.verify(), "poisoned state fails closed");
        let entry = logger.log("agent-1", "action", "deny");
        assert_eq!(entry.seq, 1);
        assert!(logger.verify(), "the append re-anchored state from disk");
        assert_eq!(logger.entry_status(0), Some(EntryStatus::Durable));
        assert_eq!(logger.persistence_mode(), PersistenceMode::Healthy);
    }

    #[test]
    fn poison_re_anchors_on_flush() {
        let (_dir, path) = temp_store();
        let logger = AuditLogger::with_store(&path).expect("open");
        logger.log("agent-1", "action", "allow");
        poison_state(&logger);
        assert!(!logger.verify());
        assert_eq!(logger.flush().expect("flush"), 0);
        assert!(logger.verify(), "flush re-anchored state from disk");
    }

    #[test]
    fn poison_re_anchors_on_repair() {
        let (_dir, path) = temp_store();
        let logger = AuditLogger::with_store(&path).expect("open");
        logger.log("agent-1", "action", "allow");
        poison_state(&logger);
        assert!(!logger.verify());
        let report = logger.repair().expect("healthy store: no-op repair");
        assert_eq!(report.entries_removed, 0);
        assert!(logger.verify(), "repair re-anchored state from disk");
    }

    #[test]
    fn poison_stale_watermarks_are_corrected_by_re_anchor() {
        let (_dir, path) = temp_store();
        let logger = AuditLogger::with_store(&path).expect("open");
        logger.log("agent-1", "action", "allow");
        // Corrupt the watermarks while the lock is poisoned.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut guard = logger.lock_state();
            guard.on_disk_up_to = Some(99);
            guard.durable_up_to = Some(99);
            panic!("injected panic after watermark corruption");
        }));
        assert!(result.is_err());
        assert!(!logger.verify(), "stale persistence claim fails closed");
        assert_eq!(logger.flush().expect("flush"), 0);
        assert!(logger.verify(), "re-anchor corrected the watermarks");
        assert_eq!(logger.entry_status(0), Some(EntryStatus::Durable));
        assert_eq!(logger.persistence_mode(), PersistenceMode::Healthy);
    }

    // ── Repair races against external writers ────────────────────────────

    #[test]
    fn repair_recaptures_external_append_then_truncates() {
        let (_dir, path) = temp_store();
        let (original, at) = corrupt_store(&path);
        let damaged = std::fs::read(&path).expect("damaged bytes");
        let _ = original;

        let logger = AuditLogger::with_store(&path).expect("open");
        assert!(!logger.verify());

        let mut cycles: Vec<usize> = Vec::new();
        let report = logger
            .repair_with_hook(&mut |event| {
                let RepairEvent::BeforeValidation { cycle } = event;
                cycles.push(cycle);
                if cycle == 1 {
                    // A non-cooperator appends between capture and validation.
                    let mut file = OpenOptions::new().append(true).open(&path).expect("open");
                    file.write_all(b"EXTERNAL-WRITER\n").expect("append");
                }
            })
            .expect("repair completes despite the external append");

        assert_eq!(
            cycles,
            vec![1, 2],
            "validation ran twice: recapture, then match"
        );
        assert_eq!(report.truncated_at, at as u64);
        assert_eq!(report.entries_removed, 1);
        assert_eq!(
            report.quarantines.len(),
            1,
            "delta-recapture reuses the original artifact"
        );
        assert!(report.unverified.is_empty());
        let q = &report.quarantines[0];
        assert_eq!(q.origin, ArtifactOrigin::CurrentInvocation);
        let q_bytes = std::fs::read(&q.path).expect("artifact bytes");
        assert_eq!(q_bytes.len() as u64, q.length);
        assert!(
            q_bytes.starts_with(&damaged[at..]),
            "original damaged tail preserved"
        );
        assert!(
            q_bytes.ends_with(b"EXTERNAL-WRITER\n"),
            "external bytes preserved in quarantine"
        );
        assert_eq!(
            std::fs::read(&path).expect("healed"),
            damaged[..at],
            "store healed to the valid prefix"
        );
        let scan = scan_bytes(&std::fs::read(&path).expect("read"));
        assert_eq!(scan.state, crate::audit_store::ScanState::Healthy);
        assert!(logger.verify(), "re-anchored logger verifies");
    }

    // ── Repeated external mutation aborts without destructive ops ────────

    #[test]
    fn repeated_external_mutation_aborts_repair_without_destructive_ops() {
        let (_dir, path) = temp_store();
        let (_original, at) = corrupt_store(&path);
        let damaged = std::fs::read(&path).expect("damaged bytes");

        // Leftover crash artifacts to be classified at the abort: a prefix
        // of the final tail (PartialWrite) and unrelated bytes
        // (ContentMismatch). The tail flips once per cycle below, so build
        // the prefix from the final (odd-flip) state.
        let mut flipped = damaged.clone();
        flipped[at] ^= 0xFF;
        let part_prefix = PathBuf::from(format!("{}.quarantine-1.part", path.display()));
        std::fs::write(&part_prefix, &flipped[at..flipped.len() - 3]).expect("prefix part");
        let part_mismatch = PathBuf::from(format!("{}.quarantine-2.part", path.display()));
        std::fs::write(
            &part_mismatch,
            b"unrelated capture bytes that match nothing",
        )
        .expect("mismatch part");

        let logger = AuditLogger::with_store(&path).expect("open");
        assert!(!logger.verify());

        let mut cycles: Vec<usize> = Vec::new();
        let err = logger
            .repair_with_hook(&mut |event| {
                let RepairEvent::BeforeValidation { cycle } = event;
                cycles.push(cycle);
                // The non-cooperator rewrites the tail before every check.
                let mut bytes = std::fs::read(&path).expect("read");
                bytes[at] ^= 0xFF;
                std::fs::write(&path, &bytes).expect("write");
            })
            .expect_err("repair must abort after exhausting its cycles");

        assert_eq!(cycles, vec![1, 2, 3]);
        match err {
            PersistenceError::RepairRace {
                attempts,
                last_offset,
                complete,
                unverified,
            } => {
                assert_eq!(attempts, 3, "MAX_REPAIR_ATTEMPTS exhausted");
                assert_eq!(last_offset, at as u64);
                assert_eq!(complete.len(), 4, "every capture retained and verified");
                assert_eq!(unverified.len(), 2);
                assert!(unverified
                    .iter()
                    .any(|u| u.reason == UnverifiedReason::PartialWrite));
                assert!(unverified
                    .iter()
                    .any(|u| u.reason == UnverifiedReason::ContentMismatch));
            }
            other => panic!("expected RepairRace, got: {other}"),
        }

        // Zero destructive store operations: only the external writer's
        // own bytes differ, and nothing was truncated.
        let after = std::fs::read(&path).expect("read");
        assert_eq!(after.len(), damaged.len(), "no truncation happened");
        assert_eq!(after[..at], damaged[..at], "valid prefix untouched");
        assert!(!logger.verify(), "still latched: repair is required");
        assert!(matches!(
            logger.flush(),
            Err(PersistenceError::RepairRequired { .. })
        ));
        assert!(part_prefix.exists() && part_mismatch.exists(), "retained");

        // The writer stops; the next repair completes normally.
        let report = logger.repair().expect("recovery repair");
        assert_eq!(report.truncated_at, at as u64);
        assert_eq!(
            report.quarantines.len(),
            5,
            "four prior captures plus the recovery capture"
        );
        assert_eq!(
            std::fs::read(&path).expect("healed"),
            damaged[..at],
            "store healed to the valid prefix"
        );
        assert!(logger.verify(), "re-anchored logger verifies");
    }

    // ── Lock acquisition is bounded ──────────────────────────────────────

    #[test]
    fn lock_acquisition_times_out_instead_of_blocking_forever() {
        let (_dir, path) = temp_store();
        let _held =
            crate::audit_store::SidecarLock::acquire(&path, std::time::Duration::from_millis(50))
                .expect("first lock");
        let err = match crate::audit_store::SidecarLock::acquire(
            &path,
            std::time::Duration::from_millis(50),
        ) {
            Ok(_) => panic!("second acquisition must time out"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
    }

    // ── Hostile sequence numbers fail closed ─────────────────────────────

    #[test]
    fn sequence_overflow_fails_closed_instead_of_panicking() {
        let (_dir, path) = temp_store();
        let mut entry = AuditEntry {
            seq: u64::MAX,
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            agent_id: "agent-1".to_string(),
            action: "action".to_string(),
            decision: "allow".to_string(),
            previous_hash: String::new(),
            hash: String::new(),
            skill_audit_metadata: None,
        };
        entry.hash = compute_hash(&entry);
        let mut line = serde_json::to_string(&entry).expect("serialise");
        line.push('\n');
        std::fs::write(&path, line).expect("write store");

        // Must not panic (debug overflow) or wrap (release): the store fails
        // closed and appends stay in memory.
        let logger = AuditLogger::with_store(&path).expect("open");
        assert!(!logger.verify());
        let appended = logger.log("agent-1", "after", "allow");
        assert_eq!(appended.seq, 0, "no sequence is derived from an overflow");
    }

    // ── A foreign panic does not fault memory-only state ─────────────────

    #[test]
    fn memory_only_logger_is_not_faulted_by_an_unrelated_panic() {
        let logger = AuditLogger::new();
        logger.log("agent-1", "action", "allow");

        struct LogOnDrop<'a>(&'a AuditLogger);
        impl Drop for LogOnDrop<'_> {
            fn drop(&mut self) {
                self.0.log("agent-1", "from-drop", "allow");
            }
        }

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = LogOnDrop(&logger);
            panic!("unrelated failure");
        }));
        assert!(result.is_err(), "the panic is caught");
        assert!(
            logger.verify(),
            "logging from a Drop during an unrelated panic must not fault the chain"
        );
    }
    #[test]
    fn try_log_retries_lock_during_backoff() {
        let (_dir, path) = temp_store();
        let logger = AuditLogger::with_store(&path).expect("open");
        logger.log("agent-1", "seed", "allow");

        // Hold the sidecar lock to force an initial timeout/backoff.
        let _held =
            crate::audit_store::SidecarLock::acquire(&path, std::time::Duration::from_millis(50))
                .expect("hold lock");
        let err = logger.try_log("agent-1", "refused", "deny").unwrap_err();
        assert!(matches!(
            err,
            PersistenceError::NotAllocated {
                reason: NotAllocatedReason::Unavailable
            }
        ));
        drop(_held);

        // Fail-closed path must try the lock again immediately, not wait out
        // the backoff window.
        let entry = logger
            .try_log("agent-1", "after-release", "allow")
            .expect("lock is free");
        assert_eq!(
            entry.seq, 1,
            "refused call must not consume a sequence number"
        );
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(!text.contains("refused"));
        assert!(text.contains("after-release"));
    }

    #[test]
    fn backoff_is_capped_at_lock_timeout() {
        let (_dir, path) = temp_store();
        let logger = AuditLogger::with_store(&path).expect("open");
        for _ in 0..8 {
            logger.back_off_lock();
        }
        let backoff = logger
            .lock_backoff
            .load(std::sync::atomic::Ordering::Relaxed);
        let timeout_ms = logger
            .persistence
            .as_ref()
            .map(|c| c.options.lock_timeout.as_millis() as u64)
            .unwrap();
        assert!(
            backoff <= timeout_ms,
            "backoff {backoff}ms exceeded timeout {timeout_ms}ms"
        );
    }

    #[test]
    fn held_lock_refusal_leaves_no_record() {
        let (_dir, path) = temp_store();
        let logger = AuditLogger::with_store(&path).expect("open");
        logger.log("agent-1", "seed", "allow");
        let _held =
            crate::audit_store::SidecarLock::acquire(&path, std::time::Duration::from_secs(1))
                .expect("hold lock");
        let err = logger.try_log("agent-1", "blocked", "deny").unwrap_err();
        assert!(matches!(
            err,
            PersistenceError::NotAllocated {
                reason: NotAllocatedReason::Unavailable
            }
        ));
        assert_eq!(
            logger.entries().len(),
            1,
            "refused entry must not be retained"
        );
        drop(_held);
        logger
            .try_log("agent-1", "after", "allow")
            .expect("after release");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(!text.contains("blocked"));
        assert!(text.contains("after"));
    }

    #[test]
    fn adoption_with_no_pending_entries_skips_scan() {
        let (_dir, path) = temp_store();
        let logger = AuditLogger::with_store_and_max_entries(&path, 5).expect("open");
        logger.log("agent-1", "seed", "allow");
        {
            let other = AuditLogger::with_store(&path).expect("other");
            for i in 0..3 {
                other.log("agent-2", &format!("ext-{i}"), "allow");
            }
            other.close().expect("close");
        }
        // No pending entries in this logger, so adoption should not report a
        // conflict and should leave the store healthy.
        assert!(!logger.has_pending());
        let _entry = logger.log("agent-1", "after", "allow");
        assert!(!logger.has_conflicts());
        assert!(logger.verify());
    }
}
