// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Durable audit persistence tests for `AuditLogger` (issue #4715).
//!
//! Covers the acceptance criteria — restart round-trip, fail-closed
//! verification on corrupt/truncated stores, concurrent workers against one
//! store, and the unchanged in-memory default — plus the lifecycle
//! surface: `flush()`, `close()`, `log_durable()`, `repair()`, conflict
//! reconciliation, quarantine classification, fail-closed `try_log()`, and
//! degraded modes.

use agentmesh::audit::{
    ArtifactOrigin, ConflictResolution, EntryStatus, NotAllocatedReason, PersistenceError,
    PersistenceMode, StoreOptions, UnverifiedReason,
};
use agentmesh::{AgentMeshClient, AuditLogger};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

fn temp_store() -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("audit.jsonl");
    (dir, path)
}

/// Sidecar lock path (`<store>.lock`), mirroring `lock_path`.
fn lock_path(store: &Path) -> PathBuf {
    let mut os = store.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

/// Start byte offset of the last line in `bytes` (the line terminated by
/// the final newline, or the trailing unterminated region).
fn last_line_start(bytes: &[u8]) -> usize {
    let body = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    body.iter()
        .rposition(|&b| b == b'\n')
        .map(|i| i + 1)
        .unwrap_or(0)
}

/// Truncate the last 10 bytes of the store (a partial final JSON line).
/// Returns the original bytes and the offset where the damaged line starts.
fn corrupt_last_line(path: &Path) -> (Vec<u8>, usize) {
    let original = fs::read(path).expect("store bytes");
    let at = last_line_start(&original);
    let cut = original.len() - 10;
    assert!(cut > at, "tail must be longer than one line");
    fs::write(path, &original[..cut]).expect("truncate store");
    (original, at)
}

fn set_readonly(path: &Path, yes: bool) {
    let mut perms = fs::metadata(path).expect("metadata").permissions();
    perms.set_readonly(yes);
    fs::set_permissions(path, perms).expect("set permissions");
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Every quarantine artifact belonging to `store`, sorted by path.
fn quarantine_artifacts(dir: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = fs::read_dir(dir)
        .expect("read dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .map(|n| n.to_string_lossy().contains(".quarantine-"))
                .unwrap_or(false)
        })
        .collect();
    found.sort();
    found
}

// ── E: restart round-trip ──────────────────────────────────────────────────

#[test]
fn restart_round_trip_preserves_entries_and_verify() {
    let (_dir, path) = temp_store();
    let logger = AuditLogger::with_store_and_options(&path, None, {
        let mut options = StoreOptions::default();
        options.fsync_each_write = true;
        options
    })
    .expect("open store");
    let e0 = logger.log("agent-1", "data.read", "allow");
    let e1 = logger.log("agent-1", "shell:rm", "deny");
    assert!(logger.verify());
    assert_eq!(logger.entry_status(0), Some(EntryStatus::Durable));
    assert_eq!(logger.entry_status(1), Some(EntryStatus::Durable));
    assert_eq!(logger.persistence_mode(), PersistenceMode::Healthy);
    drop(logger);

    let reopened = AuditLogger::with_store(&path).expect("reopen");
    assert!(reopened.verify());
    let entries = reopened.entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].hash, e0.hash, "round trip is byte-identical");
    assert_eq!(entries[1].hash, e1.hash);
    assert_eq!(entries[1].previous_hash, e0.hash);
    assert_eq!(reopened.entry_status(1), Some(EntryStatus::Durable));
    // The chain continues across the restart without reusing a sequence.
    let e2 = reopened.log("agent-1", "deploy.prod", "allow");
    assert_eq!(e2.seq, 2);
    assert_eq!(e2.previous_hash, e1.hash);
    assert!(reopened.verify());
    drop(reopened);

    let final_open = AuditLogger::with_store(&path).expect("final open");
    assert_eq!(final_open.entries().len(), 3);
    assert!(final_open.verify());
}

#[test]
fn windowed_store_keeps_full_history_while_memory_windows() {
    let (_dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store_and_max_entries(&path, 2).expect("open");
        for i in 0..4 {
            logger.log("agent-1", "action", &format!("decision-{i}"));
        }
        assert_eq!(logger.entries().len(), 2, "memory keeps only the window");
        assert!(logger.verify(), "seam re-anchors the windowed chain");
    }
    // The store itself keeps the full history.
    let stored = fs::read_to_string(&path).expect("store");
    assert_eq!(stored.lines().count(), 4);

    let reopened = AuditLogger::with_store_and_max_entries(&path, 2).expect("reopen");
    assert!(reopened.verify());
    let entries = reopened.entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].seq, 2);
    assert_eq!(entries[1].seq, 3);
}

// ── V/T: fail-closed verification on damaged stores ────────────────────────

#[test]
fn corrupt_store_fails_closed_then_repairs_with_quarantine() {
    let (_dir, path) = temp_store();
    let logger = AuditLogger::with_store(&path).expect("open");
    logger.log("agent-1", "data.read", "allow");
    logger.log("agent-1", "shell:rm", "deny");
    logger.close().expect("close persists");
    drop(logger);

    let (_original, at) = corrupt_last_line(&path);

    // Fail-closed open: entries stay in memory, nothing counts as persisted.
    // The damaged line never parsed, so only the intact prefix is loaded.
    let reopened = AuditLogger::with_store(&path).expect("fail-closed open");
    assert!(!reopened.verify());
    assert_eq!(
        reopened.persistence_mode(),
        PersistenceMode::Pending { pending: 1 }
    );
    assert!(reopened.has_pending());
    assert_eq!(reopened.entry_status(0), Some(EntryStatus::Pending));

    // Appends while latched are memory-only and leave the bytes untouched.
    let e2 = reopened.log("agent-1", "deploy.prod", "allow");
    assert_eq!(
        e2.seq, 1,
        "the damaged entry's sequence is unknown; appends continue the parsed chain"
    );
    assert_eq!(reopened.entry_status(e2.seq), Some(EntryStatus::Pending));
    let damaged = fs::read(&path).expect("damaged bytes");
    assert!(matches!(
        reopened.flush(),
        Err(PersistenceError::RepairRequired { .. })
    ));
    assert_eq!(
        fs::read(&path).expect("read back"),
        damaged,
        "latched appends must not touch the store"
    );

    // Repair truncates to the valid prefix and quarantines the damaged tail.
    let report = reopened.repair().expect("repair");
    assert_eq!(report.truncated_at, at as u64);
    assert_eq!(report.entries_removed, 1);
    assert_eq!(report.quarantines.len(), 1);
    assert!(report.unverified.is_empty());
    let q = &report.quarantines[0];
    assert_eq!(q.origin, ArtifactOrigin::CurrentInvocation);
    let q_bytes = fs::read(&q.path).expect("quarantine bytes");
    assert_eq!(q_bytes.len() as u64, q.length);
    assert_eq!(
        q_bytes,
        damaged[at..],
        "quarantine preserves the damaged tail byte-for-byte"
    );
    assert_eq!(
        sha256_hex(&q_bytes),
        q.sha256,
        "recorded digest matches the artifact"
    );
    assert_eq!(
        fs::read(&path).expect("healed bytes"),
        damaged[..at],
        "store healed to the valid prefix"
    );
    assert!(reopened.verify(), "re-anchored logger verifies again");
    assert_eq!(reopened.entry_status(0), Some(EntryStatus::Durable));
    assert_eq!(reopened.entry_status(e2.seq), Some(EntryStatus::Pending));
    assert_eq!(
        reopened.persistence_mode(),
        PersistenceMode::Pending { pending: 1 }
    );
    drop(reopened);

    // The damaged line was quarantined, not healed: only the intact
    // prefix survives in the store.
    let clean = AuditLogger::with_store(&path).expect("clean open");
    assert!(clean.verify());
    assert_eq!(clean.entries().len(), 1);
}

#[test]
fn external_truncation_while_open_fails_closed_then_repairs() {
    let (_dir, path) = temp_store();
    let logger = AuditLogger::with_store(&path).expect("open");
    logger.log("agent-1", "data.read", "allow");
    logger.log("agent-1", "shell:rm", "deny");
    let original = fs::read(&path).expect("store bytes");
    let line1_start = original.iter().position(|&b| b == b'\n').unwrap() + 1;

    // An external actor shortens the store below the recorded end offset.
    fs::write(&path, &original[..original.len() - 10]).expect("truncate");
    let damaged = fs::read(&path).expect("damaged bytes");

    let e2 = logger.log("agent-1", "deploy.prod", "allow");
    assert_eq!(e2.seq, 2, "the entry is still recorded");
    assert!(!logger.verify(), "truncated store fails closed");
    assert!(matches!(
        logger.flush(),
        Err(PersistenceError::RepairRequired { .. })
    ));

    let report = logger.repair().expect("repair");
    assert_eq!(report.truncated_at, line1_start as u64);
    assert_eq!(report.entries_removed, 1);
    assert_eq!(report.quarantines.len(), 1);
    let q_bytes = fs::read(&report.quarantines[0].path).expect("quarantine");
    assert_eq!(
        q_bytes,
        damaged[line1_start..],
        "quarantine holds the surviving bytes of the destroyed line"
    );
    assert!(
        original[line1_start..].starts_with(&q_bytes),
        "quarantined bytes are a prefix of the original line"
    );

    // The destroyed line is no longer claimed as persisted.
    assert!(logger.verify());
    assert_eq!(logger.entry_status(0), Some(EntryStatus::Durable));
    assert_eq!(logger.entry_status(1), Some(EntryStatus::Pending));
    assert_eq!(logger.entry_status(2), Some(EntryStatus::Pending));

    // Flush re-persists the surviving chain entries.
    assert_eq!(logger.flush().expect("flush"), 2);
    assert!(logger.verify());
    drop(logger);

    let reopened = AuditLogger::with_store(&path).expect("reopen");
    assert!(reopened.verify());
    assert_eq!(reopened.entries().len(), 3);
}

#[test]
fn external_deletion_fails_closed_until_restored() {
    let (_dir, path) = temp_store();
    let logger = AuditLogger::with_store(&path).expect("open");
    logger.log("agent-1", "data.read", "allow");
    logger.log("agent-1", "shell:rm", "deny");
    let original = fs::read(&path).expect("store bytes");
    fs::remove_file(&path).expect("delete store");

    let e2 = logger.log("agent-1", "deploy.prod", "allow");
    assert_eq!(e2.seq, 2);
    assert!(!logger.verify(), "vanished store fails closed");
    assert!(matches!(
        logger.flush(),
        Err(PersistenceError::RepairRequired { .. })
    ));
    let err = logger.repair().expect_err("no false no-op repair");
    assert!(err.to_string().contains("removed externally"), "got: {err}");

    fs::write(&path, &original).expect("restore store");
    let report = logger.repair().expect("repair after restore");
    assert_eq!(report.entries_removed, 0);
    assert!(logger.verify());
    assert_eq!(logger.flush().expect("drain"), 1);
    assert_eq!(logger.persistence_mode(), PersistenceMode::Healthy);
    drop(logger);

    let reopened = AuditLogger::with_store(&path).expect("reopen");
    assert_eq!(reopened.entries().len(), 3);
    assert!(reopened.verify());
}

// ── In-memory default and API compatibility ────────────────────────────────

#[test]
fn memory_only_default_is_unchanged() {
    let logger = AuditLogger::new();
    let e0 = logger.log("agent-1", "data.read", "allow");
    logger.log("agent-1", "shell:rm", "deny");
    assert!(logger.verify());
    assert_eq!(logger.persistence_mode(), PersistenceMode::MemoryOnly);
    assert_eq!(logger.entry_status(0), Some(EntryStatus::MemoryOnly));
    assert!(!logger.has_pending());
    assert!(!logger.has_conflicts());
    assert!(!logger.is_closed());
    assert!(logger.conflicts().is_empty());
    assert_eq!(logger.entries()[0].hash, e0.hash);

    // Every durable operation refuses without a store.
    assert!(matches!(logger.flush(), Err(PersistenceError::NoStore)));
    assert!(matches!(logger.repair(), Err(PersistenceError::NoStore)));
    assert!(matches!(logger.close(), Err(PersistenceError::NoStore)));
    assert!(matches!(
        logger.resolve_conflicts(ConflictResolution::Discard),
        Err(PersistenceError::NoStore)
    ));
    assert!(matches!(
        logger.log_durable("agent-1", "action", "allow"),
        Err(PersistenceError::NotAllocated {
            reason: NotAllocatedReason::NoStore
        })
    ));

    // The capped constructor behaves exactly as before.
    let capped = AuditLogger::with_max_entries(2);
    for i in 0..3 {
        capped.log("agent-1", "action", &format!("decision-{i}"));
    }
    assert_eq!(capped.entries().len(), 2);
    assert!(capped.verify());
}

#[test]
fn export_json_format_is_unchanged_for_persistent_loggers() {
    let memory = AuditLogger::new();
    memory.log("agent-1", "data.read", "allow");
    let (_dir, path) = temp_store();
    let store = AuditLogger::with_store(&path).expect("open");
    store.log("agent-1", "data.read", "allow");

    let memory_json: Vec<serde_json::Value> =
        serde_json::from_str(&memory.export_json()).expect("memory export parses");
    let store_json: Vec<serde_json::Value> =
        serde_json::from_str(&store.export_json()).expect("store export parses");
    assert_eq!(memory_json.len(), 1);
    assert_eq!(store_json.len(), 1);
    for field in [
        "seq",
        "timestamp",
        "agent_id",
        "action",
        "decision",
        "previous_hash",
        "hash",
    ] {
        assert!(
            memory_json[0].get(field).is_some(),
            "memory export missing field {field}"
        );
        assert!(
            store_json[0].get(field).is_some(),
            "store export missing field {field}"
        );
    }
    // Plain entries keep the legacy shape (no metadata field emitted).
    assert!(memory_json[0].get("skill_audit_metadata").is_none());
    assert!(store_json[0].get("skill_audit_metadata").is_none());
}

// ── A/K: sidecar lock identity ─────────────────────────────────────────────

#[test]
fn sidecar_lock_is_created_on_open_and_never_removed() {
    let (_dir, path) = temp_store();
    let lock = lock_path(&path);
    let logger = AuditLogger::with_store(&path).expect("open");
    assert!(lock.exists(), "opening the store creates the sidecar lock");
    logger.log("agent-1", "action", "allow");
    drop(logger);
    assert!(lock.exists(), "the lock file survives the logger");
    let again = AuditLogger::with_store(&path).expect("reopen");
    again.log("agent-1", "action", "allow");
    drop(again);
    assert!(lock.exists(), "lock identity is stable across runs");
}

// ── B: state predicates ────────────────────────────────────────────────────

#[test]
fn predicates_track_the_persistence_lifecycle() {
    let (_dir, path) = temp_store();
    let logger = AuditLogger::with_store(&path).expect("open");
    assert_eq!(logger.persistence_mode(), PersistenceMode::Healthy);
    let e0 = logger.log("agent-1", "action", "allow");
    // Plain log(): written but not synced.
    assert_eq!(logger.entry_status(e0.seq), Some(EntryStatus::Written));
    assert!(!logger.has_pending());
    assert_eq!(logger.persistence_mode(), PersistenceMode::Healthy);

    logger.close().expect("close");
    assert!(logger.is_closed());
    assert_eq!(logger.persistence_mode(), PersistenceMode::Closed);
    // Post-close appends are recorded but never persisted.
    let e1 = logger.log("agent-1", "action", "allow");
    assert_eq!(logger.entry_status(e1.seq), Some(EntryStatus::Pending));
    assert!(logger.has_pending());
    assert_eq!(
        logger.persistence_mode(),
        PersistenceMode::Pending { pending: 1 }
    );
    assert!(
        logger.verify(),
        "integrity holds; only durability is pending"
    );
}

// ── Q: log_durable ─────────────────────────────────────────────────────────

#[test]
fn log_durable_confirms_sync_and_refuses_when_unavailable() {
    let (_dir, path) = temp_store();
    let logger = AuditLogger::with_store(&path).expect("open");
    let durable = logger
        .log_durable("agent-1", "action", "allow")
        .expect("durable append");
    assert_eq!(logger.entry_status(durable.seq), Some(EntryStatus::Durable));
    assert!(logger.verify());

    // A plain log stays merely Written until flush syncs it.
    let plain = logger.log("agent-1", "action", "deny");
    assert_eq!(logger.entry_status(plain.seq), Some(EntryStatus::Written));
    assert_eq!(logger.flush().expect("flush"), 0);
    assert_eq!(logger.entry_status(plain.seq), Some(EntryStatus::Durable));
    assert!(logger.verify());

    // Memory-only loggers refuse durable allocation outright.
    assert!(matches!(
        AuditLogger::new().log_durable("a", "b", "c"),
        Err(PersistenceError::NotAllocated {
            reason: NotAllocatedReason::NoStore
        })
    ));
}

// ── CL: close lifecycle ────────────────────────────────────────────────────

#[test]
fn close_latches_after_a_successful_flush_and_is_idempotent() {
    let (_dir, path) = temp_store();
    let logger = AuditLogger::with_store(&path).expect("open");
    logger.log("agent-1", "action", "allow");
    logger.close().expect("close");
    logger.close().expect("second close is a no-op");
    assert!(logger.is_closed());
    assert!(matches!(logger.flush(), Err(PersistenceError::Closed)));
    assert!(matches!(
        logger.log_durable("a", "b", "c"),
        Err(PersistenceError::NotAllocated {
            reason: NotAllocatedReason::Closed
        })
    ));
    // Verify and repair stay available after close.
    let report = logger.repair().expect("repair after close");
    assert_eq!(report.entries_removed, 0);
    assert!(logger.verify());
    drop(logger);

    let reopened = AuditLogger::with_store(&path).expect("reopen");
    assert_eq!(reopened.entries().len(), 1);
    assert!(reopened.verify());
}

#[test]
fn failed_close_leaves_the_logger_open_for_retry() {
    let (_dir, path) = temp_store();
    let logger = AuditLogger::with_store(&path).expect("open");
    logger.log("agent-1", "action", "allow");
    set_readonly(&path, true);
    let pending = logger.log("agent-1", "action", "deny"); // write fails → Pending
    assert_eq!(logger.entry_status(pending.seq), Some(EntryStatus::Pending));
    let err = logger.close().expect_err("close must not latch on failure");
    assert!(
        matches!(
            err,
            PersistenceError::FlushIncomplete {
                resolved: 0,
                unresolved: 1,
                ..
            }
        ),
        "got: {err}"
    );
    assert!(!logger.is_closed());
    set_readonly(&path, false);
    logger.close().expect("retry succeeds");
    assert!(logger.is_closed());
}

// ── C/X: conflict detection and reconciliation ─────────────────────────────

#[test]
fn conflict_island_is_reported_refused_and_discarded() {
    let (_dir, path) = temp_store();
    let e1_hash;
    {
        let logger = AuditLogger::with_store(&path).expect("open");
        logger.log("agent-1", "data.read", "allow");
        let e1 = logger.log("agent-1", "shell:rm", "deny");
        e1_hash = e1.hash;
        logger.close().expect("close");
    }
    // Fork the store externally: replay line 1 so it contradicts the
    // accepted tip (self-valid hash, duplicate sequence).
    let original = fs::read(&path).expect("store bytes");
    let line1_start = original.iter().position(|&b| b == b'\n').unwrap() + 1;
    let mut forked = original.clone();
    forked.extend_from_slice(&original[line1_start..]);
    fs::write(&path, &forked).expect("write fork");

    let logger = AuditLogger::with_store(&path).expect("fail-closed open");
    assert!(logger.has_conflicts());
    assert!(!logger.verify(), "conflicted store fails closed");
    assert_eq!(logger.persistence_mode(), PersistenceMode::Conflicted);
    let conflicts = logger.conflicts();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].seq, 1);
    assert_eq!(conflicts[0].hash, e1_hash);

    // Refuse never mutates the store.
    let before = fs::read(&path).expect("bytes");
    let err = logger
        .resolve_conflicts(ConflictResolution::Refuse)
        .expect_err("refuse must not resolve");
    assert!(matches!(err, PersistenceError::ConflictUnresolved { .. }));
    assert!(
        err.to_string().contains("1 distinct seq(s): 1"),
        "distinct-seq display, got: {err}"
    );
    assert_eq!(
        fs::read(&path).expect("bytes"),
        before,
        "Refuse is read-only"
    );

    // Operations requiring a clean chain fail closed while conflicted.
    assert!(matches!(
        logger.flush(),
        Err(PersistenceError::ConflictUnresolved { .. })
    ));
    assert!(matches!(
        logger.repair(),
        Err(PersistenceError::ConflictUnresolved { .. })
    ));
    assert!(matches!(
        logger.log_durable("a", "b", "c"),
        Err(PersistenceError::NotAllocated {
            reason: NotAllocatedReason::Unavailable
        })
    ));
    // A plain log is still recorded, memory-only, and the conflict
    // outranks pending entries in the mode report.
    let pending = logger.log("agent-1", "action", "allow");
    assert_eq!(logger.entry_status(pending.seq), Some(EntryStatus::Pending));
    assert_eq!(logger.persistence_mode(), PersistenceMode::Conflicted);

    // Discard quarantines the island, rewrites accepted lines only, and
    // returns the discarded entries.
    let discarded = logger
        .resolve_conflicts(ConflictResolution::Discard)
        .expect("discard");
    assert_eq!(discarded.len(), 1);
    assert_eq!(discarded[0].hash, e1_hash);
    let healed = fs::read(&path).expect("healed bytes");
    assert!(
        healed.starts_with(&original),
        "accepted lines are preserved byte-identical"
    );
    assert_eq!(
        healed.iter().filter(|&&b| b == b'\n').count(),
        3,
        "accepted chain plus the drained pending"
    );
    assert!(!logger.has_conflicts());
    assert!(logger.conflicts().is_empty());
    assert!(logger.verify());
    assert_eq!(logger.persistence_mode(), PersistenceMode::Healthy);

    // The discarded fork survives as a quarantine artifact.
    let artifacts = quarantine_artifacts(_dir.path());
    assert_eq!(artifacts.len(), 1);
    assert_eq!(
        fs::read(&artifacts[0]).expect("artifact"),
        &original[line1_start..],
        "quarantine holds the island bytes exactly"
    );
    drop(logger);
    let reopened = AuditLogger::with_store(&path).expect("reopen");
    assert_eq!(reopened.entries().len(), 3);
    assert!(reopened.verify());
}

#[test]
fn duplicate_seq_conflict_display_lists_distinct_sequence_numbers() {
    let (_dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store(&path).expect("open");
        logger.log("agent-1", "data.read", "allow");
        logger.log("agent-1", "shell:rm", "deny");
        logger.close().expect("close");
    }
    // Replay line 1 twice: the island holds two same-sequence members.
    let original = fs::read(&path).expect("store bytes");
    let line1_start = original.iter().position(|&b| b == b'\n').unwrap() + 1;
    let mut forked = original.clone();
    forked.extend_from_slice(&original[line1_start..]);
    forked.extend_from_slice(&original[line1_start..]);
    fs::write(&path, &forked).expect("write forks");

    let logger = AuditLogger::with_store(&path).expect("open");
    assert_eq!(logger.conflicts().len(), 2);
    assert!(logger.conflicts().iter().all(|c| c.seq == 1));
    let err = logger
        .resolve_conflicts(ConflictResolution::Refuse)
        .expect_err("refuse");
    assert!(
        err.to_string().contains("1 distinct seq(s): 1"),
        "duplicate sequences must be reported once, got: {err}"
    );

    let discarded = logger
        .resolve_conflicts(ConflictResolution::Discard)
        .expect("discard");
    assert_eq!(discarded.len(), 2);
    assert_eq!(discarded[0].hash, discarded[1].hash);
    assert_eq!(
        fs::read(&path).expect("healed"),
        original,
        "accepted lines untouched"
    );
    assert!(logger.verify());
    assert!(logger.conflicts().is_empty());
}

// ── Y: degraded multi-writer - flush adoption and forked pending entries ──

#[test]
fn flush_adopts_external_appends_and_surfaces_pending_forks() {
    let (_dir, path) = temp_store();
    let a = AuditLogger::with_store(&path).expect("open a");
    a.log("agent-a", "data.read", "allow");
    let b = AuditLogger::with_store(&path).expect("open b");

    // Worker A records a pending entry it cannot write.
    set_readonly(&path, true);
    let a_pending = a.log("agent-a", "shell:rm", "deny");
    assert_eq!(a.entry_status(a_pending.seq), Some(EntryStatus::Pending));
    set_readonly(&path, false);

    // Worker B appends its own entry at the same sequence (the fork).
    let b_entry = b.log("agent-b", "deploy.prod", "allow");
    assert_eq!(b_entry.seq, 1);

    // Flush adopts the external entry; A's forked pending surfaces as a
    // conflict instead of being written over it.
    let err = a.flush().expect_err("forked pending must not be written");
    match err {
        PersistenceError::ConflictUnresolved { conflicts } => {
            assert_eq!(conflicts.len(), 1);
            assert_eq!(conflicts[0].seq, 1);
            assert_eq!(conflicts[0].hash, a_pending.hash);
        }
        other => panic!("expected ConflictUnresolved, got: {other}"),
    }
    assert!(a.has_conflicts());
    assert!(!a.verify());

    // Discard quarantines only the fork; adopted lines stay byte-identical.
    let before = fs::read(&path).expect("bytes");
    let discarded = a
        .resolve_conflicts(ConflictResolution::Discard)
        .expect("discard");
    assert_eq!(discarded.len(), 1);
    assert_eq!(discarded[0].hash, a_pending.hash);
    assert_eq!(
        fs::read(&path).expect("bytes"),
        before,
        "Discard never rewrites accepted lines"
    );
    assert!(a.verify());
    assert_eq!(a.entries().len(), 2);
    assert!(b.verify(), "the other worker's view stays intact");
    drop(a);
    drop(b);

    let reopened = AuditLogger::with_store(&path).expect("reopen");
    assert_eq!(reopened.entries().len(), 2);
    assert!(reopened.verify());
}

// ── W/FQ: disk-write failure recovery and additive-only flush ──────────────

#[test]
fn write_failure_keeps_entry_pending_then_flush_recovers() {
    let (_dir, path) = temp_store();
    let logger = AuditLogger::with_store(&path).expect("open");
    logger.log("agent-1", "data.read", "allow");

    set_readonly(&path, true);
    let pending = logger.log("agent-1", "shell:rm", "deny");
    assert_eq!(logger.entry_status(pending.seq), Some(EntryStatus::Pending));
    assert!(logger.has_pending());
    assert_eq!(
        logger.persistence_mode(),
        PersistenceMode::Pending { pending: 1 }
    );
    assert!(
        logger.verify(),
        "integrity holds while durability is pending"
    );
    assert!(matches!(
        logger.log_durable("a", "b", "c"),
        Err(PersistenceError::NotAllocated {
            reason: NotAllocatedReason::Unavailable
        })
    ));

    // Flush reports the partial drain instead of failing silently, and it
    // is additive-only: not a byte changes while the store rejects writes.
    let frozen = fs::read(&path).expect("frozen bytes");
    let err = logger.flush().expect_err("readonly store cannot flush");
    assert!(
        matches!(
            err,
            PersistenceError::FlushIncomplete {
                resolved: 0,
                unresolved: 1,
                ..
            }
        ),
        "got: {err}"
    );
    assert_eq!(
        fs::read(&path).expect("bytes"),
        frozen,
        "flush is strictly additive"
    );

    // Heal the store: the next flush drains the pending remainder.
    set_readonly(&path, false);
    assert_eq!(logger.flush().expect("flush"), 1);
    assert_eq!(logger.persistence_mode(), PersistenceMode::Healthy);
    assert!(!logger.has_pending());
    assert!(logger.verify());
    let healed = fs::read(&path).expect("bytes");
    assert!(
        healed.starts_with(&frozen),
        "earlier bytes are never rewritten"
    );
    assert_eq!(
        healed.iter().filter(|&&b| b == b'\n').count(),
        2,
        "exactly the missing entry was appended"
    );
    drop(logger);

    let reopened = AuditLogger::with_store(&path).expect("reopen");
    assert_eq!(reopened.entries().len(), 2);
    assert!(reopened.verify());
}

// ── AC: concurrent workers against one store ───────────────────────────────

#[test]
fn concurrent_workers_append_to_one_store() {
    const WORKERS: usize = 4;
    const PER_WORKER: usize = 25;
    let (_dir, path) = temp_store();

    let barrier = std::sync::Barrier::new(WORKERS);
    std::thread::scope(|scope| {
        for worker in 0..WORKERS {
            let path = path.clone();
            let barrier = &barrier;
            scope.spawn(move || {
                let logger = AuditLogger::with_store(&path).expect("worker store");
                for i in 0..PER_WORKER {
                    logger.log(&format!("agent-{worker}"), &format!("action-{i}"), "allow");
                }
                // All writers are done; verify each worker's own view.
                barrier.wait();
                assert!(logger.verify(), "worker {worker} view verifies");
                assert_eq!(logger.persistence_mode(), PersistenceMode::Healthy);
            });
        }
    });

    // One store: every entry, one chain, no gaps or duplicate sequences.
    let reopened = AuditLogger::with_store(&path).expect("reopen");
    assert!(reopened.verify());
    let entries = reopened.entries();
    assert_eq!(entries.len(), WORKERS * PER_WORKER);
    let mut sequences: Vec<u64> = entries.iter().map(|e| e.seq).collect();
    sequences.sort_unstable();
    let expected: Vec<u64> = (0..(WORKERS * PER_WORKER) as u64).collect();
    assert_eq!(sequences, expected, "sequences are unique and gap-free");
    assert!(reopened.verify());
}

// ── M: two loggers sharing one store ───────────────────────────────────────

#[test]
fn two_loggers_on_one_store_converge_through_adoption() {
    let (_dir, path) = temp_store();
    let a = AuditLogger::with_store(&path).expect("open a");
    let b = AuditLogger::with_store(&path).expect("open b");

    a.log("agent-a", "action", "allow");
    a.log("agent-a", "action", "deny");
    let b_entry = b.log("agent-b", "action", "allow");
    assert_eq!(b_entry.seq, 2, "b adopted a's entries first");
    assert_eq!(b.entries().len(), 3);

    let a_entry = a.log("agent-a", "action", "allow");
    assert_eq!(a_entry.seq, 3, "a adopted b's entry");
    assert_eq!(a.entries().len(), 4);
    assert!(a.verify());
    assert!(b.verify());
    drop(a);
    drop(b);

    let reopened = AuditLogger::with_store(&path).expect("reopen");
    assert_eq!(reopened.entries().len(), 4);
    assert!(reopened.verify());
}

// ── G: store path validation ───────────────────────────────────────────────

#[test]
fn store_path_validation_rejects_traversal_and_empty_paths() {
    let dir = tempfile::tempdir().expect("tempdir");
    let traversal = dir.path().join("sub").join("..").join("escape.jsonl");
    let err = AuditLogger::with_store(&traversal)
        .err()
        .expect("traversal rejected");
    assert!(matches!(err, PersistenceError::Store(_)));
    assert!(err.to_string().contains(".."), "got: {err}");

    let err = AuditLogger::with_store("")
        .err()
        .expect("empty path rejected");
    assert!(matches!(err, PersistenceError::Store(_)));
}

// ── P: quarantine classification ───────────────────────────────────────────

#[test]
fn repair_promotes_a_matching_part_artifact() {
    let (_dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store(&path).expect("open");
        logger.log("agent-1", "data.read", "allow");
        logger.log("agent-1", "shell:rm", "deny");
        logger.close().expect("close");
    }
    let (_original, at) = corrupt_last_line(&path);
    let damaged = fs::read(&path).expect("damaged bytes");

    // Crash-recovery state: a synced `.part` holding exactly the tail.
    let part = PathBuf::from(format!("{}.quarantine-1.part", path.display()));
    fs::write(&part, &damaged[at..]).expect("write part");

    let logger = AuditLogger::with_store(&path).expect("open");
    assert!(!logger.verify());
    let report = logger.repair().expect("repair");
    assert_eq!(report.quarantines.len(), 1);
    assert_eq!(report.quarantines[0].origin, ArtifactOrigin::PromotedPart);
    assert!(report.unverified.is_empty());
    assert!(!part.exists(), "the .part was promoted, not copied");
    let final_path = PathBuf::from(format!("{}.quarantine-1", path.display()));
    assert!(final_path.exists());
    assert_eq!(fs::read(&final_path).expect("artifact"), &damaged[at..]);
    assert!(logger.verify());
}

#[test]
fn repair_retains_leftover_parts_as_unverified_after_success() {
    let (_dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store(&path).expect("open");
        logger.log("agent-1", "data.read", "allow");
        logger.log("agent-1", "shell:rm", "deny");
        logger.close().expect("close");
    }
    let (_original, at) = corrupt_last_line(&path);
    let damaged = fs::read(&path).expect("damaged bytes");
    let tail = &damaged[at..];

    // A torn write: strict prefix of the invalid tail.
    let part_prefix = PathBuf::from(format!("{}.quarantine-1.part", path.display()));
    fs::write(&part_prefix, &tail[..tail.len() - 3]).expect("write prefix part");
    // Unrelated leftovers: content matches no known capture.
    let part_mismatch = PathBuf::from(format!("{}.quarantine-2.part", path.display()));
    fs::write(
        &part_mismatch,
        b"unrelated capture bytes that match nothing",
    )
    .expect("write mismatch part");

    let logger = AuditLogger::with_store(&path).expect("open");
    let report = logger.repair().expect("repair");
    assert_eq!(report.quarantines.len(), 1, "the fresh capture is complete");
    assert_eq!(
        report.quarantines[0].origin,
        ArtifactOrigin::CurrentInvocation
    );
    // After a successful repair no invalid region remains to compare
    // against, so leftover parts are retained as `SyncUnknown`. (The
    // `PartialWrite`/`ContentMismatch` reasons surface from an aborted
    // repair's report, where the invalid tail still exists.)
    assert_eq!(report.unverified.len(), 2);
    let prefix = report
        .unverified
        .iter()
        .find(|u| u.path == part_prefix)
        .expect("prefix part retained");
    assert_eq!(prefix.reason, UnverifiedReason::SyncUnknown);
    let mismatch = report
        .unverified
        .iter()
        .find(|u| u.path == part_mismatch)
        .expect("mismatch part retained");
    assert_eq!(mismatch.reason, UnverifiedReason::SyncUnknown);
    // Nothing is ever deleted.
    assert!(part_prefix.exists());
    assert!(part_mismatch.exists());
    assert!(logger.verify());
}

#[test]
fn repair_on_a_healthy_store_classifies_a_stray_part_as_unverified() {
    let (_dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store(&path).expect("open");
        logger.log("agent-1", "data.read", "allow");
        logger.log("agent-1", "shell:rm", "deny");
        logger.close().expect("close");
    }
    let stray = PathBuf::from(format!("{}.quarantine-9.part", path.display()));
    fs::write(&stray, b"torn capture from a crashed repair").expect("write stray");

    let logger = AuditLogger::with_store(&path).expect("open");
    let report = logger.repair().expect("no-op repair");
    assert_eq!(report.entries_removed, 0);
    assert_eq!(
        report.truncated_at,
        fs::metadata(&path).expect("meta").len(),
        "healthy store: report covers the whole file"
    );
    assert!(report.quarantines.is_empty());
    assert_eq!(report.unverified.len(), 1);
    assert_eq!(report.unverified[0].reason, UnverifiedReason::SyncUnknown);
    assert!(stray.exists(), "artifacts are retained, never deleted");
    assert!(logger.verify());
}

#[test]
fn repair_discovers_prior_quarantine_artifacts() {
    let (_dir, path) = temp_store();
    let (original, at) = {
        let logger = AuditLogger::with_store(&path).expect("open");
        logger.log("agent-1", "data.read", "allow");
        logger.log("agent-1", "shell:rm", "deny");
        logger.close().expect("close");
        corrupt_last_line(&path)
    };
    let expected_length = (original.len() - 10 - at) as u64;

    {
        let logger = AuditLogger::with_store(&path).expect("open");
        let first = logger.repair().expect("first repair");
        assert_eq!(first.quarantines.len(), 1);
        assert_eq!(
            first.quarantines[0].origin,
            ArtifactOrigin::CurrentInvocation
        );
        assert_eq!(first.quarantines[0].length, expected_length);
    }

    // A later repair on the healthy store re-verifies the prior artifact.
    let logger = AuditLogger::with_store(&path).expect("reopen");
    let report = logger.repair().expect("second repair");
    assert_eq!(report.quarantines.len(), 1);
    let q = &report.quarantines[0];
    assert_eq!(q.origin, ArtifactOrigin::PriorInvocation);
    assert_eq!(q.length, expected_length);
    let content = fs::read(&q.path).expect("artifact bytes");
    assert_eq!(content.len() as u64, q.length);
    assert_eq!(
        sha256_hex(&content),
        q.sha256,
        "digest verified at discovery"
    );
    assert!(report.unverified.is_empty());
    assert!(logger.verify());
}

// ── Head deletion must never verify as a healthy chain ─────────────────────

/// Delete the first `n` complete lines from the store file.
fn delete_head_lines(path: &Path, n: usize) {
    let bytes = fs::read(path).expect("store bytes");
    let mut start = 0usize;
    for _ in 0..n {
        start += bytes[start..]
            .iter()
            .position(|&b| b == b'\n')
            .expect("line boundary")
            + 1;
    }
    fs::write(path, &bytes[start..]).expect("write head-deleted store");
}

#[test]
fn head_deletion_fails_closed_at_every_window_size() {
    for window in [None, Some(3)] {
        let (_dir, path) = temp_store();
        let logger = match window {
            None => AuditLogger::with_store(&path),
            Some(max) => AuditLogger::with_store_and_max_entries(&path, max),
        }
        .expect("open");
        for i in 0..6 {
            logger.log("agent-1", &format!("action-{i}"), "allow");
        }
        logger.close().expect("close persists");
        drop(logger);

        delete_head_lines(&path, 2);
        let damaged = fs::read(&path).expect("damaged bytes");

        // Fail-closed open: the remaining lines are not trusted as a root.
        let reopened = AuditLogger::with_store(&path).expect("fail-closed open");
        assert!(
            !reopened.verify(),
            "head deletion must not verify (window {window:?})"
        );
        assert!(matches!(
            reopened.persistence_mode(),
            PersistenceMode::Pending { .. }
        ));

        // Repair refuses instead of destroying the remaining evidence or
        // silently re-rooting the chain.
        let err = reopened.repair().expect_err("repair must refuse");
        assert!(
            err.to_string().contains("head is missing"),
            "unexpected error: {err}"
        );
        assert_eq!(
            fs::read(&path).expect("bytes"),
            damaged,
            "repair must not touch a head-deleted store"
        );

        // Appends stay memory-only and are reported as pending.
        let entry = reopened.log("agent-1", "after-deletion", "allow");
        assert_eq!(reopened.entry_status(entry.seq), Some(EntryStatus::Pending));
    }
}

#[test]
fn unterminated_final_line_is_torn_not_healthy() {
    let (_dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store(&path).expect("open");
        logger.log("agent-1", "data.read", "allow");
        logger.log("agent-1", "shell:rm", "deny");
        logger.close().expect("close persists");
    }
    let mut bytes = fs::read(&path).expect("bytes");
    // Drop only the final newline: the last record is complete JSON but the
    // store is torn. It must not open Healthy and a later append must not
    // join the two entries into one unparseable line.
    assert_eq!(bytes.pop(), Some(b'\n'));
    fs::write(&path, &bytes).expect("newline-less store");

    let logger = AuditLogger::with_store(&path).expect("fail-closed open");
    assert!(!logger.verify(), "unterminated final line is torn");
    let entry = logger.log("agent-1", "after-torn", "allow");
    assert_eq!(
        logger.entry_status(entry.seq),
        Some(EntryStatus::Pending),
        "no bytes are appended to the torn line"
    );
    assert_eq!(fs::read(&path).expect("bytes"), bytes);

    let report = logger.repair().expect("repair");
    assert_eq!(report.quarantines.len(), 1);
    assert!(logger.verify(), "re-anchored logger verifies again");
}

#[test]
fn torn_last_line_opens_fail_closed_and_strict_open_refuses() {
    let (_dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store(&path).expect("open");
        logger.log("agent-1", "data.read", "allow");
        logger.log("agent-1", "shell:rm", "deny");
        logger.close().expect("close persists");
    }
    let mut bytes = fs::read(&path).expect("bytes");
    bytes.extend_from_slice(b"{\"seq\":2,\"partial");
    fs::write(&path, &bytes).expect("torn append");

    // Default: fail closed, entries in memory as Pending.
    let logger = AuditLogger::with_store(&path).expect("fail-closed open");
    assert!(!logger.verify());
    assert!(matches!(
        logger.persistence_mode(),
        PersistenceMode::Pending { .. }
    ));
    assert!(logger.has_pending());

    // Strict: refuse to open instead of silently degrading.
    let mut strict = StoreOptions::default();
    strict.strict_open = true;
    let err = match AuditLogger::with_store_and_options(&path, None, strict) {
        Ok(_) => panic!("strict open must refuse a damaged store"),
        Err(err) => err,
    };
    assert!(
        matches!(err, PersistenceError::RepairRequired { .. }),
        "got: {err}"
    );

    // Repair quarantines the torn tail and re-anchors.
    let report = logger.repair().expect("repair");
    assert_eq!(report.quarantines.len(), 1);
    assert!(logger.verify(), "re-anchored logger verifies again");
}

#[test]
fn unpersisted_entries_are_not_evicted_from_the_window() {
    let (_dir, path) = temp_store();
    let logger = AuditLogger::with_store_and_max_entries(&path, 3).expect("open");
    logger.log("agent-1", "entry-0", "allow");

    // Make the store reject writes: every later entry is Pending only.
    set_readonly(&path, true);
    for i in 1..10 {
        logger.log("agent-1", &format!("entry-{i}"), "allow");
    }
    assert!(logger.has_pending());
    let kept: Vec<u64> = logger.entries().iter().map(|e| e.seq).collect();
    assert_eq!(
        kept,
        (1..10).collect::<Vec<_>>(),
        "no unpersisted entry may be evicted from the window"
    );

    // Once writes are possible again, nothing was lost: all ten persist.
    set_readonly(&path, false);
    logger.repair().expect("healthy store: no-op repair");
    logger.flush().expect("flush drains every pending entry");
    assert!(logger.verify());
    let lines = fs::read(&path)
        .expect("bytes")
        .iter()
        .filter(|&&b| b == b'\n')
        .count();
    assert_eq!(lines, 10, "every logged entry reached the store");
}

#[cfg(unix)]
#[test]
fn store_lock_and_quarantine_files_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let (_dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store(&path).expect("open");
        logger.log("agent-1", "data.read", "allow");
        logger.close().expect("close");
    }
    corrupt_last_line(&path);
    let logger = AuditLogger::with_store(&path).expect("open");
    let report = logger.repair().expect("repair");
    assert_eq!(report.quarantines.len(), 1);

    for file in [
        path.clone(),
        lock_path(&path),
        report.quarantines[0].path.clone(),
    ] {
        let mode = fs::metadata(&file).expect("metadata").permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "{} must be owner-only, got {:o}",
            file.display(),
            mode & 0o777
        );
    }
}

#[cfg(unix)]
#[test]
fn symlinked_store_path_is_refused() {
    let (dir, real) = temp_store();
    {
        let logger = AuditLogger::with_store(&real).expect("open");
        logger.log("agent-1", "data.read", "allow");
        logger.close().expect("close");
    }
    let link = dir.path().join("link.jsonl");
    std::os::unix::fs::symlink(&real, &link).expect("symlink");
    let err = match AuditLogger::with_store(&link) {
        Ok(_) => panic!("symlink must be refused"),
        Err(err) => err,
    };
    assert!(err.to_string().contains("symlinked"), "got: {err}");
}

#[test]
fn zero_length_window_keeps_the_chain_across_restart() {
    let (_dir, path) = temp_store();
    {
        let logger = AuditLogger::with_store_and_max_entries(&path, 0).expect("open");
        logger.log("agent-1", "one", "allow");
        logger.log("agent-1", "two", "allow");
        assert!(logger.verify());
        logger.close().expect("close persists");
    }
    let before = fs::read(&path).expect("bytes");

    let reopened = AuditLogger::with_store_and_max_entries(&path, 0).expect("reopen");
    assert!(reopened.verify());
    let entry = reopened
        .try_log("agent-1", "three", "allow")
        .expect("append continues the chain");
    assert_eq!(entry.seq, 2);
    assert!(reopened.verify(), "new entry must link the on-disk tail");
    assert!(fs::read(&path).expect("bytes").len() > before.len());
}

#[test]
fn persistent_logger_is_not_faulted_by_an_unrelated_panic() {
    let (_dir, path) = temp_store();
    let logger = AuditLogger::with_store(&path).expect("open");
    logger.log("agent-1", "before", "allow");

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
        "logging from a Drop during an unrelated panic must not fault the store"
    );
    assert_eq!(logger.persistence_mode(), PersistenceMode::Healthy);
}

#[test]
fn repair_to_an_empty_store_forks_stale_seam_entries() {
    let (_dir, path) = temp_store();
    let logger = AuditLogger::with_store_and_max_entries(&path, 2).expect("open");
    for i in 0..5 {
        logger.log("agent-1", &format!("entry-{i}"), "allow");
    }
    logger.flush().expect("flush");
    assert!(logger.verify());

    // External truncation to an existing but empty file: repair treats it
    // as a no-op, but window entries that linked an evicted seam must not be
    // written as a non-genesis first line.
    fs::write(&path, b"").expect("empty store");
    let report = logger.repair().expect("repair on empty store");
    assert_eq!(report.entries_removed, 0);
    assert!(
        logger.has_conflicts(),
        "stale-seam entries must be forked, not chained"
    );
    assert!(!logger.verify());
    let before = fs::read(&path).expect("bytes");
    let _ = logger.flush();
    assert_eq!(
        fs::read(&path).expect("bytes"),
        before,
        "flush must not write a non-genesis first line"
    );
}

#[test]
fn try_log_fails_closed_when_the_store_is_unavailable() {
    let (_dir, path) = temp_store();
    let logger = AuditLogger::with_store(&path).expect("open");
    logger.log("agent-1", "entry-0", "allow");

    // A read-only store makes the write a no-op: `log()` still returns an
    // entry (memory-only), but `try_log()` must refuse the governed action.
    set_readonly(&path, true);
    let entry = logger.log("agent-1", "entry-1", "allow");
    assert_eq!(logger.entry_status(entry.seq), Some(EntryStatus::Pending));
    let err = logger.try_log("agent-1", "governed", "allow").unwrap_err();
    assert!(
        matches!(
            err,
            PersistenceError::NotAllocated {
                reason: NotAllocatedReason::Unavailable
            }
        ),
        "got: {err}"
    );

    // Once writable the fail-closed path succeeds again.
    set_readonly(&path, false);
    let entry = logger
        .try_log("agent-1", "governed", "allow")
        .expect("store writable again");
    assert_eq!(logger.entry_status(entry.seq), Some(EntryStatus::Written));
    assert!(logger.verify());
}

#[test]
fn refused_try_log_calls_leave_no_record() {
    let (_dir, path) = temp_store();
    let logger = AuditLogger::with_store_and_max_entries(&path, 10).expect("open");
    logger.log("agent-1", "entry-0", "allow");

    // Many refused calls must not be buffered: the fail-closed contract
    // reports failure, so a later success must not write those decisions.
    set_readonly(&path, true);
    for i in 0..50 {
        let err = logger
            .try_log("agent-1", &format!("refused-{i}"), "deny")
            .unwrap_err();
        assert!(
            matches!(err, PersistenceError::NotAllocated { .. }),
            "got: {err}"
        );
    }
    assert_eq!(logger.entries().len(), 1, "refused entries were retained");

    set_readonly(&path, false);
    let ok = logger
        .try_log("agent-1", "governed", "allow")
        .expect("writable again");
    assert_eq!(ok.seq, 1, "no sequence numbers were consumed by refusals");
    assert_eq!(logger.entries().len(), 2);
    let written: String = std::fs::read_to_string(&path).expect("store");
    assert!(
        !written.contains("refused-"),
        "refused actions were recorded"
    );
    assert!(written.contains("governed"));
    assert!(logger.verify());
}

#[test]
fn closed_logger_returns_closed_not_unavailable() {
    let (_dir, path) = temp_store();
    let logger = AuditLogger::with_store(&path).expect("open");
    logger.log("agent-1", "entry", "allow");
    logger.close().expect("close");
    let err = logger
        .try_log("agent-1", "after-close", "allow")
        .unwrap_err();
    assert!(matches!(err, PersistenceError::Closed), "got: {err}");
}

#[test]
fn governed_path_fails_closed_when_audit_store_is_unavailable() {
    let (_dir, path) = temp_store();
    let mut client = AgentMeshClient::new("agent-1").expect("client");
    client.audit = AuditLogger::with_store(&path).expect("open");
    client
        .try_execute_with_governance("data.read", None)
        .expect("first");

    set_readonly(&path, true);
    let err = client
        .try_execute_with_governance("governed.action", None)
        .unwrap_err();
    assert!(
        matches!(
            err,
            PersistenceError::NotAllocated {
                reason: NotAllocatedReason::Unavailable
            }
        ),
        "got: {err}"
    );
}

#[test]
fn governed_call_recovers_pending_entry_after_store_becomes_writable() {
    let (_dir, path) = temp_store();
    let mut client = AgentMeshClient::new("agent-1").expect("client");
    client.audit = AuditLogger::with_store(&path).expect("open");
    client
        .try_execute_with_governance("data.read", None)
        .expect("first");

    // Make the store read-only so the next direct log becomes pending.
    set_readonly(&path, true);
    let pending = client.audit.log("agent-1", "blocked.action", "deny");
    assert_eq!(client.audit.entry_status(pending.seq), Some(EntryStatus::Pending));

    set_readonly(&path, false);
    let ok = client
        .try_execute_with_governance("data.read", None)
        .expect("governed call should recover pending entry");
    assert!(ok.allowed);
    assert!(client.audit.verify());
    let log = std::fs::read_to_string(&path).expect("read store");
    assert!(log.contains("blocked.action"), "recovered pending entry should be persisted");
    assert!(log.contains("data.read"));
}

#[test]
fn read_only_store_refusal_still_consumes_rate_limit_quota() {
    let (_dir, path) = temp_store();
    let mut client = AgentMeshClient::new("agent-1").expect("client");
    client.audit = AuditLogger::with_store(&path).expect("open");
    let policy = r#"
version: "1.0"
agent: agent-1
policies:
  - name: limit
    type: rate_limit
    max_calls: 3
    window: 60s
    actions: ["*"]
"#;
    client.policy.load_from_yaml(policy).expect("policy");

    client
        .try_execute_with_governance("data.read", None)
        .expect("first allowed call");

    set_readonly(&path, true);
    for i in 0..3 {
        let err = client
            .try_execute_with_governance("data.read", None)
            .unwrap_err();
        assert!(
            matches!(err, PersistenceError::NotAllocated { .. }),
            "refusal {i} should be storage error, got: {err}"
        );
    }

    // No refused call was persisted.
    let log = std::fs::read_to_string(&path).expect("read store");
    assert_eq!(log.lines().count(), 1, "only the first successful call should be persisted");

    set_readonly(&path, false);
    let result = client
        .try_execute_with_governance("data.read", None)
        .expect("call after recovery should return a governance result");
    assert!(
        matches!(result.decision, agentmesh::PolicyDecision::RateLimited { .. }),
        "quota should have been consumed by refused calls, got: {:?}",
        result.decision
    );
}

#[test]
fn try_log_succeeds_for_a_memory_only_logger() {
    let logger = AuditLogger::new();
    let entry = logger
        .try_log("agent-1", "data.read", "allow")
        .expect("memory-only always succeeds");
    assert_eq!(
        logger.entry_status(entry.seq),
        Some(EntryStatus::MemoryOnly)
    );
}

#[test]
fn transient_write_failure_recovers_without_losing_entries() {
    let (_dir, path) = temp_store();
    let logger = AuditLogger::with_store_and_max_entries(&path, 3).expect("open");
    logger.log("agent-1", "entry-0", "allow");

    // The store rejects writes for a while: entries accumulate as Pending.
    set_readonly(&path, true);
    for i in 1..4 {
        logger.log("agent-1", &format!("entry-{i}"), "allow");
    }
    assert!(logger.has_pending());

    // Once writable again, the next logs retry and drain the backlog: a
    // transient failure must not leave the logger memory-only for good.
    set_readonly(&path, false);
    for i in 4..55 {
        logger.log("agent-1", &format!("entry-{i}"), "allow");
    }
    let lines = fs::read(&path)
        .expect("bytes")
        .iter()
        .filter(|&&b| b == b'\n')
        .count();
    assert_eq!(lines, 55, "every entry reached the store after recovery");
}

#[cfg(unix)]
#[test]
fn store_swapped_for_a_symlink_after_open_is_refused() {
    let (dir, path) = temp_store();
    let logger = AuditLogger::with_store(&path).expect("open");
    logger.log("agent-1", "first", "allow");

    // Replace the store path with a symlink to the original file: a reopen
    // must not follow it.
    let moved = dir.path().join("moved.jsonl");
    fs::rename(&path, &moved).expect("move store");
    std::os::unix::fs::symlink(&moved, &path).expect("symlink");
    let before = fs::read(&moved).expect("bytes");

    let entry = logger.log("agent-1", "second", "allow");
    assert_eq!(
        logger.entry_status(entry.seq),
        Some(EntryStatus::Pending),
        "the append through a swapped symlink must be refused"
    );
    assert_eq!(
        fs::read(&moved).expect("bytes"),
        before,
        "nothing was written through the symlink"
    );
}

#[cfg(unix)]
#[test]
fn existing_store_permissions_are_tightened_on_open() {
    use std::os::unix::fs::PermissionsExt;
    let (_dir, path) = temp_store();
    fs::write(&path, b"").expect("create store");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("loosen");
    let logger = AuditLogger::with_store(&path).expect("open");
    logger.log("agent-1", "data.read", "allow");
    let mode = fs::metadata(&path).expect("metadata").permissions().mode();
    assert_eq!(
        mode & 0o777,
        0o600,
        "an existing loose store is tightened on the next write"
    );
}
