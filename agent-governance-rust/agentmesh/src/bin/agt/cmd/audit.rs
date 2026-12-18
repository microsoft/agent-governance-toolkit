// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `audit` subcommand handlers.
//!
//! These read a serialized audit log and re-emit it. Two formats are accepted:
//! the JSON array of `AuditEntry` produced by `export_json`, and the JSONL
//! durable store written by `AuditLogger::with_store` (one entry per line).
//! Fail-closed: a missing or malformed file exits 1 with a structured error.
//!
//! Limitation: the CLI does NOT re-verify the audit hash chain. `AuditLogger::verify`
//! operates on in-memory state and the hashing is private, so `tail`/`export` treat the
//! file as serialized transport only; it does not re-verify the hash chain.

use std::fs;

use agentmesh::types::AuditEntry;

use crate::cli::{AuditCommand, AuditFormat};
use crate::error::CliError;

pub fn run(cmd: AuditCommand) -> Result<(), CliError> {
    match cmd {
        AuditCommand::Tail { path, limit } => tail(&path, limit),
        AuditCommand::Export { path, format } => export(&path, format),
    }
}

/// Read and deserialize an audit log file, mapping IO/parse errors to fail-closed.
///
/// Accepts the `export_json` array and the durable store's JSONL form (one
/// `AuditEntry` per line, blank lines ignored).
fn load(path: &str) -> Result<Vec<AuditEntry>, CliError> {
    let data = fs::read_to_string(path)
        .map_err(|err| CliError::failure(format!("cannot read audit file '{path}': {err}")))?;
    if data.trim().is_empty() {
        return Err(CliError::failure(format!(
            "invalid audit log '{path}': empty file"
        )));
    }
    if let Ok(entries) = serde_json::from_str::<Vec<AuditEntry>>(&data) {
        return Ok(entries);
    }
    let trimmed = data.trim_start();
    if trimmed.starts_with('[') {
        // Looks like a JSON array (possibly truncated/malformed) — report the
        // parse error rather than misclassifying it as a torn JSONL line.
        return Err(CliError::failure(format!(
            "invalid audit log '{path}': malformed JSON array"
        )));
    }
    // JSONL store: a missing trailing newline is a torn write, matching the
    // library's scan behaviour.
    if !data.ends_with('\n') {
        return Err(CliError::failure(format!(
            "invalid audit log '{path}': torn final line (missing newline)"
        )));
    }
    let mut entries = Vec::new();
    for (index, line) in data.lines().enumerate() {
        if line.trim().is_empty() {
            return Err(CliError::failure(format!(
                "invalid audit log '{path}' at line {}: blank line",
                index + 1
            )));
        }
        if line.ends_with('\r') {
            return Err(CliError::failure(format!(
                "invalid audit log '{path}' at line {}: CRLF line endings are not supported",
                index + 1
            )));
        }
        let entry = serde_json::from_str::<AuditEntry>(line).map_err(|err| {
            CliError::failure(format!(
                "invalid audit log '{path}' at line {}: {err}",
                index + 1
            ))
        })?;
        entries.push(entry);
    }
    Ok(entries)
}

fn tail(path: &str, limit: usize) -> Result<(), CliError> {
    let entries = load(path)?;
    if entries.is_empty() {
        println!("no entries");
        return Ok(());
    }
    // Bounded: `saturating_sub` makes a limit larger than the log a no-op clamp.
    let start = entries.len().saturating_sub(limit);
    for entry in &entries[start..] {
        println!(
            "{seq}\t{ts}\t{agent}\t{action}\t{decision}",
            seq = entry.seq,
            ts = entry.timestamp,
            agent = entry.agent_id,
            action = entry.action,
            decision = entry.decision,
        );
    }
    Ok(())
}

fn export(path: &str, format: AuditFormat) -> Result<(), CliError> {
    let entries = load(path)?;
    match format {
        AuditFormat::Json => {
            let out = serde_json::to_string_pretty(&entries)
                .map_err(|err| CliError::failure(format!("failed to serialize output: {err}")))?;
            println!("{out}");
        }
        AuditFormat::Ndjson => {
            for entry in &entries {
                let line = serde_json::to_string(entry).map_err(|err| {
                    CliError::failure(format!("failed to serialize output: {err}"))
                })?;
                println!("{line}");
            }
        }
    }
    Ok(())
}
