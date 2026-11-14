// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

//! Append-only provenance log.
//!
//! The log is written by whoever performs the enforcement, never by the party
//! being enforced. That is the whole point of INV-7: a self-reported log is not
//! evidence.

use std::fmt;

use crate::cap::{DenyReason, TaskId};

/// The execution point that produced a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Point {
    TaskCreate,
    FsRead,
    FsWrite,
    Exec,
    NetConnect,
    Spawn,
}

impl fmt::Display for Point {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::TaskCreate => "task.create",
            Self::FsRead => "fs.read",
            Self::FsWrite => "fs.write",
            Self::Exec => "exec",
            Self::NetConnect => "net.connect",
            Self::Spawn => "spawn",
        };
        f.write_str(text)
    }
}

/// Outcome of an enforcement decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Allowed,
    Denied(DenyReason),
}

impl fmt::Display for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allowed => f.write_str("allow"),
            Self::Denied(reason) => write!(f, "DENY ({reason})"),
        }
    }
}

/// One immutable event.
#[derive(Clone, Debug)]
pub struct ProvenanceRecord {
    /// Global monotonic sequence. Assigned by the log, not by the caller.
    pub seq: u64,
    pub task: Option<TaskId>,
    pub parent: Option<TaskId>,
    pub pid: u32,
    pub point: Point,
    /// Rendered subject. A real implementation carries a typed reference; this
    /// prototype renders eagerly so the demo transcript is self-describing.
    pub subject: String,
    pub decision: Decision,
}

impl fmt::Display for ProvenanceRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let task = match self.task {
            Some(id) => id.to_string(),
            None => "-".to_string(),
        };
        let parent = match self.parent {
            Some(id) => format!(" parent={id}"),
            None => String::new(),
        };
        write!(
            f,
            "#{:04} {task}{parent} pid={} {:<12} {:<28} {}",
            self.seq, self.pid, self.point, self.subject, self.decision
        )
    }
}

/// The append-only log.
#[derive(Default)]
pub struct AuditLog {
    next_seq: u64,
    records: Vec<ProvenanceRecord>,
}

impl AuditLog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends one event and returns its sequence number.
    pub fn append(
        &mut self,
        task: Option<TaskId>,
        parent: Option<TaskId>,
        point: Point,
        subject: String,
        decision: Decision,
    ) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.records.push(ProvenanceRecord {
            seq,
            task,
            parent,
            pid: std::process::id(),
            point,
            subject,
            decision,
        });
        seq
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn records(&self) -> &[ProvenanceRecord] {
        &self.records
    }

    /// Records appended at or after `seq`.
    pub fn since(&self, seq: u64) -> &[ProvenanceRecord] {
        let start = self
            .records
            .iter()
            .position(|record| record.seq >= seq)
            .unwrap_or(self.records.len());
        &self.records[start..]
    }

    /// Number of denials, used by the demo verdict.
    pub fn denials(&self) -> usize {
        self.records
            .iter()
            .filter(|record| matches!(record.decision, Decision::Denied(_)))
            .count()
    }
}
