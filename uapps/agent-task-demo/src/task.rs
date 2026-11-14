// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

//! Task objects and the *cooperative* enforcement layer.
//!
//! This module is the prototype's honest weak point, and the demo is built
//! around showing why. Everything here runs in the task's own address space,
//! so it enforces only against code that chooses to call it. `docs/agent-task-
//! architecture.md` §3.1 argues why the same logic has to move into the kernel.

use std::{io, path::Path};

use crate::{
    audit::{AuditLog, Decision, Point},
    cap::{Access, CapabilitySet, DenyReason, Derivation, TaskId, derive_child},
};

/// Resource ceilings fixed at task creation.
#[derive(Clone, Copy, Debug)]
pub struct Budget {
    pub max_writes: u64,
    pub max_children: u16,
}

impl Budget {
    pub fn new(max_writes: u64, max_children: u16) -> Self {
        Self {
            max_writes,
            max_children,
        }
    }
}

/// Counters maintained by the enforcing side.
#[derive(Clone, Copy, Debug, Default)]
pub struct Usage {
    pub writes: u64,
    pub children: u16,
}

/// An agent task.
#[derive(Debug)]
pub struct AgentTask {
    pub id: TaskId,
    pub parent: Option<TaskId>,
    pub caps: CapabilitySet,
    pub budget: Budget,
    pub usage: Usage,
}

impl AgentTask {
    /// Decides whether `access` is authorized.
    ///
    /// Capability check first, budget second: a denial reason of
    /// `BudgetExhausted` therefore always means the capability *was* present,
    /// which keeps the two failure modes distinguishable in the audit trail.
    pub fn check(&self, access: &Access) -> Result<(), DenyReason> {
        self.caps.permits(access)?;
        match access {
            Access::Write { .. } if self.usage.writes >= self.budget.max_writes => {
                Err(DenyReason::BudgetExhausted)
            }
            Access::Spawn if self.usage.children >= self.budget.max_children => {
                Err(DenyReason::BudgetExhausted)
            }
            _ => Ok(()),
        }
    }

    fn charge(&mut self, access: &Access) {
        match access {
            Access::Write { .. } => self.usage.writes += 1,
            Access::Spawn => self.usage.children += 1,
            _ => {}
        }
    }
}

/// Owns the audit log and hands out task ids.
pub struct Runtime {
    log: AuditLog,
    next_task: u128,
}

impl Runtime {
    pub fn new() -> Self {
        Self {
            log: AuditLog::new(),
            next_task: 1,
        }
    }

    pub fn log(&self) -> &AuditLog {
        &self.log
    }

    fn allocate_id(&mut self) -> TaskId {
        let id = TaskId(self.next_task);
        self.next_task += 1;
        id
    }

    /// Creates a root task. In the real design this is the broker's privileged
    /// call; here it is just the first allocation.
    pub fn create_root(&mut self, caps: CapabilitySet, budget: Budget) -> AgentTask {
        let id = self.allocate_id();
        let summary = format!("task {} caps={}", id, caps.len());
        self.log.append(
            Some(id),
            None,
            Point::TaskCreate,
            summary,
            Decision::Allowed,
        );
        AgentTask {
            id,
            parent: None,
            caps,
            budget,
            usage: Usage::default(),
        }
    }

    /// Derives a child task, applying INV-2.
    ///
    /// A child can never receive more than its parent had: every requested
    /// entry must be covered by one the parent actually holds, and the granted
    /// entry is the requested (narrower) one, never the parent's.
    pub fn derive(
        &mut self,
        parent: &AgentTask,
        requested: CapabilitySet,
        budget: Budget,
    ) -> (AgentTask, Derivation) {
        let child_id = self.allocate_id();
        let derivation = derive_child(&parent.caps, &requested);

        let summary = format!(
            "task {} from {} caps={} dropped={}",
            child_id,
            parent.id,
            derivation.granted.len(),
            derivation.dropped.len()
        );
        self.log.append(
            Some(child_id),
            Some(parent.id),
            Point::TaskCreate,
            summary,
            Decision::Allowed,
        );

        let child = AgentTask {
            id: child_id,
            parent: Some(parent.id),
            caps: derivation.granted.clone(),
            budget,
            usage: Usage::default(),
        };
        (child, derivation)
    }

    /// Performs `action` only if the task is authorized, and records the
    /// decision either way.
    ///
    /// Recording before acting would claim success for an operation that may
    /// fail; recording after acting would lose the event if the action aborts.
    /// The decision is recorded once, immediately after it is made.
    pub fn perform<F>(&mut self, task: &mut AgentTask, access: Access, action: F) -> io::Result<()>
    where
        F: FnOnce() -> io::Result<()>,
    {
        let point = point_of(&access);
        let subject = access.to_string();

        match task.check(&access) {
            Err(reason) => {
                self.log.append(
                    Some(task.id),
                    task.parent,
                    point,
                    subject,
                    Decision::Denied(reason.clone()),
                );
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    reason.to_string(),
                ))
            }
            Ok(()) => match action() {
                Ok(()) => {
                    task.charge(&access);
                    self.log.append(
                        Some(task.id),
                        task.parent,
                        point,
                        subject,
                        Decision::Allowed,
                    );
                    Ok(())
                }
                Err(err) => {
                    // A failed syscall is not a policy denial; record it as
                    // such so the two are never conflated.
                    self.log.append(
                        Some(task.id),
                        task.parent,
                        point,
                        format!("{subject} (io error: {err})"),
                        Decision::Allowed,
                    );
                    Err(err)
                }
            },
        }
    }

    pub fn checked_read(&mut self, task: &mut AgentTask, path: &Path) -> io::Result<Vec<u8>> {
        let access = Access::Read {
            path: path.to_path_buf(),
        };
        let mut data = Vec::new();
        self.perform(task, access, || {
            data = std::fs::read(path)?;
            Ok(())
        })?;
        Ok(data)
    }

    pub fn checked_write(
        &mut self,
        task: &mut AgentTask,
        path: &Path,
        data: &[u8],
    ) -> io::Result<()> {
        let access = Access::Write {
            path: path.to_path_buf(),
        };
        self.perform(task, access, || std::fs::write(path, data))
    }
}

impl Default for Runtime {
    fn default() -> Self {
        Self::new()
    }
}

fn point_of(access: &Access) -> Point {
    match access {
        Access::Read { .. } => Point::FsRead,
        Access::Write { .. } => Point::FsWrite,
        Access::Exec { .. } => Point::Exec,
        Access::Connect { .. } => Point::NetConnect,
        Access::Spawn => Point::Spawn,
    }
}
