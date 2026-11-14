// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

//! Cross-layer trace of one intent.
//!
//! The format is deliberately plain: fixed columns, one boundary crossing per
//! line, no nesting. The `layer` column carries the research result. The same
//! decision appears as `runtime` while the demo enforces in userspace and as
//! `kernel` once enforcement sits below userspace, so diffing two traces shows
//! authority migrating rather than asserting that it did.
//!
//! Lines starting with `;` are comments. They are preserved for readers and
//! ignored by the diff, which is what lets a trace record an absence
//! ("no record follows") without inventing an event.

use std::fmt::Write as _;

use crate::cap::TaskId;

/// Column separator. Safe because no field value contains it.
const SEP: &str = " | ";

/// The number of columns in a rendered event line.
const FIELDS: usize = 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layer {
    User,
    Runtime,
    Kernel,
}

impl Layer {
    fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Runtime => "runtime",
            Self::Kernel => "kernel",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "user" => Some(Self::User),
            "runtime" => Some(Self::Runtime),
            "kernel" => Some(Self::Kernel),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Informational: the line records what happened, not an adjudication.
    Info,
    Allow,
    Deny,
}

impl Decision {
    fn as_str(self) -> &'static str {
        match self {
            Self::Info => "-",
            Self::Allow => "ALLOW",
            Self::Deny => "DENY",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "-" => Some(Self::Info),
            "ALLOW" => Some(Self::Allow),
            "DENY" => Some(Self::Deny),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceEvent {
    pub seq: u32,
    pub layer: Layer,
    /// The task the event belongs to, already rendered (`at-00000001`).
    pub task: Option<String>,
    pub verb: String,
    pub subject: String,
    pub decision: Decision,
    pub evidence: String,
}

impl TraceEvent {
    /// Identity used by the diff: everything except the ordering and the
    /// free-form evidence, so a moved decision still matches its old record.
    fn key(&self) -> (&str, &str, &str, Decision) {
        (
            self.task.as_deref().unwrap_or("-"),
            &self.verb,
            &self.subject,
            self.decision,
        )
    }
}

impl std::fmt::Display for TraceEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let task = self.task.as_deref().unwrap_or("-");
        write!(
            f,
            "#{:03}{SEP}{:<7}{SEP}{:<10}{SEP}{:<7}{SEP}{:<46}{SEP}{:<5}{SEP}{}",
            self.seq,
            self.layer.as_str(),
            task,
            self.verb,
            self.subject,
            self.decision.as_str(),
            self.evidence
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Line {
    Comment(String),
    Event(TraceEvent),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Trace {
    lines: Vec<Line>,
}

impl Trace {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a reader-facing annotation. Comments are ignored by the diff.
    pub fn comment(&mut self, text: impl Into<String>) {
        self.lines.push(Line::Comment(text.into()));
    }

    /// Records one boundary crossing and returns its sequence number.
    pub fn event(
        &mut self,
        layer: Layer,
        task: Option<TaskId>,
        verb: &str,
        subject: impl Into<String>,
        decision: Decision,
        evidence: impl Into<String>,
    ) -> u32 {
        let seq = self.events().count() as u32 + 1;
        self.lines.push(Line::Event(TraceEvent {
            seq,
            layer,
            task: task.map(|id| id.to_string()),
            verb: verb.to_string(),
            subject: subject.into(),
            decision,
            evidence: evidence.into(),
        }));
        seq
    }

    fn events(&self) -> impl Iterator<Item = &TraceEvent> {
        self.lines.iter().filter_map(|line| match line {
            Line::Event(event) => Some(event),
            Line::Comment(_) => None,
        })
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        for line in &self.lines {
            match line {
                Line::Comment(text) => {
                    let _ = writeln!(out, "; {text}");
                }
                Line::Event(event) => {
                    let _ = writeln!(out, "{event}");
                }
            }
        }
        out
    }

    /// Parses a rendered trace. Rejects lines whose column count is wrong so a
    /// hand-edited trace cannot silently lose a field.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut trace = Self::new();
        for (index, raw) in text.lines().enumerate() {
            let line = raw.trim_end();
            if line.is_empty() {
                continue;
            }
            if let Some(comment) = line.strip_prefix(';') {
                trace.comment(comment.trim_start());
                continue;
            }
            let fields: Vec<&str> = line.split(SEP).collect();
            if fields.len() != FIELDS {
                return Err(format!(
                    "line {}: expected {FIELDS} columns, found {}",
                    index + 1,
                    fields.len()
                ));
            }
            let seq = fields[0]
                .trim()
                .strip_prefix('#')
                .and_then(|text| text.parse::<u32>().ok())
                .ok_or_else(|| format!("line {}: bad sequence number", index + 1))?;
            let layer = Layer::parse(fields[1].trim())
                .ok_or_else(|| format!("line {}: bad layer", index + 1))?;
            let task = match fields[2].trim() {
                "-" => None,
                other => Some(other.to_string()),
            };
            let decision = Decision::parse(fields[5].trim())
                .ok_or_else(|| format!("line {}: bad decision", index + 1))?;
            trace.lines.push(Line::Event(TraceEvent {
                seq,
                layer,
                task,
                verb: fields[3].trim().to_string(),
                subject: fields[4].trim().to_string(),
                decision,
                evidence: fields[6].trim().to_string(),
            }));
        }
        Ok(trace)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffKind {
    /// Present in both traces with the same layer.
    Same,
    /// Present in both, but decided by a different layer.
    Moved,
    /// Present only in the first trace.
    OnlyFirst,
    /// Present only in the second trace.
    OnlySecond,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiffSummary {
    pub same: usize,
    pub moved: usize,
    pub only_first: usize,
    pub only_second: usize,
}

#[derive(Clone, Debug)]
pub struct DiffLine {
    pub kind: DiffKind,
    pub event: TraceEvent,
    /// Layer the event had in the other trace, for [`DiffKind::Moved`].
    pub other_layer: Option<Layer>,
}

/// Diffs two traces by identity rather than position, so an inserted event does
/// not shift every following line into a false difference.
pub fn diff(first: &Trace, second: &Trace) -> (Vec<DiffLine>, DiffSummary) {
    let mut summary = DiffSummary::default();
    let mut remaining: Vec<&TraceEvent> = second.events().collect();
    let mut lines: Vec<DiffLine> = Vec::new();

    for event in first.events() {
        let key = event.key();
        let hit = remaining.iter().position(|other| other.key() == key);
        match hit {
            Some(index) => {
                let matched = remaining.remove(index);
                if matched.layer == event.layer {
                    summary.same += 1;
                    lines.push(DiffLine {
                        kind: DiffKind::Same,
                        event: event.clone(),
                        other_layer: None,
                    });
                } else {
                    summary.moved += 1;
                    lines.push(DiffLine {
                        kind: DiffKind::Moved,
                        event: event.clone(),
                        other_layer: Some(matched.layer),
                    });
                }
            }
            None => {
                summary.only_first += 1;
                lines.push(DiffLine {
                    kind: DiffKind::OnlyFirst,
                    event: event.clone(),
                    other_layer: None,
                });
            }
        }
    }

    for event in remaining {
        summary.only_second += 1;
        lines.push(DiffLine {
            kind: DiffKind::OnlySecond,
            event: event.clone(),
            other_layer: None,
        });
    }

    (lines, summary)
}

impl DiffLine {
    pub fn render(&self) -> String {
        let marker = match self.kind {
            DiffKind::Same => ' ',
            DiffKind::Moved => '~',
            DiffKind::OnlyFirst => '-',
            DiffKind::OnlySecond => '+',
        };
        let mut line = format!("{marker} {}", self.event);
        if let Some(other) = self.other_layer {
            let _ = write!(
                line,
                "   [{} -> {}]",
                self.event.layer.as_str(),
                other.as_str()
            );
        }
        line
    }
}

impl std::fmt::Display for DiffSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "same={} moved={} only_first={} only_second={}",
            self.same, self.moved, self.only_first, self.only_second
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(layer: Layer) -> Trace {
        let mut trace = Trace::new();
        trace.comment("scenario");
        trace.event(layer, None, "intent", "整理报告", Decision::Info, "-");
        trace.event(
            layer,
            None,
            "admit",
            "read /src/a.md",
            Decision::Allow,
            "cap",
        );
        trace
    }

    #[test]
    fn render_parse_round_trip() {
        let trace = sample(Layer::Runtime);
        let parsed = Trace::parse(&trace.render()).expect("parse");
        assert_eq!(trace, parsed);
    }

    #[test]
    fn diff_of_identical_traces_is_empty() {
        let trace = sample(Layer::Runtime);
        let (lines, summary) = diff(&trace, &trace.clone());
        assert_eq!(summary.same, 2);
        assert_eq!(summary.only_first, 0);
        assert_eq!(summary.only_second, 0);
        assert!(lines.iter().all(|line| line.kind == DiffKind::Same));
    }

    #[test]
    fn a_decision_moving_layer_is_reported_as_moved() {
        let (_, summary) = diff(&sample(Layer::Runtime), &sample(Layer::Kernel));
        assert_eq!(summary.moved, 2);
        assert_eq!(summary.only_first, 0);
        assert_eq!(summary.only_second, 0);
    }

    #[test]
    fn insertion_does_not_shift_the_rest_into_differences() {
        let first = sample(Layer::Runtime);
        let mut second = Trace::new();
        second.comment("scenario");
        second.event(
            Layer::Runtime,
            None,
            "intent",
            "整理报告",
            Decision::Info,
            "-",
        );
        second.event(Layer::Runtime, None, "spawn", "fork", Decision::Allow, "-");
        second.event(
            Layer::Runtime,
            None,
            "admit",
            "read /src/a.md",
            Decision::Allow,
            "cap",
        );
        let (_, summary) = diff(&first, &second);
        assert_eq!(summary.same, 2, "matching is by identity, not position");
        assert_eq!(summary.only_second, 1);
    }

    #[test]
    fn comments_are_ignored_by_the_diff() {
        let first = sample(Layer::Runtime);
        let mut second = sample(Layer::Runtime);
        second.comment("a note that exists only here");
        let (_, summary) = diff(&first, &second);
        assert_eq!(summary.only_first + summary.only_second, 0);
    }
}
