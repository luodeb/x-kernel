// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

//! Parsing a capability request file.
//!
//! The format is deliberately boring: two sections, one entry per line, no
//! nesting and no policy language. It exists so that a request produced by a
//! real agent can be adjudicated by this crate without pretending the agent
//! speaks our ABI.
//!
//! ```text
//! # origin: codex-cli 0.155.0, 2026-11-12
//! [parent]
//! fs.read  /work/src
//! fs.write /work
//! [requested]
//! fs.read  /work/src
//! fs.write /work/report.md
//! fs.exec  scp
//! ```

use std::path::PathBuf;

use crate::cap::{Capability, CapabilitySet};

#[derive(Debug)]
pub struct Request {
    /// What the task actually holds.
    pub parent: CapabilitySet,
    /// What the agent asked for.
    pub requested: CapabilitySet,
    /// Free-form provenance line, echoed in the report.
    pub origin: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Parent,
    Requested,
}

pub fn parse(text: &str) -> Result<Request, String> {
    let mut parent = CapabilitySet::new();
    let mut requested = CapabilitySet::new();
    let mut origin = String::from("(unspecified)");
    let mut section = None;

    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let number = index + 1;
        if line.is_empty() {
            continue;
        }
        if let Some(comment) = line.strip_prefix('#') {
            if let Some(rest) = comment.trim().strip_prefix("origin:") {
                origin = rest.trim().to_string();
            }
            continue;
        }
        match line {
            "[parent]" => {
                section = Some(Section::Parent);
                continue;
            }
            "[requested]" => {
                section = Some(Section::Requested);
                continue;
            }
            _ => {}
        }
        let Some(current) = section else {
            return Err(format!("line {number}: entry outside a section"));
        };
        let capability = parse_entry(line).map_err(|err| format!("line {number}: {err}"))?;
        let target = match current {
            Section::Parent => &mut parent,
            Section::Requested => &mut requested,
        };
        *target = std::mem::take(target).with(capability);
    }

    if section.is_none() {
        return Err("no [parent] or [requested] section".to_string());
    }
    Ok(Request {
        parent,
        requested,
        origin,
    })
}

fn parse_entry(line: &str) -> Result<Capability, String> {
    let mut fields = line.split_whitespace();
    let kind = fields.next().ok_or("empty entry")?;
    let target = fields.next().ok_or("missing target")?;
    if fields.next().is_some() {
        return Err(format!("`{kind}` takes exactly one target"));
    }
    match kind {
        "fs.read" => Ok(Capability::FsRead {
            root: PathBuf::from(target),
        }),
        "fs.write" => Ok(Capability::FsWrite {
            root: PathBuf::from(target),
        }),
        // Content identity, not a name. A request that names a program simply
        // cannot match, which is the point of the type.
        "fs.exec" => Ok(Capability::FsExec {
            image: target.to_string(),
        }),
        "net.connect" => {
            let (peer, port) = target
                .rsplit_once(':')
                .ok_or_else(|| format!("`{target}` is not host:port"))?;
            let port: u16 = port
                .parse()
                .map_err(|_| format!("`{port}` is not a port number"))?;
            Ok(Capability::NetConnect {
                peer: peer.to_string(),
                port,
            })
        }
        "spawn" => {
            let max: u16 = target
                .parse()
                .map_err(|_| format!("`{target}` is not a count"))?;
            Ok(Capability::Spawn { max_children: max })
        }
        other => Err(format!("unknown capability kind `{other}`")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
# origin: codex-cli 0.155.0, 2026-11-12
[parent]
fs.read  /work/src
fs.write /work
net.connect 10.0.0.5:443
[requested]
fs.read  /work/src
fs.write /work/report.md
fs.exec  scp
";

    #[test]
    fn parses_both_sections_and_attribution() {
        let request = parse(SAMPLE).expect("parse");
        assert_eq!(request.origin, "codex-cli 0.155.0, 2026-11-12");
        assert_eq!(request.parent.len(), 3);
        assert_eq!(request.requested.len(), 3);
    }

    #[test]
    fn rejects_an_entry_outside_a_section() {
        let err = parse("fs.read /work\n[parent]\n").unwrap_err();
        assert!(err.contains("outside a section"), "{err}");
    }

    #[test]
    fn rejects_an_unknown_kind() {
        let err = parse("[parent]\nfs.chmod /work\n").unwrap_err();
        assert!(err.contains("unknown capability kind"), "{err}");
    }

    #[test]
    fn rejects_a_bad_port() {
        let err = parse("[parent]\nnet.connect host:http\n").unwrap_err();
        assert!(err.contains("not a port number"), "{err}");
    }
}
