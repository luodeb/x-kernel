// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

#[path = "server/kernel.rs"]
mod kernel;
#[path = "server/protocol.rs"]
mod protocol;
#[path = "server/session.rs"]
mod session;
#[path = "server/tools.rs"]
mod tools;
#[path = "server/worker.rs"]
mod worker;

use std::{
    env,
    error::Error,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

use protocol::{Request, Response, RpcError};
use session::Broker;

const DEFAULT_LISTEN: &str = "0.0.0.0:5555";
const DEFAULT_WORKSPACE_ROOT: &str = "/workspace";
const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;

struct Config {
    listen: String,
    token: String,
    workspace_root: PathBuf,
    exec_images: Vec<PathBuf>,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("agent-broker-server: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let config = parse_config()?;
    fs::create_dir_all(&config.workspace_root)?;
    let workspace_root = fs::canonicalize(&config.workspace_root)?;
    let listener = TcpListener::bind(&config.listen)?;
    eprintln!(
        "agent-broker-server: listening on {}; workspace root {}",
        listener.local_addr()?,
        workspace_root.display()
    );
    let mut broker = Broker::new(config.token, workspace_root, config.exec_images);
    for connection in listener.incoming() {
        match connection {
            Ok(stream) => {
                if let Err(error) = serve_connection(stream, &mut broker) {
                    eprintln!("agent-broker-server: connection failed: {error}");
                }
            }
            Err(error) => eprintln!("agent-broker-server: accept failed: {error}"),
        }
    }
    Ok(())
}

fn serve_connection(stream: TcpStream, broker: &mut Broker) -> Result<(), Box<dyn Error>> {
    stream.set_read_timeout(Some(Duration::from_secs(130)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    let read = reader
        .by_ref()
        .take((MAX_REQUEST_BYTES + 1) as u64)
        .read_line(&mut line)?;
    let response = if read == 0 {
        return Ok(());
    } else if read > MAX_REQUEST_BYTES || !line.ends_with('\n') {
        Response::error(
            serde_json::Value::Null,
            RpcError::invalid_request("request is too large"),
        )
    } else {
        match serde_json::from_str::<Request>(&line) {
            Ok(request) => {
                let id = serde_json::Value::from(request.id);
                match broker.handle(request) {
                    Ok(result) => Response::success(id, result),
                    Err(error) => Response::error(id, error),
                }
            }
            Err(error) => Response::error(
                serde_json::Value::Null,
                RpcError::parse_error(format!("invalid JSON-RPC request: {error}")),
            ),
        }
    };
    let mut writer = stream;
    serde_json::to_writer(&mut writer, &response)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

fn parse_config() -> Result<Config, Box<dyn Error>> {
    let mut listen = DEFAULT_LISTEN.to_string();
    let mut token =
        env::var("XAGENT_BROKER_TOKEN").unwrap_or_else(|_| "development-token".to_string());
    let mut workspace_root = PathBuf::from(DEFAULT_WORKSPACE_ROOT);
    let mut exec_images = default_exec_images();
    let mut arguments = env::args().skip(1);
    while let Some(argument) = arguments.next() {
        let value = match argument.as_str() {
            "--listen" => &mut listen,
            "--token" => &mut token,
            "--help" | "-h" => {
                print_help();
                std::process::exit(0);
            }
            "--workspace-root" => {
                workspace_root =
                    PathBuf::from(arguments.next().ok_or("--workspace-root needs a path")?);
                continue;
            }
            "--exec" => {
                exec_images.push(PathBuf::from(
                    arguments.next().ok_or("--exec needs a path")?,
                ));
                continue;
            }
            _ => return Err(format!("unknown argument: {argument}").into()),
        };
        *value = arguments
            .next()
            .ok_or_else(|| format!("{argument} needs a value"))?;
    }
    if token.is_empty() {
        return Err("broker token must not be empty".into());
    }
    Ok(Config {
        listen,
        token,
        workspace_root,
        exec_images,
    })
}

fn default_exec_images() -> Vec<PathBuf> {
    [
        "/bin/sh",
        "/bin/bash",
        "/bin/busybox",
        "/bin/cat",
        "/bin/ls",
        "/bin/grep",
        "/bin/find",
        "/bin/sed",
        "/bin/mkdir",
        "/bin/rm",
        "/bin/mv",
        "/bin/cp",
        "/bin/pwd",
        "/usr/bin/cat",
        "/usr/bin/ls",
        "/usr/bin/grep",
        "/usr/bin/find",
        "/usr/bin/sed",
        "/usr/bin/mkdir",
        "/usr/bin/rm",
        "/usr/bin/mv",
        "/usr/bin/cp",
        "/usr/bin/pwd",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect()
}

fn print_help() {
    println!(
        "X-AgentOS kernel Agent Task broker\n\nUsage: agent-broker-server \
         [OPTIONS]\n\nOptions:\n--listen ADDR           Guest listen address [default: \
         {DEFAULT_LISTEN}]\n--token TOKEN           Authentication token [env: \
         XAGENT_BROKER_TOKEN]\n--workspace-root PATH   Allowed workspace root [default: \
         {DEFAULT_WORKSPACE_ROOT}]\n--exec PATH             Additional executable to authorize by \
         kernel image id\n-h, --help              Print help"
    );
}
