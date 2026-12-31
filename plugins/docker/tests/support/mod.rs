//! A fake Docker Engine on a Unix socket: enough of the API for the plugin,
//! with the answers a real daemon (29.x) gives.
//!
//! Used by the plugin's own tests and by
//! `crates/entangle-cli/tests/docker_plugin.rs`, so it needs only the
//! standard library and `serde_json`.
#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

/// One request the server received.
#[derive(Clone, Debug)]
pub struct Seen {
    pub method: String,
    pub path: String,
    pub body: Value,
}

/// What the server knows.
#[derive(Default)]
pub struct State {
    /// Containers in the form `GET /containers/{id}/json` returns, plus the
    /// extra key `logs` (the raw log stream).
    pub containers: Vec<Value>,
    /// Images present on the host.
    pub images: Vec<String>,
    /// Every request except the pings.
    pub seen: Vec<Seen>,
    /// `Api-Version` of the ping answer (default 1.57).
    pub api_version: Option<String>,
    /// Start requests fail with this message.
    pub start_error: Option<String>,
    /// Answer every request with these bytes and close the connection.
    pub raw: Option<Vec<u8>>,
}

/// A running fake server. The thread ends with the process.
#[derive(Clone)]
pub struct FakeDocker(pub Arc<Mutex<State>>);

/// The full id of the `n`th container.
pub fn id(n: usize) -> String {
    format!("{n:064x}")
}

/// A log frame as Docker sends it for a container without a terminal.
pub fn frame(stream: u8, text: &str) -> Vec<u8> {
    let mut v = vec![stream, 0, 0, 0];
    v.extend_from_slice(&u32::try_from(text.len()).unwrap().to_be_bytes());
    v.extend_from_slice(text.as_bytes());
    v
}

impl FakeDocker {
    /// Listen at `socket`.
    pub fn start(socket: &Path) -> Self {
        let listener = UnixListener::bind(socket).expect("bind the fake Docker socket");
        let fake = Self(Arc::default());
        let state = fake.0.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let state = state.clone();
                std::thread::spawn(move || {
                    let _ = serve(stream, &state);
                });
            }
        });
        fake
    }

    /// Add a running container that the plugin did not create.
    pub fn add(&self, name: &str, image: &str, labels: Value) -> String {
        let mut s = self.0.lock().unwrap();
        let id = id(s.containers.len() + 1);
        s.containers.push(json!({
            "Id": id,
            "Name": format!("/{name}"),
            "Config": {"Image": image, "Labels": labels, "Tty": false},
            "HostConfig": {"NetworkMode": "bridge", "Binds": null},
            "State": {"Status": "running", "ExitCode": 0},
            "logs": frame(1, "started\n"),
        }));
        id
    }

    /// The requests so far, as `METHOD path`.
    pub fn log(&self) -> Vec<String> {
        let s = self.0.lock().unwrap();
        s.seen
            .iter()
            .map(|r| format!("{} {}", r.method, r.path))
            .collect()
    }
}

fn serve(mut stream: UnixStream, state: &Mutex<State>) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let path = parts.next().unwrap_or_default().to_owned();
    let mut length = 0;
    loop {
        line.clear();
        reader.read_line(&mut line)?;
        let lower = line.trim().to_ascii_lowercase();
        if lower.is_empty() {
            break;
        }
        if let Some(v) = lower.strip_prefix("content-length:") {
            length = v.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    let body = serde_json::from_slice(&body).unwrap_or(Value::Null);

    let mut s = state.lock().unwrap();
    if let Some(raw) = &s.raw {
        return stream.write_all(raw);
    }
    if path == "/_ping" {
        let version = s.api_version.as_deref().unwrap_or("1.57");
        return write!(
            stream,
            "HTTP/1.1 200 OK\r\nApi-Version: {version}\r\nContent-Length: 2\r\n\r\nOK"
        );
    }
    s.seen.push(Seen {
        method: method.clone(),
        path: path.clone(),
        body: body.clone(),
    });
    let (status, body) = answer(&mut s, &method, &path, &body);
    let reason = if status < 400 { "OK" } else { "Error" };
    if status == 204 || status == 304 {
        return write!(stream, "HTTP/1.1 {status} {reason}\r\n\r\n");
    }
    // In chunks, as a real daemon sends long answers.
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nTransfer-Encoding: chunked\r\n\r\n"
    )?;
    for chunk in body.chunks(1000) {
        write!(stream, "{:x}\r\n", chunk.len())?;
        stream.write_all(chunk)?;
        stream.write_all(b"\r\n")?;
    }
    stream.write_all(b"0\r\n\r\n")
}

fn error(status: u16, message: &str) -> (u16, Vec<u8>) {
    (status, json!({"message": message}).to_string().into_bytes())
}

/// `%XX` decoded.
fn decode(s: &str) -> String {
    let mut out = Vec::new();
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hex = [bytes.next().unwrap(), bytes.next().unwrap()];
            let hex = std::str::from_utf8(&hex).unwrap();
            out.push(u8::from_str_radix(hex, 16).unwrap());
        } else {
            out.push(b);
        }
    }
    String::from_utf8(out).unwrap()
}

fn answer(s: &mut State, method: &str, path: &str, body: &Value) -> (u16, Vec<u8>) {
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let param = |name: &str| {
        query
            .split('&')
            .filter_map(|p| p.split_once('='))
            .find(|(k, _)| *k == name)
            .map(|(_, v)| decode(v))
    };
    let segments: Vec<&str> = path.split('/').skip(1).collect();
    if !matches!(segments[..], [v, "containers", ..] if v.starts_with("v1.")) {
        return error(404, "page not found");
    }
    match (method, &segments[2..]) {
        ("GET", ["json"]) => {
            let filter: Value = param("filters")
                .map(|f| serde_json::from_str(&f).unwrap())
                .unwrap_or_default();
            let labels: Vec<(&str, &str)> = filter["label"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|l| l.as_str().unwrap().split_once('=').unwrap())
                .collect();
            let all = param("all").as_deref() == Some("true");
            let list: Vec<Value> = s
                .containers
                .iter()
                .filter(|c| all || c["State"]["Status"] == "running")
                .filter(|c| labels.iter().all(|(k, v)| c["Config"]["Labels"][k] == **v))
                .map(|c| {
                    json!({
                        "Id": c["Id"],
                        "Names": [c["Name"]],
                        "Image": c["Config"]["Image"],
                        "Command": "secret-in-command",
                        "Created": 1_700_000_000,
                        "State": c["State"]["Status"],
                        "Status": "Up 1 second",
                        "Labels": c["Config"]["Labels"],
                    })
                })
                .collect();
            (200, Value::from(list).to_string().into_bytes())
        }
        ("POST", ["create"]) => {
            let image = body["Image"].as_str().unwrap_or_default();
            if !s.images.iter().any(|i| i == image) {
                return error(404, &format!("No such image: {image}"));
            }
            let id = id(s.containers.len() + 1);
            s.containers.push(json!({
                "Id": id,
                "Name": format!("/{}", param("name").unwrap()),
                "Config": body,
                "HostConfig": body["HostConfig"],
                "State": {"Status": "created", "ExitCode": 0},
                "logs": frame(1, "hello from the container\n"),
            }));
            let answer = json!({"Id": id, "Warnings": []});
            (201, answer.to_string().into_bytes())
        }
        (_, [wanted, rest @ ..]) => {
            let found = s
                .containers
                .iter()
                .position(|c| c["Id"] == **wanted || c["Name"] == format!("/{wanted}"));
            let Some(at) = found else {
                return error(404, &format!("No such container: {wanted}"));
            };
            let running = s.containers[at]["State"]["Status"] == "running";
            match (method, rest) {
                ("GET", ["json"]) => (200, s.containers[at].to_string().into_bytes()),
                ("GET", ["logs"]) => {
                    let raw = s.containers[at]["logs"].as_array().unwrap();
                    let raw = raw.iter().map(|b| b.as_u64().unwrap() as u8).collect();
                    (200, raw)
                }
                ("POST", ["start"]) => match &s.start_error {
                    Some(why) => error(500, why),
                    None if running => (304, Vec::new()),
                    None => {
                        s.containers[at]["State"]["Status"] = json!("running");
                        (204, Vec::new())
                    }
                },
                ("POST", ["stop"]) if running => {
                    s.containers[at]["State"]["Status"] = json!("exited");
                    (204, Vec::new())
                }
                ("POST", ["stop"]) => (304, Vec::new()),
                ("DELETE", []) if running && param("force").as_deref() != Some("true") => {
                    error(409, "container is running: stop it or force removal")
                }
                ("DELETE", []) => {
                    s.containers.remove(at);
                    (204, Vec::new())
                }
                _ => error(404, "page not found"),
            }
        }
        _ => error(404, "page not found"),
    }
}
