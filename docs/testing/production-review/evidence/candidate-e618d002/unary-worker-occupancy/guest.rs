use entangle_sdk::{entangle_plugin, PluginError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn now_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis()
}

fn run(input: Vec<u8>) -> Result<Vec<u8>, PluginError> {
    let text = std::str::from_utf8(&input).map_err(|e| PluginError::InvalidInput(e.to_string()))?;
    let (kind, nonce) = text.split_once(' ').ok_or_else(|| PluginError::InvalidInput("missing nonce".into()))?;
    if !matches!(kind, "brief" | "hold") || nonce.len() != 24 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PluginError::InvalidInput("invalid observation request".into()));
    }
    let start = now_ms();
    if kind == "hold" {
        std::thread::sleep(Duration::from_secs(6));
    }
    Ok(format!("{kind} {nonce} {start} {}", now_ms()).into_bytes())
}

entangle_plugin!(run);
