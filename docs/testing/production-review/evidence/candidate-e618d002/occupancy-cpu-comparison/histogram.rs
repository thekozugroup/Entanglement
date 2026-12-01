use entangle_sdk::{entangle_plugin, PluginError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn unix_ns() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
}

fn run(input: Vec<u8>) -> Result<Vec<u8>, PluginError> {
    if input.len() != 64 * 64 * 3 {
        return Err(PluginError::InvalidInput("expected a 64x64 RGB thumbnail".into()));
    }
    let mut counts = [[0_u64; 256]; 3];
    let mut passes = 0_u64;
    let start = unix_ns();
    let elapsed = Instant::now();
    while passes < 1_000_000 && elapsed.elapsed() < Duration::from_secs(20) {
        for pixel in input.chunks_exact(3) {
            for (channel, value) in pixel.iter().enumerate() {
                counts[channel][*value as usize] += 1;
            }
        }
        passes += 1;
    }
    let end = unix_ns();
    let mut output = Vec::with_capacity(40 + 6144);
    output.extend(start.to_le_bytes());
    output.extend(end.to_le_bytes());
    output.extend(passes.to_le_bytes());
    for count in counts.into_iter().flatten() {
        output.extend(count.to_le_bytes());
    }
    Ok(output)
}

entangle_plugin!(run);
