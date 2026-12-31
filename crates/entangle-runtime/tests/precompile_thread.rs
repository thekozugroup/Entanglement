//! Precompilation stays on the thread that asked for it: a compiler panic is
//! contained only there. The one test of this file, because it counts the
//! threads of the process.
#![cfg(target_os = "linux")]

use entangle_host::{precompile, HostEngine};

fn threads() -> usize {
    std::fs::read_dir("/proc/self/task").unwrap().count()
}

#[test]
fn compiling_ahead_of_a_load_starts_no_thread() {
    const HELLO: &[u8] = include_bytes!("../../entangle-host/tests/fixtures/hello-pong.wasm");
    let engine = HostEngine::new().unwrap();
    let before = threads();
    let artifact = precompile::compile(HELLO).unwrap();
    assert_eq!(threads(), before);

    // The other way of compiling starts Wasmtime's thread pool, so the count
    // above would have shown it.
    let same = engine.engine().precompile_component(HELLO).unwrap();
    assert!(threads() > before);
    assert!(artifact == same, "both ways give the same code");
}
