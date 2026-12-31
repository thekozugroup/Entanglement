//! [`HostEngine`] — shared Wasmtime engine with component-model + async support.

use crate::bindings::Plugin;
use crate::state::HostState;
use anyhow::Context as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use wasmtime::component::Linker;
use wasmtime::{Config, Engine};

/// Interval, in milliseconds, at which the engine-wide ticker advances the
/// epoch. Per-store deadlines are expressed in ticks of this interval.
pub(crate) const EPOCH_TICK_MS: u64 = 10;

/// Maximum host stack, in bytes, a wasm guest may consume.
///
/// This matches wasmtime's default, but is set explicitly so the cap is
/// auditable and survives upstream default changes. Must stay below
/// wasmtime's `async_stack_size` (2 MiB default).
const MAX_WASM_STACK_BYTES: usize = 512 * 1024;

/// Shared Wasmtime engine configured for WASI 0.2 component-model execution.
///
/// The engine is cheaply cloneable (Arc-backed internally by Wasmtime) and
/// should be shared across all plugin loads within a single broker process.
///
/// Owns two pieces of shared infrastructure:
/// - A pre-built [`Linker`] (WASI p2 + `entangle:plugin` host imports,
///   including `entangle:plugin/stream` for stream plugins), so
///   linker construction is paid once instead of on every invocation.
/// - A background epoch-ticker thread that increments the engine epoch every
///   `EPOCH_TICK_MS`. Each store sets its own absolute epoch deadline, so
///   timeouts are per-invocation and never interfere with one another. The
///   thread holds only an [`Engine::weak`] handle and stops when the last
///   engine handle (or the last `HostEngine` clone) is dropped.
#[derive(Clone)]
pub struct HostEngine {
    engine: Engine,
    linker: Arc<Linker<HostState>>,
    /// Stops the epoch ticker thread when the last clone is dropped.
    _epoch_ticker: Arc<EpochTickerGuard>,
}

/// Drop guard for the epoch ticker thread: sets the stop flag so the thread
/// exits on its next tick.
struct EpochTickerGuard {
    stop: Arc<AtomicBool>,
}

impl Drop for EpochTickerGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl HostEngine {
    /// Create a new [`HostEngine`] with component-model and async support enabled.
    ///
    /// Epoch interruption is enabled so that per-plugin timeouts can be
    /// enforced: a dedicated ticker thread calls [`Engine::increment_epoch`]
    /// every `EPOCH_TICK_MS` for the engine's lifetime, and each invocation
    /// sets its own store deadline. Fuel consumption is disabled in favour of
    /// wall-clock timeouts (spec §2).
    pub fn new() -> anyhow::Result<Self> {
        let engine = Engine::new(&Self::config()).context("create wasmtime engine")?;

        // Build the linker once: WASI p2 + entangle:plugin imports. This was
        // previously rebuilt per invocation and dominated invoke latency.
        let mut linker = Linker::<HostState>::new(&engine);
        wasmtime_wasi::p2::add_to_linker_async(&mut linker)
            .context("add WASI p2 imports to linker")?;
        Plugin::add_to_linker::<HostState, wasmtime::component::HasSelf<HostState>>(
            &mut linker,
            |s| s,
        )
        .context("add entangle:plugin host imports to linker")?;
        // The guest's name lookups are answered from its grants
        // (`crate::lookup`), never by wasmtime-wasi's resolver, which would
        // forward any name to the system resolver: replace that interface.
        linker.allow_shadowing(true);
        wasmtime_wasi::p2::bindings::sockets::ip_name_lookup::add_to_linker::<
            HostState,
            wasmtime::component::HasSelf<HostState>,
        >(&mut linker, |s| s)
        .context("replace wasi:sockets/ip-name-lookup")?;
        // Inbound datagrams are filtered by the grants (`crate::udp_inbound`);
        // the rest of the UDP interface is wasmtime-wasi's, delegated.
        wasmtime_wasi::p2::bindings::sockets::udp::add_to_linker::<
            HostState,
            wasmtime::component::HasSelf<HostState>,
        >(&mut linker, |s| s)
        .context("replace wasi:sockets/udp")?;
        // Whether a guest may open a socket at all, and how many
        // (`crate::socket_create`).
        wasmtime_wasi::p2::bindings::sockets::tcp_create_socket::add_to_linker::<
            HostState,
            wasmtime::component::HasSelf<HostState>,
        >(&mut linker, |s| s)
        .context("replace wasi:sockets/tcp-create-socket")?;
        wasmtime_wasi::p2::bindings::sockets::udp_create_socket::add_to_linker::<
            HostState,
            wasmtime::component::HasSelf<HostState>,
        >(&mut linker, |s| s)
        .context("replace wasi:sockets/udp-create-socket")?;
        // How many files a guest may have open (`crate::open_files`).
        wasmtime_wasi::p2::bindings::filesystem::types::add_to_linker::<
            HostState,
            wasmtime::component::HasSelf<HostState>,
        >(&mut linker, |s| s)
        .context("replace wasi:filesystem/types")?;
        linker.allow_shadowing(false);
        // The `stream-plugin` world imports everything above plus
        // `entangle:plugin/stream`; only that interface is added here (the
        // shared ones are already linked). A one-shot invocation has no
        // stream attached, so the import fails cleanly if a non-stream
        // component calls it.
        crate::stream::bindings::entangle::plugin::stream::add_to_linker::<
            HostState,
            wasmtime::component::HasSelf<HostState>,
        >(&mut linker, |s| s)
        .context("add entangle:plugin/stream host imports to linker")?;

        // Lifetime epoch ticker. Holds only a weak engine handle so it never
        // keeps the engine alive; exits when the last strong handle is gone
        // or when the guard's stop flag is set.
        let stop = Arc::new(AtomicBool::new(false));
        let ticker_stop = Arc::clone(&stop);
        let weak = engine.weak();
        std::thread::Builder::new()
            .name("entangle-epoch-ticker".into())
            .spawn(move || {
                while !ticker_stop.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(EPOCH_TICK_MS));
                    match weak.upgrade() {
                        Some(engine) => engine.increment_epoch(),
                        None => break,
                    }
                }
            })
            .context("spawn epoch ticker thread")?;

        Ok(Self {
            engine,
            linker: Arc::new(linker),
            _epoch_ticker: Arc::new(EpochTickerGuard { stop }),
        })
    }

    fn config() -> Config {
        let mut cfg = Config::new();
        cfg.wasm_component_model(true);
        // Off by default in wasmtime 36; every call into a guest is async.
        cfg.async_support(true);
        // We cap execution via epoch deadlines + a tokio backstop, not fuel (spec v6 §2).
        cfg.consume_fuel(false);
        cfg.epoch_interruption(true);
        cfg.max_wasm_stack(MAX_WASM_STACK_BYTES);
        // wasmtime 36 records every frame of a guest's call stack with the
        // name of its function, and has no limit for either. The guest chooses
        // both, so an error names the trap and not the stack.
        cfg.wasm_backtrace(false);
        cfg
    }

    /// An engine that generates the same code as [`HostEngine::engine`], on
    /// the calling thread only. It is for compiling, not for running: nothing
    /// advances its epoch.
    pub(crate) fn single_threaded_compiler() -> wasmtime::Result<Engine> {
        let mut cfg = Self::config();
        cfg.parallel_compilation(false);
        Engine::new(&cfg)
    }

    /// Returns a reference to the underlying [`Engine`].
    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    /// Returns the shared, pre-built linker (WASI p2 + `entangle:plugin`).
    pub(crate) fn linker(&self) -> &Linker<HostState> {
        &self.linker
    }
}

impl std::fmt::Debug for HostEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostEngine").finish_non_exhaustive()
    }
}
