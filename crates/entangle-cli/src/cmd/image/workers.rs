//! Who processes the tiles.
//!
//! The scheduler places every task on the best machine, and it does not count
//! the tasks already there: many equal tasks sent at once all go to the same
//! worker. An image job is many equal tasks, so it divides them itself. Each
//! tile is pinned to one machine (a `trusted-executor` task with one entry),
//! the one with the fewest tiles in hand, so a faster machine gets more of
//! them. The scheduler still decides whether that machine may be used.

use std::collections::HashSet;
use std::sync::Mutex;
use std::time::Duration;

use entangle_rpc::methods::{ComputeDispatchParams, ComputeIntegrity};
use entangle_scheduler::Dispatcher;
use entangle_types::plugin_id::PluginId;
use entangle_types::task::{IntegrityPolicy, OneShotTask};

use super::error::{ImageError, Result};
use super::raster::Tile;

/// A machine that fails this often in a row gets no more tiles.
const MAX_FAILURES: u32 = 3;

/// The work of one job goes through here.
pub(super) struct Workers {
    pub(super) plugin: PluginId,
    pub(super) timeout_ms: u64,
    route: Route,
}

/// How a tile reaches a machine.
enum Route {
    /// `--allow-local` without a daemon: a kernel in this process.
    InProcess(Dispatcher),
    /// The daemon runs the tile on `replicas` machines and compares.
    Replicated {
        client: entangle_rpc::Client,
        replicas: u8,
    },
    /// The daemon runs the tile on the machine chosen here.
    Spread {
        client: entangle_rpc::Client,
        local: String,
        machines: Mutex<Vec<Machine>>,
    },
}

#[derive(Debug, Default)]
struct Machine {
    peer: String,
    in_hand: usize,
    done: usize,
    failures_in_a_row: u32,
}

/// One processed tile.
pub(super) struct Done {
    /// Hex id of the machine that produced it.
    pub(super) peer: String,
    /// Its samples, without the border.
    pub(super) samples: Vec<u16>,
}

impl Workers {
    pub(super) fn in_process(dispatcher: Dispatcher, plugin: PluginId, timeout_ms: u64) -> Self {
        Self {
            plugin,
            timeout_ms,
            route: Route::InProcess(dispatcher),
        }
    }

    pub(super) fn replicated(
        client: entangle_rpc::Client,
        plugin: PluginId,
        timeout_ms: u64,
        replicas: u8,
    ) -> Self {
        Self {
            plugin,
            timeout_ms,
            route: Route::Replicated { client, replicas },
        }
    }

    /// Divide the tiles over `peers`. `local` is this node's own id.
    pub(super) fn spread(
        client: entangle_rpc::Client,
        plugin: PluginId,
        timeout_ms: u64,
        local: String,
        peers: Vec<String>,
    ) -> Self {
        let machines = peers
            .into_iter()
            .map(|peer| Machine {
                peer,
                ..Machine::default()
            })
            .collect();
        Self {
            plugin,
            timeout_ms,
            route: Route::Spread {
                client,
                local,
                machines: Mutex::new(machines),
            },
        }
    }

    /// How many machines there are to begin with.
    pub(super) fn count(&self) -> usize {
        match &self.route {
            Route::InProcess(_) => 1,
            Route::Replicated { replicas, .. } => usize::from(*replicas),
            Route::Spread { machines, .. } => lock(machines).len(),
        }
    }

    /// Whether every machine has failed too often. Nothing can succeed then.
    pub(super) fn all_gave_up(&self) -> bool {
        match &self.route {
            Route::Spread { machines, .. } => lock(machines).iter().all(|m| !m.is_usable()),
            Route::InProcess(_) | Route::Replicated { .. } => false,
        }
    }

    /// Have `tile` processed. A machine that fails, or that answers with
    /// something else than the tile, is replaced by the next one.
    pub(super) async fn process(&self, tile: Tile, request: Vec<u8>) -> Result<Done> {
        let lost = |reason: String| ImageError::Tile {
            x: tile.x,
            y: tile.y,
            reason,
        };
        match &self.route {
            Route::InProcess(dispatcher) => {
                let mut task = OneShotTask::with_defaults(self.plugin.clone(), request);
                task.integrity = IntegrityPolicy::None;
                task.timeout_ms = self.timeout_ms;
                let result = dispatcher
                    .dispatch_one_shot(task)
                    .await
                    .map_err(|e| lost(e.to_string()))?;
                let peer = result.chosen.peer_id.to_hex();
                read(tile, peer, result.output).await
            }
            Route::Replicated { client, replicas } => {
                let integrity = ComputeIntegrity::Deterministic {
                    replicas: *replicas,
                };
                let (peer, output) = self
                    .ask(client, integrity, request, false)
                    .await
                    .map_err(lost)?;
                read(tile, peer, output).await
            }
            Route::Spread {
                client,
                local,
                machines,
            } => {
                let mut asked = HashSet::new();
                let mut reasons = Vec::new();
                while let Some(turn) = Turn::take(machines, &asked) {
                    let integrity = ComputeIntegrity::TrustedExecutor {
                        allowlist: vec![turn.peer.clone()],
                    };
                    let answer = self
                        .ask(client, integrity, request.clone(), turn.peer != *local)
                        .await;
                    let result = match answer {
                        Ok((peer, output)) => {
                            read(tile, peer, output).await.map_err(|e| e.to_string())
                        }
                        Err(reason) => Err(reason),
                    };
                    match result {
                        Ok(done) => {
                            turn.finish(true);
                            return Ok(done);
                        }
                        Err(reason) => {
                            let short = turn.peer.get(..8).unwrap_or(&turn.peer).to_owned();
                            if turn.finish(false) {
                                tracing::warn!(
                                    peer = %short,
                                    %reason,
                                    "this machine gets no more tiles"
                                );
                            }
                            asked.insert(turn.peer.clone());
                            reasons.push(format!("{short}: {reason}"));
                        }
                    }
                }
                Err(lost(if reasons.is_empty() {
                    "every machine has failed too often".into()
                } else {
                    reasons.join("; ")
                }))
            }
        }
    }

    /// One `compute/dispatch` call: the machine that ran it and its output.
    async fn ask(
        &self,
        client: &entangle_rpc::Client,
        integrity: ComputeIntegrity,
        input: Vec<u8>,
        remote: bool,
    ) -> Result<(String, Vec<u8>), String> {
        let pinned = matches!(integrity, ComputeIntegrity::TrustedExecutor { .. });
        let params = ComputeDispatchParams {
            plugin_id: self.plugin.to_string(),
            input,
            timeout_ms: self.timeout_ms,
            // A task without requirements falls back to this node when no
            // worker is known. For a tile pinned to another machine that
            // hides the reason, so it asks for a little CPU.
            cpu_cores: if remote { 0.01 } else { 0.0 },
            memory_bytes: 0,
            gpu_required: false,
            gpu_vram_min_bytes: 0,
            integrity,
            max_output_bytes: None,
            // A pinned tile has nowhere else to go: the caller moves it on.
            max_attempts: pinned.then_some(1),
        };
        // The daemon enforces the timeout of the task. This one is for a
        // daemon that does not answer; it leaves room for the retries of
        // replicated tasks and for the transfer.
        let patience = Duration::from_millis(self.timeout_ms) * 3 + Duration::from_secs(30);
        match tokio::time::timeout(patience, client.compute_dispatch(params)).await {
            Ok(Ok(result)) => Ok((result.chosen_peer, result.output)),
            Ok(Err(entangle_rpc::RpcError::Rpc { message, .. })) => Err(message),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("the daemon did not answer".into()),
        }
    }
}

/// Check and decode the answer away from the network threads.
async fn read(tile: Tile, peer: String, output: Vec<u8>) -> Result<Done> {
    tokio::task::spawn_blocking(move || tile.read_result(&output))
        .await
        .map_err(|_| ImageError::BadTile("decoding it failed".into()))?
        .map(|samples| Done { peer, samples })
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    // Counters stay meaningful after a panic elsewhere.
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl Machine {
    fn is_usable(&self) -> bool {
        self.failures_in_a_row < MAX_FAILURES
    }
}

/// One tile in the hand of one machine; dropping it gives the place back.
struct Turn<'a> {
    machines: &'a Mutex<Vec<Machine>>,
    index: usize,
    peer: String,
}

impl<'a> Turn<'a> {
    /// The usable machine with the fewest tiles in hand, then with the fewest
    /// done, that is not in `asked`.
    fn take(machines: &'a Mutex<Vec<Machine>>, asked: &HashSet<String>) -> Option<Self> {
        let mut all = lock(machines);
        let (index, machine) = all
            .iter_mut()
            .enumerate()
            .filter(|(_, m)| m.is_usable() && !asked.contains(&m.peer))
            .min_by_key(|(_, m)| (m.in_hand, m.done))?;
        machine.in_hand += 1;
        Some(Self {
            machines,
            index,
            peer: machine.peer.clone(),
        })
    }

    /// Record the outcome; `true` when the machine has just been given up.
    fn finish(&self, success: bool) -> bool {
        let mut all = lock(self.machines);
        let machine = &mut all[self.index];
        if success {
            machine.done += 1;
            machine.failures_in_a_row = 0;
            return false;
        }
        machine.failures_in_a_row += 1;
        machine.failures_in_a_row == MAX_FAILURES
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        lock(self.machines)[self.index].in_hand -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machines(names: &[&str]) -> Mutex<Vec<Machine>> {
        Mutex::new(
            names
                .iter()
                .map(|n| Machine {
                    peer: (*n).to_owned(),
                    ..Machine::default()
                })
                .collect(),
        )
    }

    fn peer<'a>(turn: &'a Option<Turn<'_>>) -> &'a str {
        turn.as_ref().map_or("none", |t| t.peer.as_str())
    }

    /// Tiles go to the machine with the fewest in hand, so equal machines
    /// share them and one that answers sooner gets the next.
    #[test]
    fn tiles_are_divided_by_what_each_machine_has_in_hand() {
        let all = machines(&["a", "b"]);
        let nobody = HashSet::new();
        let first = Turn::take(&all, &nobody);
        let second = Turn::take(&all, &nobody);
        assert_eq!((peer(&first), peer(&second)), ("a", "b"));
        let second = second.unwrap();
        second.finish(true);
        drop(second);
        let third = Turn::take(&all, &nobody);
        assert_eq!(peer(&third), "b", "a still has its tile");
        drop((first, third));
        // Nothing in hand anywhere: the one that did less comes first.
        assert_eq!(peer(&Turn::take(&all, &nobody)), "a");
    }

    /// A machine that failed for a tile is not asked for it again, and one
    /// that fails three times in a row is given up, once.
    #[test]
    fn a_machine_that_keeps_failing_gets_no_more_tiles() {
        let all = machines(&["a", "b"]);
        let nobody = HashSet::new();
        let fail = |expect: bool| {
            let turn = Turn::take(&all, &HashSet::from(["b".to_owned()])).unwrap();
            assert_eq!(turn.peer, "a");
            assert_eq!(turn.finish(false), expect);
        };
        fail(false);
        fail(false);
        Turn::take(&all, &nobody).unwrap().finish(true);
        fail(false);
        fail(false);
        fail(true);
        assert_eq!(peer(&Turn::take(&all, &nobody)), "b");
        assert!(Turn::take(&all, &HashSet::from(["b".to_owned()])).is_none());
    }
}
