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
use std::time::{Duration, Instant};

use entangle_rpc::methods::{ComputeDispatchParams, ComputeDispatchResult, ComputeIntegrity};
use entangle_scheduler::Dispatcher;
use entangle_types::plugin_id::PluginId;
use entangle_types::task::{IntegrityPolicy, OneShotTask};

use super::error::{ImageError, Result};
use super::raster::Tile;
use crate::cmd::logs::escape_controls;

/// A machine that fails this often in a row gets no tiles for a while.
const MAX_FAILURES: u32 = 3;

/// How long that is at first. Then the machine gets one tile as a trial. If the
/// trial fails, the next pause is twice as long.
const FIRST_PAUSE: Duration = Duration::from_secs(30);

/// How often a tile that waits for such a trial looks again.
const TRIAL_POLL: Duration = Duration::from_millis(100);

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

#[derive(Debug)]
struct Machine {
    peer: String,
    in_hand: usize,
    done: usize,
    failures_in_a_row: u32,
    /// All failures that were counted. A tile that was handed out before the
    /// last of them says nothing new when it fails too: one lost connection
    /// ends every tile the machine has in hand.
    failures: u64,
    /// The length of the next pause.
    pause: Duration,
    /// The end of the last pause.
    trial_at: Option<Instant>,
    /// Trials that failed since the last success.
    failed_trials: u32,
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
        let machines = peers.into_iter().map(Machine::new).collect();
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

    /// Whether every machine has failed too often, and in a trial after a pause
    /// as well. The job ends then.
    pub(super) fn all_gave_up(&self) -> bool {
        match &self.route {
            Route::Spread { machines, .. } => lock(machines).iter().all(Machine::gave_up),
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
                task.max_output_bytes = tile.answer_limit();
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
                let answer = self
                    .ask(client, integrity, request, tile.answer_limit(), false)
                    .await
                    .map_err(lost)?;
                // Where it has too few workers, the scheduler runs a task
                // several times on this node. That compares nothing, and
                // neither does a machine that failed: it is reported too, and
                // the others can still have a majority.
                let (failed, ran): (Vec<_>, Vec<_>) =
                    answer.replicas.iter().partition(|r| r.status == "failed");
                let ran: HashSet<&str> = ran.iter().map(|r| r.peer.as_str()).collect();
                if ran.len() < usize::from(*replicas) {
                    let mut reason = format!(
                        "--replicas {replicas} needs that many different machines, and {} took \
                         part",
                        ran.len()
                    );
                    for r in failed {
                        let short = r.peer.get(..8).unwrap_or(&r.peer);
                        let error = r.error.as_deref().unwrap_or("failed");
                        reason.push_str(&format!("; {short}: {error}"));
                    }
                    return Err(lost(reason));
                }
                read(tile, answer.chosen_peer, answer.output).await
            }
            Route::Spread {
                client,
                local,
                machines,
            } => {
                let mut asked = HashSet::new();
                let mut reasons = Vec::new();
                loop {
                    let turn = match Turn::take(machines, &asked, Instant::now()) {
                        Next::Turn(turn) => turn,
                        Next::Wait => {
                            tokio::time::sleep(TRIAL_POLL).await;
                            continue;
                        }
                        Next::Nobody => break,
                    };
                    let integrity = ComputeIntegrity::TrustedExecutor {
                        allowlist: vec![turn.peer.clone()],
                    };
                    let answer = self
                        .ask(
                            client,
                            integrity,
                            request.clone(),
                            tile.answer_limit(),
                            turn.peer != *local,
                        )
                        .await;
                    let result = match answer {
                        Ok(answer) => read(tile, answer.chosen_peer, answer.output)
                            .await
                            .map_err(|e| e.to_string()),
                        Err(reason) => Err(reason),
                    };
                    match result {
                        Ok(done) => {
                            turn.succeeded();
                            return Ok(done);
                        }
                        Err(reason) => {
                            let short = turn.peer.get(..8).unwrap_or(&turn.peer).to_owned();
                            if let Some(pause) = turn.failed(Instant::now()) {
                                tracing::warn!(
                                    peer = %short,
                                    reason = %escape_controls(&reason),
                                    pause_secs = pause.as_secs(),
                                    "this machine fails and gets no tiles for a while"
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

    /// One `compute/dispatch` call. An output of more than `limit` bytes is
    /// refused where it arrives, not here.
    async fn ask(
        &self,
        client: &entangle_rpc::Client,
        integrity: ComputeIntegrity,
        input: Vec<u8>,
        limit: u64,
        remote: bool,
    ) -> Result<ComputeDispatchResult, String> {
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
            max_output_bytes: Some(limit),
            // A pinned tile has nowhere else to go: the caller moves it on.
            max_attempts: pinned.then_some(1),
        };
        // The daemon enforces the timeout of the task. This one is for a
        // daemon that does not answer; it leaves room for the retries of
        // replicated tasks and for the transfer.
        let patience = Duration::from_millis(self.timeout_ms) * 3 + Duration::from_secs(30);
        match tokio::time::timeout(patience, client.compute_dispatch(params)).await {
            Ok(Ok(result)) => Ok(result),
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
    fn new(peer: String) -> Self {
        Self {
            peer,
            in_hand: 0,
            done: 0,
            failures_in_a_row: 0,
            failures: 0,
            pause: FIRST_PAUSE,
            trial_at: None,
            failed_trials: 0,
        }
    }

    fn is_usable(&self) -> bool {
        self.failures_in_a_row < MAX_FAILURES
    }

    /// Whether the pause is over and no tile is on trial already.
    fn is_due(&self, now: Instant) -> bool {
        self.in_hand == 0 && self.trial_at.is_some_and(|at| at <= now)
    }

    fn gave_up(&self) -> bool {
        !self.is_usable() && self.failed_trials > 0
    }
}

/// One tile in the hand of one machine; dropping it gives the place back.
#[derive(Debug)]
struct Turn<'a> {
    machines: &'a Mutex<Vec<Machine>>,
    index: usize,
    peer: String,
    /// [`Machine::failures`] when the tile was handed out.
    failures: u64,
}

/// Where a tile goes next.
#[derive(Debug)]
enum Next<'a> {
    Turn(Turn<'a>),
    /// All machines have a pause, and one of them has not had its trial yet.
    Wait,
    Nobody,
}

impl<'a> Turn<'a> {
    /// The usable machine with the fewest tiles in hand, then with the fewest
    /// done, that is not in `asked`.
    fn take(machines: &'a Mutex<Vec<Machine>>, asked: &HashSet<String>, now: Instant) -> Next<'a> {
        let mut all = lock(machines);
        let waits = all.iter().all(|m| !m.is_usable())
            && all.iter().any(|m| !m.gave_up() && !asked.contains(&m.peer));
        let next = all
            .iter_mut()
            .enumerate()
            .filter(|(_, m)| (m.is_usable() || m.is_due(now)) && !asked.contains(&m.peer))
            .min_by_key(|(_, m)| (m.in_hand, m.done));
        match next {
            Some((index, machine)) => {
                machine.in_hand += 1;
                Next::Turn(Self {
                    machines,
                    index,
                    peer: machine.peer.clone(),
                    failures: machine.failures,
                })
            }
            None if waits => Next::Wait,
            None => Next::Nobody,
        }
    }

    fn succeeded(&self) {
        let machine = &mut lock(self.machines)[self.index];
        machine.done += 1;
        machine.failures_in_a_row = 0;
        machine.failed_trials = 0;
        machine.pause = FIRST_PAUSE;
    }

    /// Count the failure. If the machine now gets a pause: how long it is.
    fn failed(&self, now: Instant) -> Option<Duration> {
        let machine = &mut lock(self.machines)[self.index];
        if self.failures != machine.failures {
            return None;
        }
        if !machine.is_usable() {
            machine.failed_trials += 1;
        }
        machine.failures += 1;
        machine.failures_in_a_row += 1;
        if machine.is_usable() {
            return None;
        }
        let pause = machine.pause;
        machine.trial_at = now.checked_add(pause);
        machine.pause = pause.saturating_mul(2);
        Some(pause)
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
                .map(|n| Machine::new((*n).to_owned()))
                .collect(),
        )
    }

    fn take<'a>(all: &'a Mutex<Vec<Machine>>, asked: &HashSet<String>, now: Instant) -> Turn<'a> {
        match Turn::take(all, asked, now) {
            Next::Turn(turn) => turn,
            other => panic!("no turn: {other:?}"),
        }
    }

    /// Tiles go to the machine with the fewest in hand, so equal machines
    /// share them and one that answers sooner gets the next.
    #[test]
    fn tiles_are_divided_by_what_each_machine_has_in_hand() {
        let (all, nobody, now) = (machines(&["a", "b"]), HashSet::new(), Instant::now());
        let first = take(&all, &nobody, now);
        let second = take(&all, &nobody, now);
        assert_eq!((&*first.peer, &*second.peer), ("a", "b"));
        second.succeeded();
        drop(second);
        let third = take(&all, &nobody, now);
        assert_eq!(third.peer, "b", "a still has its tile");
        drop((first, third));
        // Nothing in hand anywhere: the one that did less comes first.
        assert_eq!(take(&all, &nobody, now).peer, "a");
    }

    /// A machine that failed for a tile is not asked for it again, and one
    /// that fails three times in a row gets a pause.
    #[test]
    fn a_machine_that_keeps_failing_gets_a_pause() {
        let (all, nobody, now) = (machines(&["a", "b"]), HashSet::new(), Instant::now());
        let not_b = HashSet::from(["b".to_owned()]);
        let fail = |expect: Option<Duration>| {
            let turn = take(&all, &not_b, now);
            assert_eq!(turn.peer, "a");
            assert_eq!(turn.failed(now), expect);
        };
        fail(None);
        fail(None);
        take(&all, &nobody, now).succeeded();
        fail(None);
        fail(None);
        fail(Some(FIRST_PAUSE));
        assert_eq!(take(&all, &nobody, now).peer, "b");
        // b works, so a tile that b failed is not held up.
        assert!(matches!(Turn::take(&all, &not_b, now), Next::Nobody));
    }

    /// Tiles that were in hand together and are lost together are one failure.
    #[test]
    fn a_lost_connection_counts_once() {
        let (all, nobody, now) = (machines(&["a"]), HashSet::new(), Instant::now());
        for event in 1..=3 {
            let tiles: Vec<_> = (0..8).map(|_| take(&all, &nobody, now)).collect();
            let pauses = tiles.iter().filter(|t| t.failed(now).is_some()).count();
            assert_eq!(pauses, usize::from(event == 3), "event {event}");
        }
    }

    /// After a pause the machine gets one tile. Only if that fails too is there
    /// nothing left to wait for, and the next pause is longer.
    #[test]
    fn a_machine_gets_a_trial_after_its_pause() {
        let (all, nobody, start) = (machines(&["a"]), HashSet::new(), Instant::now());
        for _ in 0..3 {
            take(&all, &nobody, start).failed(start);
        }
        let waits = |now| matches!(Turn::take(&all, &nobody, now), Next::Wait);
        let gave_up = || lock(&all)[0].gave_up();
        assert!(waits(start + FIRST_PAUSE / 2) && !gave_up());

        let later = start + FIRST_PAUSE;
        let trial = take(&all, &nobody, later);
        assert!(waits(later), "one tile at a time");
        assert_eq!(trial.failed(later), Some(FIRST_PAUSE * 2));
        drop(trial);
        assert!(gave_up());
        assert!(matches!(Turn::take(&all, &nobody, later), Next::Nobody));

        // It is back: everything as before.
        take(&all, &nobody, later + FIRST_PAUSE * 2).succeeded();
        assert!(!gave_up());
        let both = [take(&all, &nobody, later), take(&all, &nobody, later)];
        assert_eq!(both[0].failed(later), None);
    }

    /// A daemon that answers `compute/dispatch` with `answer`, and the
    /// workers of a job that uses it.
    fn job(
        dir: &std::path::Path,
        answer: impl Fn(&serde_json::Value) -> Result<Vec<u8>, String> + Send + 'static,
    ) -> Workers {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
        let socket = dir.join("sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (read, mut write) = stream.into_split();
                let mut lines = BufReader::new(read).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let request: serde_json::Value = serde_json::from_str(&line).unwrap();
                    let mut reply = serde_json::json!({"jsonrpc": "2.0", "id": request["id"]});
                    match answer(&request["params"]) {
                        Ok(output) => {
                            reply["result"] = serde_json::json!({
                                "chosen_peer": "worker", "score": 0.0, "reason": "", "output": output,
                            });
                        }
                        Err(e) => {
                            reply["error"] = serde_json::json!({"code": -32000, "message": e});
                        }
                    }
                    let reply = format!("{reply}\n");
                    if write.write_all(reply.as_bytes()).await.is_err() {
                        break;
                    }
                }
            }
        });
        let plugin = format!("{}/image-dehaze@0.1.0", "a".repeat(32));
        Workers::spread(
            entangle_rpc::Client::new(socket),
            plugin.parse().unwrap(),
            1000,
            "local".into(),
            vec!["worker".into()],
        )
    }

    /// The machine is away for three tiles. The job waits for it to come back
    /// and does the rest, and no answer may be larger than a tile.
    #[tokio::test]
    async fn a_job_goes_on_when_its_only_machine_comes_back() {
        use crate::cmd::image::raster::Raster;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let tmp = tempfile::tempdir().unwrap();
        let asked = AtomicUsize::new(0);
        let workers = job(tmp.path(), move |params| {
            let limit = params["max_output_bytes"].as_u64().unwrap();
            assert!((600..100_000).contains(&limit), "{limit}");
            if asked.fetch_add(1, Ordering::Relaxed) < 3 {
                return Err("connection lost".into());
            }
            // The tile as it was, which is a correct answer in its form.
            let input: Vec<u8> = serde_json::from_value(params["input"].clone()).unwrap();
            Ok(input[10..].to_vec())
        });
        let Route::Spread { machines, .. } = &workers.route else {
            unreachable!()
        };
        lock(machines)[0].pause = Duration::from_millis(300);
        let raster = Raster::new(10, 10, vec![7; 300]).unwrap();
        let tile = raster.tiles(16)[0];
        let request = raster.tile_request(&tile, [0; 3]).unwrap();
        for _ in 0..3 {
            let e = workers.process(tile, request.clone()).await.err().unwrap();
            assert!(e.to_string().contains("connection lost"), "{e}");
        }
        assert!(!workers.all_gave_up());
        let done = workers.process(tile, request).await.unwrap();
        assert_eq!(done.samples, raster.samples);
    }
}
