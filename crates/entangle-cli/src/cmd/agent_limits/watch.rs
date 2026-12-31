//! The thread that ends the control group of a session.
//!
//! Everything else in this process can wait for the terminal, which the agent
//! shares: a line of the log holds the lock of stderr and a thread of the
//! runtime until it is written. This thread has a runtime of its own, writes
//! nothing and logs nothing. It ends the group and then leaves a report for the
//! session, which tells the user.

use std::future::Future;
use std::io;
use std::thread::JoinHandle;
use tokio::sync::oneshot;

/// Why the session was ended: at its limit, or because of this error.
pub(super) type Over = Result<(), String>;

/// Between two looks at the agent.
#[cfg(target_os = "linux")]
const AGENT_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);

/// The thread. Dropping it ends the group and waits for the thread.
#[derive(Debug)]
pub(super) struct Watch {
    /// Dropped to stop the thread.
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
    report: Option<oneshot::Receiver<Over>>,
    over: Option<Over>,
}

/// Calls its function when it is dropped, also in a panic.
struct Always<F: Fn()>(F);

impl<F: Fn()> Drop for Always<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

impl Watch {
    /// Call `kill` when `exceeded` or `agent_ended` returns or the session
    /// ends, whichever is first. Only `exceeded` is reported.
    pub(super) fn start(
        exceeded: impl Future<Output = Over> + Send + 'static,
        agent_ended: impl Future<Output = ()> + Send + 'static,
        kill: impl Fn() + Send + 'static,
    ) -> io::Result<Self> {
        let (stop, stopped) = oneshot::channel::<()>();
        let (reporter, report) = oneshot::channel();
        let watch = move || {
            let kill = Always(kill);
            let over = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .map_or_else(
                    |e| Some(Err(format!("its CPU time cannot be counted: {e}"))),
                    |runtime| {
                        runtime.block_on(async {
                            tokio::select! {
                                over = exceeded => Some(over),
                                () = agent_ended => None,
                                _ = stopped => None,
                            }
                        })
                    },
                );
            drop(kill);
            if let Some(over) = over {
                let _ = reporter.send(over);
            }
        };
        let thread = std::thread::Builder::new()
            .name("session-limits".to_owned())
            .spawn(move || tracing::dispatcher::with_default(&tracing::Dispatch::none(), watch))?;
        Ok(Self {
            stop: Some(stop),
            thread: Some(thread),
            report: Some(report),
            over: None,
        })
    }

    /// Wait until the thread ended the group at the limit. [`finish`](Self::finish)
    /// has the reason.
    pub(super) async fn over(&mut self) {
        if let Some(report) = &mut self.report {
            let over = report.await;
            self.report = None;
            if let Ok(over) = over {
                self.over = Some(over);
                return;
            }
        }
        // The thread ended the group for another reason, and the agent with it.
        std::future::pending().await
    }

    /// End the thread, and with it the group. The reason if it was the limit.
    pub(super) fn finish(&mut self) -> Option<Over> {
        self.stop = None;
        if let Some(thread) = self.thread.take() {
            // It waits for nothing but its timers. A panic was printed.
            let _ = thread.join();
        }
        if let Some(mut report) = self.report.take() {
            self.over = report.try_recv().ok();
        }
        self.over.take()
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.finish();
    }
}

/// Wait until the child process `pid` ended. It stays a zombie, so that whoever
/// started it still gets its status.
#[cfg(target_os = "linux")]
pub(super) async fn ended(pid: Option<u32>) {
    use rustix::process::{waitid, Pid, WaitId, WaitIdOptions};
    let pid = pid.and_then(|pid| Pid::from_raw(i32::try_from(pid).ok()?));
    let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
    // An error says that it is no child any more: its status was taken.
    while let Some(Ok(None)) = pid.map(|pid| waitid(WaitId::Pid(pid), options)) {
        tokio::time::sleep(AGENT_INTERVAL).await;
    }
}

/// There are no control groups here.
#[cfg(not(target_os = "linux"))]
pub(super) async fn ended(_: Option<u32>) {
    std::future::pending().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{pending, ready};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    fn counter() -> (Arc<AtomicU32>, impl Fn() + Send + 'static) {
        let kills = Arc::new(AtomicU32::new(0));
        let count = kills.clone();
        (kills, move || {
            count.fetch_add(1, Ordering::SeqCst);
        })
    }

    fn eventually(done: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(60);
        while !done() {
            assert!(Instant::now() < end, "not in time");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// No other runtime runs in this test, and somebody waits for stderr.
    #[test]
    fn it_ends_the_group_without_the_runtime_and_without_stderr() {
        let _stderr = std::io::stderr().lock();
        let (kills, kill) = counter();
        let exceeded = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            Ok(())
        };
        let mut watch = Watch::start(exceeded, pending(), kill).unwrap();
        eventually(|| kills.load(Ordering::SeqCst) == 1);
        assert_eq!(watch.finish(), Some(Ok(())));
        assert_eq!(watch.finish(), None);
        assert_eq!(kills.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn the_session_gets_the_report_after_the_end_of_the_group() {
        let (kills, kill) = counter();
        let lost = ready(Err("unreadable".to_owned()));
        let mut watch = Watch::start(lost, pending(), kill).unwrap();
        watch.over().await;
        assert_eq!(kills.load(Ordering::SeqCst), 1);
        assert_eq!(watch.finish(), Some(Err("unreadable".to_owned())));
    }

    /// The end of the agent, of the session and a panic end the group too, and
    /// are not taken for the limit.
    #[tokio::test]
    async fn every_other_end_ends_the_group_without_a_report() {
        let (kills, kill) = counter();
        let mut watch = Watch::start(pending(), ready(()), kill).unwrap();
        eventually(|| kills.load(Ordering::SeqCst) == 1);
        // Twice, as after a Ctrl-C in between.
        for _ in 0..2 {
            let over = tokio::time::timeout(Duration::from_millis(20), watch.over());
            assert!(over.await.is_err());
        }
        assert_eq!(watch.finish(), None);

        let (kills, kill) = counter();
        drop(Watch::start(pending(), pending(), kill).unwrap());
        assert_eq!(kills.load(Ordering::SeqCst), 1);

        let (kills, kill) = counter();
        let broken = async { panic!("a panic of this test") };
        let mut watch = Watch::start(broken, pending(), kill).unwrap();
        assert_eq!(watch.finish(), None);
        assert_eq!(kills.load(Ordering::SeqCst), 1);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_end_of_a_child_is_seen_and_its_status_is_left() {
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "read line; exit 7"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let pid = Some(child.id());
        let early = tokio::time::timeout(Duration::from_millis(300), ended(pid));
        assert!(early.await.is_err(), "it still runs");
        drop(child.stdin.take());
        ended(pid).await;
        assert_eq!(child.wait().unwrap().code(), Some(7));
        // Its status was taken.
        ended(pid).await;
    }
}
