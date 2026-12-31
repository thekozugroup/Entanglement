//! Keeps this node's record announced under its own instance name.
//!
//! The instance name is the peer id, and peers ignore a record under any other
//! name. The mDNS library asks the link whether a name is free before it uses
//! it, and takes `<name> (2)` when another host answers, for example a second
//! device with the same identity. It keeps that choice as long as the
//! [`ServiceDaemon`] lives.
//!
//! [`Announcer`] therefore withdraws a renamed record, logs a warning, and
//! registers it again on a new [`ServiceDaemon`] after a pause that grows from
//! [`FIRST_PAUSE`] to [`LONGEST_PAUSE`].
//!
//! The library's goodbye always carries the original name, so it would end the
//! record of the host that holds the name. While that may be another host, the
//! record is withdrawn without a goodbye (see [`silence`]).

use crate::errors::DiscoveryError;
use mdns_sd::{DaemonEvent, DaemonStatus, Receiver, ServiceDaemon, ServiceInfo};
use parking_lot::{Condvar, Mutex, MutexGuard};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

/// The pause before the first attempt to take the name back.
const FIRST_PAUSE: Duration = Duration::from_secs(5);
/// The longest pause between two attempts.
const LONGEST_PAUSE: Duration = Duration::from_secs(300);
/// A name kept this long counts as undisputed: the next conflict starts with
/// [`FIRST_PAUSE`] again.
const UNDISPUTED: Duration = Duration::from_secs(600);

fn mdns(e: mdns_sd::Error) -> DiscoveryError {
    DiscoveryError::Mdns(e.to_string())
}

/// Each adapter asks for the name on its own, so one can announce it before
/// another one is refused. The name counts as ours again after this time.
const SETTLED: Duration = Duration::from_secs(3);

/// How long [`Announcer::stop`] waits for the library to report a record that it
/// may have sent a moment ago.
const REPORTED: Duration = Duration::from_millis(250);

/// What [`Events`] returns.
enum Next {
    Event(DaemonEvent),
    /// Nothing happened in the time given.
    Quiet,
    /// The library instance ended.
    Ended,
}

/// Waits for the next event of one [`ServiceDaemon`], at most for the time
/// given.
type Events = Box<dyn FnMut(Option<Duration>) -> Next + Send>;

/// See the module docs.
pub(crate) struct Announcer {
    /// `<peer id>.<service type>`.
    fullname: String,
    state: Mutex<State>,
    /// Notified when an adapter announced the name.
    reported: Condvar,
}

/// The library instance that carries the record.
enum Carrier {
    /// The one that also browses, so it is not shut down here.
    Shared(ServiceDaemon),
    /// One that was started after a conflict.
    Own(ServiceDaemon),
}

#[derive(Default)]
struct State {
    /// `None` before the first registration and in the pause after a conflict.
    carrier: Option<Carrier>,
    /// What is announced, or will be after the pause.
    info: Option<ServiceInfo>,
    /// The name was taken, and has not been ours for [`SETTLED`] since.
    contested: bool,
    /// An adapter announced the name through `carrier`.
    announced: bool,
    /// `carrier` did not take `info`: it announces an older record or none.
    outdated: bool,
    registrations: u64,
    /// Dropped to end the watching thread.
    stop: Option<mpsc::Sender<()>>,
}

impl State {
    fn register(&mut self) -> Result<(), DiscoveryError> {
        let (Some(Carrier::Shared(daemon) | Carrier::Own(daemon)), Some(info)) =
            (&self.carrier, &self.info)
        else {
            return Ok(());
        };
        self.outdated = true;
        daemon.register(info.clone()).map_err(mdns)?;
        self.outdated = false;
        self.registrations += 1;
        Ok(())
    }

    /// Give up the carrier. Its record ends without a goodbye if the name may
    /// belong to another host.
    fn take_carrier(&mut self) -> Option<Carrier> {
        let ours = std::mem::take(&mut self.announced) && !self.contested;
        let carrier = self.carrier.take()?;
        if let (false, Some(info)) = (ours, &self.info) {
            let (Carrier::Shared(daemon) | Carrier::Own(daemon)) = &carrier;
            if let Err(e) = silence(daemon, info) {
                debug!(error = %e, "mDNS: withdrawing the record without a goodbye failed");
            }
        }
        Some(carrier)
    }
}

/// End the record of `info` without a goodbye. A record without an address is
/// neither announced nor withdrawn on the network, so one takes its place first.
fn silence(daemon: &ServiceDaemon, info: &ServiceInfo) -> Result<(), mdns_sd::Error> {
    let (service, fullname) = (info.get_type(), info.get_fullname());
    let instance = fullname
        .strip_suffix(service)
        .and_then(|name| name.strip_suffix('.'))
        .unwrap_or(fullname);
    let blank = ServiceInfo::new(service, instance, info.get_hostname(), "", 0, None)?;
    daemon.register(blank)?;
    daemon.unregister(fullname).map(drop)
}

impl Announcer {
    pub(crate) fn new(fullname: String) -> Self {
        Self {
            fullname,
            state: Mutex::default(),
            reported: Condvar::new(),
        }
    }

    /// Announce `info` through `daemon`, and keep its name from now on.
    pub(crate) fn start(
        self: &Arc<Self>,
        daemon: &ServiceDaemon,
        info: ServiceInfo,
    ) -> Result<(), DiscoveryError> {
        let events = events(daemon.monitor().map_err(mdns)?);
        self.start_with(daemon, info, events, FIRST_PAUSE)
    }

    fn start_with(
        self: &Arc<Self>,
        daemon: &ServiceDaemon,
        info: ServiceInfo,
        events: Events,
        pause: Duration,
    ) -> Result<(), DiscoveryError> {
        let (stop, stopped) = mpsc::channel();
        let mut state = self.state.lock();
        state.carrier = Some(Carrier::Shared(daemon.clone()));
        state.info = Some(info);
        state.register()?;
        let this = Arc::clone(self);
        let watcher = std::thread::Builder::new()
            .name("mdns-announce".into())
            .spawn(move || this.watch(events, &stopped, pause));
        if let Err(e) = watcher {
            state.take_carrier();
            return Err(e.into());
        }
        state.stop = Some(stop);
        Ok(())
    }

    /// Announce `info` instead of the record so far. After an error,
    /// [`Announcer::outdated`] is true until a later attempt succeeds.
    pub(crate) fn update(&self, info: ServiceInfo) -> Result<(), DiscoveryError> {
        let mut state = self.state.lock();
        state.info = Some(info);
        state.register()
    }

    /// Whether the last registration failed.
    pub(crate) fn outdated(&self) -> bool {
        self.state.lock().outdated
    }

    /// Use `daemon` from now on.
    #[cfg(test)]
    pub(crate) fn replace_library(&self, daemon: &ServiceDaemon) {
        self.state.lock().carrier = Some(Carrier::Shared(daemon.clone()));
    }

    /// Whether another host holds this node's name, so that no peer sees it.
    pub(crate) fn contested(&self) -> bool {
        self.state.lock().contested
    }

    pub(crate) fn registrations(&self) -> u64 {
        self.state.lock().registrations
    }

    /// Stop for good. The receiver confirms the end of a library instance that
    /// this had started itself; the caller shuts the shared one down. Either
    /// says goodbye, unless the name may belong to another host.
    pub(crate) fn stop(&self) -> Option<Receiver<DaemonStatus>> {
        let mut state = self.state.lock();
        state.stop = None;
        self.await_report(&mut state);
        match state.take_carrier() {
            Some(Carrier::Own(daemon)) => daemon.shutdown().ok(),
            _ => None,
        }
    }

    /// Peers can see a record before the library reports that it sent it. Such a
    /// record needs a goodbye, so give the report a moment to arrive. `false`
    /// if it did not.
    fn await_report(&self, state: &mut MutexGuard<'_, State>) -> bool {
        let open = |s: &mut State| s.carrier.is_some() && !s.announced && !s.contested;
        let waited = self.reported.wait_while_for(state, open, REPORTED);
        !waited.timed_out()
    }

    fn watch(&self, mut events: Events, stopped: &mpsc::Receiver<()>, first_pause: Duration) {
        let mut pause = first_pause;
        while let Some(kept) = self.until_renamed(&mut events) {
            if kept >= UNDISPUTED {
                pause = first_pause;
            }
            warn!(
                name = %self.fullname,
                retry_in_s = pause.as_secs(),
                "another host on the LAN answers for this node's mDNS name, so no peer can \
                 find this node over mesh.local; is this identity (~/.entangle) also used on \
                 another device?"
            );
            self.withdraw();
            loop {
                if stopped.recv_timeout(pause) != Err(mpsc::RecvTimeoutError::Timeout) {
                    return;
                }
                pause = (pause * 2).min(LONGEST_PAUSE);
                match self.announce_anew() {
                    Ok(Some(new)) => {
                        events = new;
                        break;
                    }
                    Ok(None) => return,
                    Err(e) => warn!(error = %e, "mDNS: announcing this node again failed"),
                }
            }
        }
    }

    /// Wait for a conflict over the instance name, and return how long the
    /// name was announced before. `None` when the library instance ended.
    fn until_renamed(&self, events: &mut Events) -> Option<Duration> {
        let mut since: Option<Instant> = None;
        loop {
            // The time until the name counts as ours again, if that is open.
            let settles = since
                .filter(|_| self.contested())
                .map(|at| SETTLED.saturating_sub(at.elapsed()));
            match events(settles) {
                Next::Event(DaemonEvent::Announce(name, _))
                    if name.eq_ignore_ascii_case(&self.fullname) =>
                {
                    since.get_or_insert_with(Instant::now);
                    self.state.lock().announced = true;
                    self.reported.notify_all();
                }
                Next::Event(DaemonEvent::NameChange(change))
                    if change.original.eq_ignore_ascii_case(&self.fullname) =>
                {
                    return Some(since.map_or(Duration::ZERO, |at| at.elapsed()));
                }
                Next::Event(DaemonEvent::IpAdd(_) | DaemonEvent::IpDel(_)) => {
                    let mut state = self.state.lock();
                    if state.outdated {
                        if let Err(e) = state.register() {
                            debug!(error = %e, "mDNS: announcing the new record failed again");
                        }
                    }
                }
                Next::Event(_) => {}
                Next::Quiet => {
                    self.state.lock().contested = false;
                    info!(name = %self.fullname, "announced under this node's mDNS name again");
                }
                Next::Ended => return None,
            }
        }
    }

    /// Stop announcing the renamed record.
    fn withdraw(&self) {
        let mut state = self.state.lock();
        state.contested = true;
        if let Some(Carrier::Own(daemon)) = state.take_carrier() {
            if let Err(e) = daemon.shutdown() {
                debug!(error = %e, "mDNS: ending the library instance failed");
            }
        }
    }

    /// Register the record on a new library instance, which has no memory of
    /// the conflict. `None` if [`Announcer::stop`] was called.
    fn announce_anew(&self) -> Result<Option<Events>, DiscoveryError> {
        let mut state = self.state.lock();
        if state.stop.is_none() {
            return Ok(None);
        }
        let daemon = ServiceDaemon::new().map_err(mdns)?;
        let monitor = daemon.monitor().map_err(mdns)?;
        state.carrier = Some(Carrier::Own(daemon.clone()));
        if let Err(e) = state.register() {
            state.carrier = None;
            let _ = daemon.shutdown();
            return Err(e);
        }
        Ok(Some(events(monitor)))
    }
}

fn events(monitor: Receiver<DaemonEvent>) -> Events {
    Box::new(move |limit| {
        let event = match limit {
            Some(limit) => monitor.recv_timeout(limit).ok(),
            None => monitor.recv().ok(),
        };
        match event {
            Some(event) => Next::Event(event),
            None if monitor.is_disconnected() => Next::Ended,
            None => Next::Quiet,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdns_sd::{DnsNameChange, RRType};

    fn renamed(original: &str) -> DaemonEvent {
        DaemonEvent::NameChange(DnsNameChange {
            original: original.into(),
            new_name: format!("(2) {original}"),
            rr_type: RRType::SRV,
            intf_name: "lo".into(),
        })
    }

    /// Reports `events`, and then `last`.
    fn reports(events: Vec<DaemonEvent>, last: fn() -> Next) -> Events {
        let mut events = events.into_iter();
        Box::new(move |_| events.next().map_or_else(last, Next::Event))
    }

    /// An announcer whose first library instance reports `first`.
    fn announcer(first: Vec<DaemonEvent>) -> Option<(Arc<Announcer>, ServiceDaemon)> {
        // Sandboxed CI may not allow the mDNS daemon to start.
        let daemon = ServiceDaemon::new().ok()?;
        let service = "_ent-t-name._udp.local.";
        let info = ServiceInfo::new(service, "me", "me-host.local.", "", 7, None).unwrap();
        let announcer = Arc::new(Announcer::new(format!("me.{service}")));
        announcer
            .start_with(
                &daemon,
                info,
                reports(first, || Next::Ended),
                Duration::from_millis(50),
            )
            .unwrap();
        Some((announcer, daemon))
    }

    #[test]
    fn a_lost_name_is_registered_again_on_a_new_library_instance() {
        let name = "ME._ent-t-name._udp.local.";
        let Some((announcer, daemon)) = announcer(vec![renamed("other.local."), renamed(name)])
        else {
            return;
        };
        let deadline = Instant::now() + Duration::from_secs(20);
        while announcer.registrations() < 2 {
            assert!(Instant::now() < deadline, "not registered again");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(matches!(
            announcer.state.lock().carrier,
            Some(Carrier::Own(_))
        ));
        assert!(announcer.stop().is_some(), "its goodbye can be awaited");
        drop(daemon.shutdown());
    }

    #[test]
    fn the_name_of_the_host_may_change() {
        let Some((announcer, daemon)) = announcer(vec![renamed("me-host.local.")]) else {
            return;
        };
        std::thread::sleep(Duration::from_millis(200));
        assert!(!announcer.contested());
        assert_eq!(announcer.registrations(), 1);
        assert!(announcer.stop().is_none());
        drop(daemon.shutdown());
    }

    #[test]
    fn nothing_is_registered_again_after_the_stop() {
        let Some((announcer, daemon)) = announcer(vec![renamed("me._ent-t-name._udp.local.")])
        else {
            return;
        };
        announcer.stop();
        std::thread::sleep(Duration::from_millis(200));
        assert!(announcer.registrations() <= 2);
        assert!(announcer.state.lock().carrier.is_none());
        drop(daemon.shutdown());
    }

    #[test]
    fn a_name_is_ours_again_only_when_no_adapter_was_refused() {
        let name = "me._ent-t-name._udp.local.";
        let announced = || DaemonEvent::Announce(name.into(), "lo".into());
        let announcer = Announcer::new(name.into());
        announcer.state.lock().contested = true;

        let mut refused = reports(vec![announced(), renamed(name)], || Next::Ended);
        assert!(announcer.until_renamed(&mut refused).is_some());
        assert!(announcer.contested(), "one adapter announced it before");

        let mut quiet = Some(Next::Quiet);
        let mut kept: Events = {
            let mut first = Some(announced());
            Box::new(move |limit| match first.take() {
                Some(event) => Next::Event(event),
                None => {
                    let next = quiet.take().unwrap_or(Next::Ended);
                    let waits = matches!(next, Next::Quiet);
                    assert_eq!(limit.is_some(), waits, "a limit only while it is open");
                    next
                }
            })
        };
        assert!(announcer.until_renamed(&mut kept).is_none());
        assert!(!announcer.contested());
    }

    /// Without the report the record would end without a goodbye.
    #[test]
    fn a_stop_waits_for_the_report_of_a_record_that_was_just_sent() {
        let Some((announcer, daemon)) = announcer(vec![]) else {
            return;
        };
        let mut state = announcer.state.lock();
        let late = Arc::clone(&announcer);
        let report = std::thread::spawn(move || {
            let sent = DaemonEvent::Announce("me._ent-t-name._udp.local.".into(), "lo".into());
            late.until_renamed(&mut reports(vec![sent], || Next::Ended));
        });
        assert!(announcer.await_report(&mut state));
        assert!(state.announced);
        drop(state);
        report.join().unwrap();

        // Nothing to wait for: another host may hold the name.
        let mut state = announcer.state.lock();
        (state.announced, state.contested) = (false, true);
        assert!(announcer.await_report(&mut state));
        drop(state);
        announcer.stop();
        drop(daemon.shutdown());
    }

    #[test]
    fn a_change_of_the_addresses_repeats_a_failed_registration() {
        let Some((announcer, daemon)) = announcer(vec![]) else {
            return;
        };
        let changed = || DaemonEvent::IpAdd("192.0.2.7".parse().unwrap());
        let registered = |events| {
            assert!(announcer
                .until_renamed(&mut reports(events, || Next::Ended))
                .is_none());
            announcer.registrations()
        };
        assert_eq!(registered(vec![changed()]), 1, "nothing to repeat");
        announcer.state.lock().outdated = true;
        assert_eq!(registered(vec![changed(), changed()]), 2);
        assert!(!announcer.outdated());
        announcer.stop();
        drop(daemon.shutdown());
    }

    /// Wait until `done`, at most 30 s.
    fn wait(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !done() {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn a_host_that_holds_the_name_is_not_disturbed() {
        use mdns_sd::ServiceEvent;
        let service = "_ent-t-held._udp.local.";
        let name = format!("me.{service}");
        let record = |port| {
            ServiceInfo::new(service, "me", "me-host.local.", "", port, None)
                .unwrap()
                .enable_addr_auto()
        };
        // Sandboxed CI may not allow the mDNS daemon to start.
        let (Ok(holder), Ok(observer), Ok(shared)) = (
            ServiceDaemon::new(),
            ServiceDaemon::new(),
            ServiceDaemon::new(),
        ) else {
            return;
        };
        let seen = observer.browse(service).unwrap();
        holder.register(record(7)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match seen.recv_deadline(deadline) {
                Ok(ServiceEvent::ServiceResolved(info)) if info.get_fullname() == name => break,
                Ok(_) => {}
                Err(_) => {
                    eprintln!("no multicast on this host; nothing is tested");
                    return;
                }
            }
        }

        let announcer = Arc::new(Announcer::new(name.clone()));
        let monitor = events(shared.monitor().unwrap());
        announcer
            .start_with(&shared, record(8), monitor, Duration::from_millis(100))
            .unwrap();
        wait("no conflict", || announcer.contested());
        // The shared library instance and two of its own gave the record up.
        wait("no retries", || {
            assert!(announcer.contested(), "the other host still has the name");
            announcer.registrations() >= 4
        });
        // The stop comes before the library asked for the name.
        let ended = announcer.stop().expect("an instance of its own");
        ended.recv_timeout(Duration::from_secs(10)).unwrap();
        let ended = shared.shutdown().unwrap();
        ended.recv_timeout(Duration::from_secs(10)).unwrap();

        // The observer drops a record one second after its goodbye.
        let until = Instant::now() + Duration::from_secs(2);
        while let Ok(event) = seen.recv_deadline(until) {
            if let ServiceEvent::ServiceRemoved(_, gone) = event {
                assert_ne!(gone, name, "the record of the other host was withdrawn");
            }
        }

        // The name is free after the holder's goodbye, and is given back with one.
        let Ok(shared) = ServiceDaemon::new() else {
            return;
        };
        let announcer = Arc::new(Announcer::new(name.clone()));
        announcer.state.lock().contested = true;
        let ended = holder.shutdown().unwrap();
        ended.recv_timeout(Duration::from_secs(10)).unwrap();
        let monitor = events(shared.monitor().unwrap());
        announcer
            .start_with(&shared, record(8), monitor, Duration::from_millis(100))
            .unwrap();
        wait("the name was not taken back", || !announcer.contested());
        while seen.try_recv().is_ok() {}
        drop(announcer.stop());
        drop(shared.shutdown());
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match seen.recv_deadline(deadline).expect("a goodbye") {
                ServiceEvent::ServiceRemoved(_, gone) if gone == name => break,
                _ => {}
            }
        }
        drop(observer.shutdown());
    }
}
