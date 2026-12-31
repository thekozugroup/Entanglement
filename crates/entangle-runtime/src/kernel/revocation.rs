//! Revoked publisher keys in a running kernel.
//!
//! The file of revoked keys is read for every load ([`KeyringSource::load`]),
//! so a new revocation refuses loads without any help. What is already loaded
//! or running stops when [`Kernel::apply_revocations`] is called.
//!
//! [`KeyringSource::load`]: crate::KeyringSource::load

use super::{blocking, deadline_in, Kernel};
use crate::errors::RuntimeError;
use entangle_signing::{KeyringError, RevokedKey};
use entangle_types::plugin_id::PluginId;
use parking_lot::RwLock;
use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

/// How long the calls of a revoked publisher may go on before they are
/// stopped ([`KernelConfig::revocation_grace`](super::KernelConfig)).
pub const DEFAULT_REVOCATION_GRACE: Duration = Duration::from_secs(10);

type Fingerprint = [u8; 16];

/// What [`Kernel::apply_revocations`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedRevocations {
    /// Every key that is revoked now, not only the new ones.
    pub revoked: BTreeSet<[u8; 16]>,
    /// The plugins that were loaded and are not any more, sorted.
    pub unloaded: Vec<PluginId>,
    /// Versions of revoked publishers that an unload, a hot reload or an
    /// earlier revocation had taken out before and that still have running
    /// calls, sorted.
    pub draining: Vec<PluginId>,
    /// How long calls that still run on all of these may go on, at most.
    pub grace: Duration,
}

/// The revoked keys this kernel enforces.
///
/// Lock order: `applying`, the kernel's `plugins`, `revoked`, the kernel's
/// `draining`, `cancelled`.
pub(super) struct RevocationState {
    revoked: RwLock<BTreeSet<Fingerprint>>,
    /// The keys whose grace time is over: a call on a plugin of one of them
    /// ends. By publisher and not by plugin, so that it reaches versions that
    /// a hot reload or an unload took out of the map before. Always a subset
    /// of `revoked`.
    cancelled: watch::Sender<BTreeSet<Fingerprint>>,
    /// Held from the read of the file until its content is in force, so that
    /// an older read never replaces a newer one.
    applying: tokio::sync::Mutex<()>,
}

impl RevocationState {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            revoked: RwLock::default(),
            cancelled: watch::Sender::new(BTreeSet::new()),
            applying: tokio::sync::Mutex::new(()),
        })
    }

    /// The error for `plugin` if its publisher is revoked.
    pub(super) fn check(&self, plugin: &PluginId) -> Result<(), RevokedKey> {
        match publisher_of(plugin) {
            Some(key) if self.revoked.read().contains(&key) => Err(RevokedKey::new(&key)),
            _ => Ok(()),
        }
    }

    /// Run `call`, a part of a call on `plugin` or its `migrate` hook, until
    /// the grace time of its publisher is over: then it is dropped. A call
    /// that starts after that moment does not run at all.
    pub(super) async fn run<T>(
        &self,
        plugin: &PluginId,
        call: impl Future<Output = T>,
    ) -> Result<T, RevokedKey> {
        let cancelled = async {
            let Some(key) = publisher_of(plugin) else {
                return std::future::pending().await;
            };
            // The sender lives in `self`, so the wait cannot fail.
            let _ = self
                .cancelled
                .subscribe()
                .wait_for(|keys| keys.contains(&key))
                .await;
            RevokedKey::new(&key)
        };
        tokio::select! {
            biased;
            revoked = cancelled => Err(revoked),
            result = call => Ok(result),
        }
    }

    /// The grace time of `keys` is over. A key lifted since then is left
    /// alone: the read lock keeps a lift from coming between the look and the
    /// signal, which would stop every later call of that publisher.
    fn cancel(&self, keys: &BTreeSet<Fingerprint>) {
        let revoked = self.revoked.read();
        self.cancelled
            .send_modify(|cancelled| cancelled.extend(keys.intersection(&revoked)));
    }
}

/// The fingerprint in `plugin`'s id; `None` cannot happen for an id that was
/// parsed.
fn publisher_of(plugin: &PluginId) -> Option<Fingerprint> {
    let mut key = Fingerprint::default();
    hex::decode_to_slice(&plugin.publisher, &mut key).ok()?;
    Some(key)
}

impl Kernel {
    /// Read the set of revoked publisher keys again and enforce it.
    ///
    /// Every loaded plugin of a revoked key is taken out of the kernel in the
    /// same step that puts the set in force: when this returns, no new call or
    /// stream starts on one of them, and no load of one that was under way
    /// completes. Calls and streams still running, also those on a version
    /// that a hot reload or an unload removed before, may go on for
    /// [`KernelConfig::revocation_grace`](super::KernelConfig); then they are
    /// stopped and fail with [`RuntimeError::PublisherRevoked`]. This does not
    /// wait for them. What cannot be interrupted is described at
    /// [`DrainReport`](crate::DrainReport).
    ///
    /// A key that is not in the set any more can be loaded again. If the set
    /// cannot be read nothing changes: the one in force stays.
    pub async fn apply_revocations(&self) -> Result<AppliedRevocations, RuntimeError> {
        let _applying = self.revocation.applying.lock().await;
        let source = self.keyring.clone();
        let read = blocking(move || Ok(source.revocations().map_err(KeyringError::from)?)).await?;

        // No await from here on: a caller that goes away changes nothing.
        let grace = self.config.revocation_grace;
        let deadline = deadline_in(grace);
        // Not under the plugin locks or `reload_gate`: a slow compilation or
        // `migrate` hook must not hold up a revocation. A load in progress
        // meets the new set when it is about to enter `plugins`.
        let (leaving, draining, before) = {
            let mut plugins = self.plugins.write();
            let mut revoked = self.revocation.revoked.write();
            let mut affected: Vec<PluginId> = plugins
                .keys()
                .filter(|id| publisher_of(id).is_some_and(|key| read.revoked.contains(&key)))
                .cloned()
                .collect();
            affected.sort_by_key(ToString::to_string);
            // Before `take_out`, which adds the affected ones.
            let mut draining: Vec<PluginId> = self
                .draining
                .lock()
                .iter()
                .filter(|(id, version)| {
                    !version.inflight.is_idle()
                        && publisher_of(id).is_some_and(|key| read.revoked.contains(&key))
                })
                .map(|(id, _)| id.clone())
                .collect();
            draining.sort_by_key(ToString::to_string);
            let leaving: Vec<_> = affected
                .iter()
                .filter_map(|id| self.take_out(&mut plugins, id))
                .collect();
            self.revocation
                .cancelled
                .send_modify(|keys| keys.retain(|key| read.revoked.contains(key)));
            (
                leaving,
                draining,
                std::mem::replace(&mut *revoked, read.revoked.clone()),
            )
        };

        let unloaded: Vec<PluginId> = leaving.iter().map(|l| l.id.clone()).collect();
        for plugin in &unloaded {
            tracing::warn!(
                target: "entangle::telemetry",
                code = "ENTANGLE-W0950",
                %plugin,
                publisher = %plugin.publisher,
                grace_ms = grace.as_millis() as u64,
                "ENTANGLE-W0950: plugin unloaded: its publisher key is revoked"
            );
        }
        for plugin in &draining {
            tracing::warn!(
                %plugin,
                publisher = %plugin.publisher,
                grace_ms = grace.as_millis() as u64,
                "calls still running on an unloaded or replaced plugin of a revoked publisher are \
                 stopped when the grace time is over"
            );
        }
        for leaving in leaving {
            tokio::spawn(leaving.finish(self, deadline));
        }
        if before != read.revoked {
            let hex = |keys: Vec<&Fingerprint>| keys.iter().map(hex::encode).collect::<Vec<_>>();
            tracing::info!(
                target: "entangle::telemetry",
                code = "ENTANGLE-I0951",
                revoked = ?hex(read.revoked.difference(&before).collect()),
                lifted = ?hex(before.difference(&read.revoked).collect()),
                unloaded = unloaded.len(),
                draining = draining.len(),
                "ENTANGLE-I0951: the set of revoked publisher keys changed"
            );
            for key in before.iter().filter(|key| read.lost(key)) {
                tracing::warn!(
                    publisher = %hex::encode(key),
                    "a revocation is gone from the file without a lift; the key is no longer revoked"
                );
            }
        }
        if !read.revoked.is_subset(&self.revocation.cancelled.borrow()) {
            let state = Arc::clone(&self.revocation);
            let keys = read.revoked.clone();
            tokio::spawn(async move {
                tokio::time::sleep_until(deadline).await;
                state.cancel(&keys);
            });
        }
        Ok(AppliedRevocations {
            revoked: read.revoked,
            unloaded,
            draining,
            grace,
        })
    }

    /// The error for `plugin` if its publisher is revoked: for work on it that
    /// does not go through this kernel, such as a task sent to another node.
    pub fn check_publisher(&self, plugin: &PluginId) -> Result<(), RevokedKey> {
        self.revocation.check(plugin)
    }

    /// Why a call on `plugin` was stopped: its unload, or the revocation that
    /// caused the unload.
    pub(super) fn stopped(&self, plugin: &PluginId) -> RuntimeError {
        match self.revocation.check(plugin) {
            Err(revoked) => revoked.into(),
            Ok(()) => RuntimeError::Stopped(plugin.clone()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{KernelConfig, LifecyclePhase};
    use entangle_signing::{sign_artifact, IdentityKeyPair, Keyring, RevocationSet, TrustEntry};

    const HELLO: &[u8] = include_bytes!("../../../entangle-host/tests/fixtures/hello-pong.wasm");

    fn revoked(keys: &[Fingerprint]) -> BTreeSet<Fingerprint> {
        keys.iter().copied().collect()
    }

    /// The end of the grace time stops only what is still revoked: a key
    /// lifted at that very moment must not stay cancelled.
    #[tokio::test]
    async fn a_lifted_key_is_not_cancelled_by_an_earlier_revocation() {
        let state = RevocationState::new();
        let id = |c: &str| -> PluginId { format!("{}/p@0.1.0", c.repeat(32)).parse().unwrap() };
        let (lifted, still) = (id("1"), id("2"));
        *state.revoked.write() = revoked(&[[0x22; 16]]);
        state.cancel(&revoked(&[[0x11; 16], [0x22; 16]]));
        assert_eq!(state.run(&lifted, async { 1 }).await.unwrap(), 1);
        // The signal is looked at before the call, which never starts.
        let ran = state.run(&still, async { unreachable!("started") }).await;
        assert!(ran.is_err());
        assert!(state.check(&lifted).is_ok() && state.check(&still).is_err());
    }

    /// A load that verified its package before the revocation and enters the
    /// kernel after it is refused, and nothing of it stays registered. The
    /// apply does not wait for that load.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_load_that_a_revocation_overtakes_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let kp = IdentityKeyPair::generate();
        let id = format!("{}/hello@0.1.0", kp.fingerprint_hex());
        let manifest =
            format!("[plugin]\nid = \"{id}\"\nversion = \"0.1.0\"\ntier = 1\nruntime = \"wasm\"\n");
        std::fs::write(dir.path().join("entangle.toml"), &manifest).unwrap();
        std::fs::write(dir.path().join("plugin.wasm"), HELLO).unwrap();
        std::fs::write(
            dir.path().join("plugin.wasm.sig"),
            toml::to_string(&sign_artifact(HELLO, manifest.as_bytes(), &kp)).unwrap(),
        )
        .unwrap();
        let mut keyring = Keyring::new();
        keyring.add(TrustEntry {
            fingerprint: kp.fingerprint(),
            public_key: *kp.public().as_bytes(),
            publisher_name: "p".into(),
            added_at: 0,
            note: String::new(),
        });
        let keyring = Arc::new(RwLock::new(keyring));
        let kernel = Arc::new(Kernel::new(KernelConfig::default(), Arc::clone(&keyring)).unwrap());

        // A load takes the gate just before it enters the map: held, the load
        // stops with its package verified and registered.
        let gate = kernel.reload_gate.write().await;
        let mut events = kernel.bus().subscribe();
        let (k, path) = (Arc::clone(&kernel), dir.path().to_owned());
        let load = tokio::spawn(async move { k.load_plugin_from_dir(&path).await });
        while events.recv().await.unwrap().payload.phase != LifecyclePhase::Registered {}

        let mut set = RevocationSet::new();
        set.revoke(kp.fingerprint(), "", 0, &IdentityKeyPair::generate())
            .unwrap();
        keyring.write().apply_revocations(&set);
        let limit = Duration::from_secs(60);
        let applied = tokio::time::timeout(limit, kernel.apply_revocations())
            .await
            .expect("the apply waits for no load")
            .unwrap();
        assert_eq!(applied.revoked, revoked(&[kp.fingerprint()]));
        assert!(applied.unloaded.is_empty(), "not loaded yet");
        assert!(!load.is_finished());
        drop(gate);

        let err = load.await.unwrap().unwrap_err();
        assert!(matches!(err, RuntimeError::PublisherRevoked(_)), "{err}");
        assert!(kernel.list_plugins().is_empty());
        assert!(kernel.broker().registered_tiers().is_empty());
        // Applied again from the same source, the set stays in force.
        let applied = kernel.apply_revocations().await.unwrap();
        assert_eq!(applied.revoked, revoked(&[kp.fingerprint()]));
    }
}
