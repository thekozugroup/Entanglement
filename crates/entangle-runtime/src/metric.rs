//! [`MetricRegistry`] — the submitter's set of verified metric components.
//!
//! `IntegrityPolicy::SemanticEquivalent` compares replica outputs with a
//! signed Wasm component implementing `entangle:integrity/metric@0.1.0`
//! (spec §7.5). The registry is where such components enter a node:
//!
//! 1. **Load** — [`MetricRegistry::load_from_dir`] reads a signed package
//!    (`entangle.toml` + `plugin.wasm` + `plugin.wasm.sig`, the same layout as
//!    any plugin), verifies the signature against the node's keyring, binds the
//!    signer to the manifest's publisher, refuses anything that asks for more
//!    than tier 2 or any capability, and compiles it. The result is a
//!    [`MetricRef`] pinning plugin id, publisher key and artifact BLAKE3.
//! 2. **Check** — [`MetricRegistry::check_trusted`] is the §7.5 Rule 2 gate:
//!    a reference whose publisher key is not on *this node's* keyring is
//!    refused with [`IntegrityError::MetricNotInKeyring`] (ATC-INT-2).
//! 3. **Compare** — [`MetricRegistry::compare`] re-checks trust (a key can be
//!    removed after load), instantiates the component once, and enforces the
//!    metric contract on the result.
//!
//! Only the submitter ever holds one of these with metrics in it: workers run
//! the task, never the metric (§7.5 Rule 3, verifier-locality).

use crate::integrity::IntegrityError;
use crate::kernel::DisabledPlugins;
use crate::loader::{read_cosign_bundle, read_signature, PluginPackage};
use crate::trust::KeyringSource;
use entangle_host::metric::DEFAULT_METRIC_TIMEOUT_MS;
use entangle_host::state::ResourceLimits;
use entangle_host::{HostEngine, LoadedMetric};
use entangle_manifest::validate::validate;
use entangle_manifest::Runtime;
use entangle_signing::{
    verify_artifact, verify_publisher_binding, Keyring, SignatureBundle, VerificationError,
};
use entangle_types::plugin_id::PluginId;
use entangle_types::task::MetricRef;
use entangle_types::tier::Tier;
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

/// Default memory ceiling for one metric instantiation (256 MiB).
///
/// Two replica outputs are copied into guest memory, each at most the task's
/// `max_output_bytes` (16 MiB by default). What the metric allocates on top
/// depends on the metric: a tokenising metric fed a hostile 16 MiB output can
/// need more than this ceiling. Hitting it fails that one comparison
/// ([`IntegrityError::MetricFailed`]), which the scheduler's acceptance
/// pipeline treats as "incomparable" for that pair rather than as a verdict
/// on the whole task.
pub const DEFAULT_METRIC_MEMORY_BYTES: usize = 256 * 1024 * 1024;

/// A verified, compiled metric component.
#[derive(Clone, Debug)]
pub struct MetricEntry {
    /// What the component is, pinned.
    pub reference: MetricRef,
    /// The compiled component.
    pub metric: LoadedMetric,
}

/// The node's verified metric components, keyed by their full reference: the
/// same component signed by another publisher, or packaged under another
/// version, is a metric of its own.
///
/// Cheap to share behind an `Arc`; all methods take `&self`.
pub struct MetricRegistry {
    keyring: KeyringSource,
    owner: String,
    /// Created on first load so a node that never verifies a
    /// `SemanticEquivalent` task never pays for a second engine.
    engine: Mutex<Option<HostEngine>>,
    metrics: RwLock<HashMap<MetricRef, MetricEntry>>,
    timeout_ms: u64,
    limits: ResourceLimits,
    /// `[plugins] disabled`: metric packages with a listed id are refused
    /// at load, like any plugin.
    disabled: DisabledPlugins,
    /// `[trust] require_cosign`: applies to metric packages too.
    cosign: Option<entangle_signing::CosignPolicy>,
}

impl std::fmt::Debug for MetricRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetricRegistry")
            .field("owner", &self.owner)
            .field("metrics", &self.metrics.read().len())
            .field("timeout_ms", &self.timeout_ms)
            .finish_non_exhaustive()
    }
}

impl MetricRegistry {
    /// An empty registry that trusts exactly the keys in `keyring`. A
    /// [`KeyringSource::file`] is read again for every load and comparison.
    ///
    /// `owner` labels this node in the metric trace events (the scheduler
    /// passes its peer id).
    pub fn new(keyring: impl Into<KeyringSource>, owner: impl Into<String>) -> Self {
        Self {
            keyring: keyring.into(),
            owner: owner.into(),
            engine: Mutex::new(None),
            metrics: RwLock::new(HashMap::new()),
            timeout_ms: DEFAULT_METRIC_TIMEOUT_MS,
            limits: ResourceLimits {
                memory_bytes: DEFAULT_METRIC_MEMORY_BYTES,
                ..ResourceLimits::default()
            },
            disabled: DisabledPlugins::default(),
            cosign: None,
        }
    }

    /// Refuse metric packages whose plugin id is in `disabled` (normally
    /// [`crate::Kernel::disabled_plugins`], so the node's `[plugins]
    /// disabled` list applies to metrics as to every other plugin). Metrics
    /// already loaded stay loaded, as plugins do in the kernel.
    #[must_use]
    pub fn with_disabled_plugins(mut self, disabled: DisabledPlugins) -> Self {
        self.disabled = disabled;
        self
    }

    /// Refuse metric packages without a cosign signature that `policy`
    /// accepts (normally [`crate::Kernel::cosign_policy`]).
    #[must_use]
    pub fn with_cosign_policy(mut self, policy: Option<entangle_signing::CosignPolicy>) -> Self {
        self.cosign = policy;
        self
    }

    /// Override the per-comparison wall-clock budget and memory ceiling.
    #[must_use]
    pub fn with_limits(mut self, timeout_ms: u64, limits: ResourceLimits) -> Self {
        self.timeout_ms = timeout_ms;
        self.limits = limits;
        self
    }

    /// The owner label carried in trace events.
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Load and verify a signed metric package from `dir`.
    ///
    /// Idempotent: loading the same package again returns the same reference
    /// and does not compile it again.
    /// Reads files and compiles, and runs the `cosign` program under a cosign
    /// policy: async callers use `spawn_blocking`.
    pub fn load_from_dir(&self, dir: &Path) -> Result<MetricRef, IntegrityError> {
        self.load_from_dir_if(dir, &|| ())
    }

    /// [`MetricRegistry::load_from_dir`] that calls `refresh` before each look at
    /// the disabled plugins ([`crate::Kernel::set_disabled_plugins`]): before
    /// the checks, after the cosign check and before the metric is registered.
    pub fn load_from_dir_if(
        &self,
        dir: &Path,
        refresh: &dyn Fn(),
    ) -> Result<MetricRef, IntegrityError> {
        let label = dir.display().to_string();
        let load_err = |reason: String| IntegrityError::MetricLoad {
            source_path: label.clone(),
            reason,
        };
        let pkg = PluginPackage::from_directory(dir).map_err(|e| load_err(e.to_string()))?;
        let (signature_file, bundle) =
            read_signature(&pkg.signature_path).map_err(|e| load_err(e.to_string()))?;
        let cosign = match &self.cosign {
            Some(_) => read_cosign_bundle(&pkg.cosign_path).map_err(|e| load_err(e.to_string()))?,
            None => None,
        };
        self.load_verified(
            &label,
            &pkg.bytes,
            &pkg.manifest_bytes,
            &bundle,
            Some((&signature_file, cosign.as_deref())),
            refresh,
        )
    }

    /// Load and verify a metric package from memory.
    ///
    /// `label` names the source in errors. The checks, in order: manifest
    /// parses and validates; the plugin id is not disabled
    /// ([`MetricRegistry::with_disabled_plugins`]); the plugin is `runtime = "wasm"`, declares at most
    /// tier 2 and no capabilities (a metric gets none); the signature verifies
    /// against this node's keyring (an unknown signer is
    /// [`IntegrityError::MetricNotInKeyring`], a revoked one
    /// [`IntegrityError::MetricPublisherRevoked`]); the signer is the publisher the
    /// manifest names, also in its optional `[signature]` section; the bytes
    /// compile as an `entangle:integrity/metric` component.
    ///
    /// A parsed `bundle` cannot carry a cosign signature, so under
    /// [`MetricRegistry::with_cosign_policy`] this refuses every package; use
    /// [`MetricRegistry::load_from_dir`].
    pub fn load_package(
        &self,
        label: &str,
        wasm: &[u8],
        manifest: &[u8],
        bundle: &SignatureBundle,
    ) -> Result<MetricRef, IntegrityError> {
        self.load_verified(label, wasm, manifest, bundle, None, &|| ())
    }

    /// `signature_file`: the bytes `bundle` was parsed from, and the package's
    /// cosign bundle.
    fn load_verified(
        &self,
        label: &str,
        wasm: &[u8],
        manifest: &[u8],
        bundle: &SignatureBundle,
        signature_file: Option<(&[u8], Option<&[u8]>)>,
        refresh: &dyn Fn(),
    ) -> Result<MetricRef, IntegrityError> {
        let load_err = |reason: String| IntegrityError::MetricLoad {
            source_path: label.to_owned(),
            reason,
        };

        // Manifest: parsed from the same bytes the signature covers.
        let text =
            std::str::from_utf8(manifest).map_err(|_| load_err("manifest is not UTF-8".into()))?;
        let raw: entangle_manifest::schema::Manifest =
            toml::from_str(text).map_err(|e| load_err(format!("manifest: {e}")))?;
        let manifest_v = validate(raw).map_err(|e| load_err(format!("manifest: {e}")))?;
        let plugin_id = manifest_v.plugin_id.clone();
        let check_enabled = || {
            refresh();
            if self.disabled.contains(&plugin_id) {
                let disabled = crate::RuntimeError::PluginDisabled(plugin_id.clone());
                return Err(load_err(disabled.to_string()));
            }
            Ok(())
        };
        check_enabled()?;
        if manifest_v.runtime != Runtime::Wasm {
            return Err(load_err(format!(
                "{plugin_id} is not a wasm component; metrics run in the wasm sandbox"
            )));
        }
        entangle_manifest::limits::parse(text, manifest_v.runtime)
            .map_err(|e| load_err(format!("manifest: {e}")))?;
        if manifest_v.effective_tier > Tier::Sandboxed || !manifest_v.capabilities.is_empty() {
            return Err(load_err(format!(
                "{plugin_id} declares tier {} with {} capabilities; a metric runs at tier 2 \
                 with no filesystem, no network and no capabilities",
                manifest_v.effective_tier as u8,
                manifest_v.capabilities.len()
            )));
        }

        // Signature against *this node's* keyring.
        let entry = {
            let kr = self.trusted_keys()?;
            match verify_artifact(wasm, manifest, bundle, &kr) {
                Ok(entry) => entry.clone(),
                Err(VerificationError::Revoked(key)) => return Err(key.into()),
                Err(VerificationError::UnknownPublisher) => {
                    return Err(IntegrityError::MetricNotInKeyring {
                        metric: plugin_id.to_string(),
                        fingerprint: hex::encode(bundle.publisher_fingerprint),
                    })
                }
                Err(e) => return Err(load_err(e.to_string())),
            }
        };
        let declared = manifest_v.raw.signature.as_ref();
        verify_publisher_binding(
            &plugin_id.publisher,
            declared.map(|s| (s.publisher.as_str(), s.algorithm.as_str())),
            &entry,
            bundle,
        )
        .map_err(|e| load_err(e.to_string()))?;
        if let Some(policy) = &self.cosign {
            let (signed, cosign) = signature_file.unwrap_or((b"", None));
            policy
                .verify(signed, cosign)
                .map_err(|e| load_err(e.to_string()))?;
            // That can have taken a minute.
            check_enabled()?;
        }

        let reference = MetricRef {
            plugin: plugin_id.clone(),
            publisher_key: entry.public_key,
            artifact_blake3: *blake3::hash(wasm).as_bytes(),
        };
        if self.contains(&reference) {
            return Ok(reference);
        }

        let engine = self.engine()?;
        let metric = LoadedMetric::from_bytes(
            &engine,
            wasm,
            plugin_id.clone(),
            reference.artifact_blake3,
            self.owner.clone(),
        )
        .map_err(|e| load_err(format!("not an entangle:integrity/metric component: {e}")))?;
        check_enabled()?;

        self.metrics
            .write()
            .entry(reference.clone())
            .or_insert(MetricEntry {
                reference: reference.clone(),
                metric,
            });
        Ok(reference)
    }

    /// §7.5 Rule 2: is `metric`'s publisher key on this node's keyring?
    ///
    /// Checks that the reference is self-consistent (its key hashes to the
    /// plugin id's publisher) and that the keyring holds an entry with that
    /// fingerprint **and that exact key**.
    pub fn check_trusted(&self, metric: &MetricRef) -> Result<(), IntegrityError> {
        if !metric.is_self_consistent() {
            return Err(IntegrityError::MetricRefInconsistent {
                metric: metric.plugin.to_string(),
            });
        }
        let fp = metric.publisher_fingerprint();
        let keyring = self.trusted_keys()?;
        if keyring.is_revoked(&fp) {
            return Err(entangle_signing::RevokedKey::new(&fp).into());
        }
        match keyring.lookup(&fp) {
            Some(entry) if entry.public_key == metric.publisher_key => Ok(()),
            _ => Err(IntegrityError::MetricNotInKeyring {
                metric: metric.plugin.to_string(),
                fingerprint: hex::encode(fp),
            }),
        }
    }

    /// Whether a verified component with `metric`'s exact BLAKE3 (and plugin
    /// id and key) is loaded.
    pub fn contains(&self, metric: &MetricRef) -> bool {
        self.metrics.read().contains_key(metric)
    }

    /// The loaded reference whose plugin id is `id`, if exactly one is loaded.
    ///
    /// Two loaded artifacts under one id (a rebuild) make the lookup
    /// ambiguous, so it returns `None` rather than guessing.
    pub fn find_by_plugin(&self, id: &PluginId) -> Option<MetricRef> {
        let metrics = self.metrics.read();
        let mut hits = metrics.values().filter(|e| e.reference.plugin == *id);
        let first = hits.next()?;
        if hits.next().is_some() {
            return None;
        }
        Some(first.reference.clone())
    }

    /// Every loaded reference, sorted by plugin id then artifact.
    pub fn list(&self) -> Vec<MetricRef> {
        let mut v: Vec<MetricRef> = self
            .metrics
            .read()
            .values()
            .map(|e| e.reference.clone())
            .collect();
        v.sort_by(|a, b| {
            (a.plugin.to_string(), a.artifact_blake3)
                .cmp(&(b.plugin.to_string(), b.artifact_blake3))
        });
        v
    }

    /// Run `metric.compare(a, b)` once — one component instantiation.
    ///
    /// Re-checks keyring trust first, so a publisher key removed or revoked
    /// after the metric was loaded stops the metric from being used. A result that is
    /// `NaN` or negative is [`IntegrityError::MetricContractViolation`];
    /// `+inf` is a valid "incomparable".
    pub async fn compare(
        &self,
        metric: &MetricRef,
        a: &[u8],
        b: &[u8],
    ) -> Result<f64, IntegrityError> {
        self.check_trusted(metric)?;
        let loaded = self
            .metrics
            .read()
            .get(metric)
            .map(|e| e.metric.clone())
            .ok_or_else(|| IntegrityError::MetricUnavailable {
                metric: metric.plugin.to_string(),
                artifact: metric.artifact_hex(),
            })?;
        let engine = self.engine()?;
        let distance = loaded
            .compare(&engine, a, b, self.timeout_ms, self.limits)
            .await
            .map_err(|e| IntegrityError::MetricFailed {
                metric: metric.plugin.to_string(),
                reason: e.to_string(),
            })?;
        if distance.is_nan() || distance < 0.0 {
            return Err(IntegrityError::MetricContractViolation {
                metric: metric.plugin.to_string(),
                distance,
            });
        }
        Ok(distance)
    }

    /// How many times `metric` has been instantiated on this node (0 if it is
    /// not loaded).
    pub fn instantiations(&self, metric: &MetricRef) -> u64 {
        self.metrics
            .read()
            .get(metric)
            .map_or(0, |e| e.metric.instantiations())
    }

    /// Instantiations across every loaded metric on this node.
    pub fn total_instantiations(&self) -> u64 {
        self.metrics
            .read()
            .values()
            .map(|e| e.metric.instantiations())
            .sum()
    }

    fn trusted_keys(&self) -> Result<Keyring, IntegrityError> {
        self.keyring
            .load()
            .map_err(|e| IntegrityError::KeyringUnusable(Arc::new(e)))
    }

    fn engine(&self) -> Result<HostEngine, IntegrityError> {
        let mut slot = self.engine.lock();
        if let Some(engine) = slot.as_ref() {
            return Ok(engine.clone());
        }
        let engine = HostEngine::new().map_err(|e| IntegrityError::MetricLoad {
            source_path: "<engine>".into(),
            reason: format!("creating the metric engine: {e}"),
        })?;
        *slot = Some(engine.clone());
        Ok(engine)
    }
}
