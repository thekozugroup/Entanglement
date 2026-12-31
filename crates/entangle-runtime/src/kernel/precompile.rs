//! Compiling an installed package into the AOT cache before it is loaded
//! (spec §9.5 "plugin pre-compilation on idle").

use super::{parse_manifest, verify_package, Kernel};
use crate::{errors::RuntimeError, loader::PluginPackage};
use entangle_aot::{AotCache, Attempt};
use entangle_host::precompile as compiler;
use entangle_manifest::Runtime;
use entangle_signing::package_io::{read_package_file, MAX_MANIFEST_BYTES};
use entangle_signing::Keyring;
use std::path::Path;
use std::sync::Arc;

/// What became of a package that was to be precompiled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Precompiled {
    /// Compiled and stored in the cache.
    Compiled,
    /// The cache already held it.
    Cached,
    /// Not compiled, for a reason that lies in the package or the cache.
    Skipped(&'static str),
    /// Not compiled, for a reason that can pass while the package stays as it
    /// is: the policy, or that it is loaded.
    NotNow(&'static str),
    /// Not compiled: the process ended during an earlier attempt.
    Unfinished,
}

/// What [`Kernel::plan_precompile`] found.
pub enum PrecompilePlan {
    /// There is nothing to compile.
    Done(Precompiled),
    /// The package passed every check and can be compiled.
    Compile(PrecompileJob),
}

/// A package that passed the checks and is not in the cache.
pub struct PrecompileJob {
    cache: Arc<AotCache>,
    key: String,
    bytes: Vec<u8>,
}

impl PrecompileJob {
    /// Mark the compilation as in progress until the returned value is
    /// dropped. If the process ends before that, later plans for the same
    /// component are [`Precompiled::Unfinished`].
    pub fn begin(&self) -> std::io::Result<Attempt> {
        self.cache.begin_attempt(&self.key)
    }

    /// Compile on this thread and store the result.
    pub fn run(self) -> Result<Precompiled, RuntimeError> {
        let artifact = compiler::compile(&self.bytes)?;
        Ok(if self.cache.store_unused(&self.key, &artifact)? {
            Precompiled::Compiled
        } else {
            NO_ROOM
        })
    }
}

const NO_ROOM: Precompiled = Precompiled::Skipped("the AOT cache has no room for it");

impl Kernel {
    /// Check whether the wasm package in `dir` should be compiled into the AOT
    /// cache ahead of its first load. Nothing is compiled, registered, granted
    /// or instantiated, and a cached entry keeps its last use.
    ///
    /// The package passes the checks a load makes before it compiles:
    /// `[plugins] disabled`, the tier ceiling, the signature over artifact
    /// and manifest by a publisher in `keyring`, the publisher named in the
    /// manifest, the cosign signature where the configuration asks for one,
    /// and the artifact's kind. A package that fails a signature check is
    /// never handed to the compiler. Beyond that it must be a plugin within
    /// the limits of [`entangle_host::precompile`].
    pub fn plan_precompile(
        &self,
        dir: &Path,
        keyring: &Keyring,
    ) -> Result<PrecompilePlan, RuntimeError> {
        use Precompiled::{Cached, NotNow, Skipped, Unfinished};
        let done = |outcome| Ok(PrecompilePlan::Done(outcome));
        let Some(cache) = self.aot.as_ref() else {
            return done(Skipped("there is no AOT cache"));
        };
        // The manifest alone first: this answer is asked for again and again,
        // and the artifact can be large.
        let manifest_bytes = read_package_file(&dir.join("entangle.toml"), MAX_MANIFEST_BYTES)?;
        let (manifest, ..) = parse_manifest(&manifest_bytes)?;
        if self.plugins.read().contains_key(&manifest.plugin_id) {
            return done(NotNow("it is loaded"));
        }
        if self.is_plugin_disabled(&manifest.plugin_id) {
            return done(NotNow("it is disabled"));
        }
        if self
            .broker
            .policy()
            .check_plugin_load(manifest.effective_tier)
            .is_err()
        {
            return done(NotNow("it is above the tier ceiling"));
        }
        if manifest.runtime != Runtime::Wasm {
            return done(Skipped("it is a native plugin"));
        }
        let pkg = PluginPackage::from_directory(dir)?;
        if pkg.manifest_bytes != manifest_bytes {
            return done(NotNow("it is being replaced"));
        }
        verify_package(&pkg, &manifest, keyring, self.config.cosign.as_ref())?;
        entangle_host::runtime_kind::check_runtime_kind(
            entangle_host::runtime_kind::DeclaredRuntime::Wasm,
            &pkg.bytes,
        )?;
        if let Some(why) = compiler::unsuitable(&pkg.bytes) {
            return done(Skipped(why));
        }
        let key = AotCache::entry_key(self.engine.engine(), &pkg.bytes);
        if cache.holds(&key) {
            return done(Cached);
        }
        if cache.attempt_unfinished(&key) {
            return done(Unfinished);
        }
        // Compiled code is larger than the component, so this is the least it
        // needs. The exact size decides when it is stored.
        if !cache.has_room(pkg.bytes.len() as u64) {
            return done(NO_ROOM);
        }
        Ok(PrecompilePlan::Compile(PrecompileJob {
            cache: Arc::clone(cache),
            key,
            bytes: pkg.bytes,
        }))
    }

    /// Whether no call or stream is running on any plugin, including one
    /// that is being replaced or unloaded.
    pub fn is_idle(&self) -> bool {
        self.draining.lock().is_empty()
            && self.plugins.read().values().all(|r| r.inflight.is_idle())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KernelConfig;
    use entangle_signing::{sign_artifact, IdentityKeyPair, TrustEntry};

    const HELLO: &[u8] = include_bytes!("../../../entangle-host/tests/fixtures/hello-pong.wasm");

    #[tokio::test]
    async fn a_running_call_makes_the_kernel_busy() {
        let dir = tempfile::tempdir().unwrap();
        let kp = IdentityKeyPair::generate();
        let manifest = format!(
            "[plugin]\nid = \"{}/hello@0.1.0\"\nversion = \"0.1.0\"\ntier = 1\n\
             runtime = \"wasm\"\n",
            kp.fingerprint_hex()
        );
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
        let kernel = Kernel::new(KernelConfig::default(), keyring).unwrap();
        assert!(kernel.is_idle());
        let id = kernel.load_plugin_from_dir(dir.path()).await.unwrap();
        assert!(kernel.is_idle(), "loaded, not running");

        // What a call or stream holds while it runs.
        let call = kernel.record(&id, None).unwrap();
        assert!(!kernel.is_idle());
        // And while the plugin is unloaded under it.
        let unload = kernel.unload(&id);
        tokio::pin!(unload);
        let wait = std::time::Duration::from_millis(20);
        assert!(tokio::time::timeout(wait, unload.as_mut()).await.is_err());
        assert!(!kernel.is_idle());
        drop(call);
        unload.await.unwrap();
        assert!(kernel.is_idle());
    }
}
