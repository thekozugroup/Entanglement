//! Compiling an installed package into the AOT cache before it is loaded
//! (spec §9.5 "plugin pre-compilation on idle").

use super::{parse_manifest, verify_package, Kernel};
use crate::{errors::RuntimeError, loader::PluginPackage};
use entangle_host::CompiledPlugin;
use entangle_manifest::Runtime;
use entangle_signing::Keyring;
use std::path::Path;

/// What [`Kernel::precompile`] did with a package.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Precompiled {
    /// Compiled and stored in the cache.
    Compiled,
    /// The cache already held it.
    Cached,
    /// Not compiled, for the reason given.
    Skipped(&'static str),
}

impl Kernel {
    /// Compile the wasm package in `dir` into the AOT cache without loading
    /// it: nothing is registered, granted or instantiated.
    ///
    /// The package passes the checks a load makes before it compiles:
    /// `[plugins] disabled`, the tier ceiling, the signature over artifact
    /// and manifest by a publisher in `keyring`, the publisher named in the
    /// manifest, the cosign signature where the configuration asks for one,
    /// and the artifact's kind. A package that fails a signature check is
    /// never handed to the compiler.
    pub fn precompile(&self, dir: &Path, keyring: &Keyring) -> Result<Precompiled, RuntimeError> {
        let Some(cache) = self.aot.as_deref() else {
            return Ok(Precompiled::Skipped("there is no AOT cache"));
        };
        let pkg = PluginPackage::from_directory(dir)?;
        let (manifest, _) = parse_manifest(&pkg.manifest_bytes)?;
        let id = manifest.plugin_id.clone();
        if self.plugins.read().contains_key(&id) {
            return Ok(Precompiled::Skipped("it is loaded"));
        }
        if self.is_plugin_disabled(&id) {
            return Ok(Precompiled::Skipped("it is disabled"));
        }
        if self
            .broker
            .policy()
            .check_plugin_load(manifest.effective_tier)
            .is_err()
        {
            return Ok(Precompiled::Skipped("it is above the tier ceiling"));
        }
        verify_package(&pkg, &manifest, keyring, self.config.cosign.as_ref())?;
        if manifest.runtime != Runtime::Wasm {
            return Ok(Precompiled::Skipped("it is a native plugin"));
        }
        let (_, lookup) = CompiledPlugin::from_bytes_cached(
            &self.engine,
            &pkg.bytes,
            id,
            manifest.effective_tier,
            Some(cache),
        )?;
        Ok(match lookup {
            Some(entangle_aot::Lookup::Hit) => Precompiled::Cached,
            _ => Precompiled::Compiled,
        })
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
