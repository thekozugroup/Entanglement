//! Nodes with real kernels, joined by a link in this process.

use std::sync::Arc;

use entangle_runtime::{Kernel, KernelConfig};
use entangle_signing::{sign_artifact, IdentityKeyPair, Keyring, TrustEntry};
use entangle_types::peer_id::PeerId;
use entangle_types::plugin_id::PluginId;

pub const HELLO: &[u8] = include_bytes!("../../../entangle-host/tests/fixtures/hello-pong.wasm");
/// Reads a clock; `spin:<ms>` computes that long.
pub const STRESS: &[u8] = include_bytes!("../../../entangle-host/tests/fixtures/stress.wasm");
/// Reads and writes files, and uses sockets.
pub const CAPS: &[u8] = include_bytes!("../../../entangle-host/tests/fixtures/caps-probe.wasm");

pub fn digest(wasm: &[u8]) -> [u8; 32] {
    *blake3::hash(wasm).as_bytes()
}

pub fn peer_of(key: &IdentityKeyPair) -> PeerId {
    PeerId::from_public_key_bytes(key.public().as_bytes())
}

/// The publisher whose plugins every node trusts.
pub struct Publisher {
    key: IdentityKeyPair,
    dirs: parking_lot::Mutex<Vec<tempfile::TempDir>>,
}

impl Publisher {
    pub fn new() -> Self {
        Self {
            key: IdentityKeyPair::generate(),
            dirs: parking_lot::Mutex::default(),
        }
    }

    pub fn kernel(&self) -> Arc<Kernel> {
        self.kernel_with(KernelConfig::default())
    }

    pub fn kernel_with(&self, config: KernelConfig) -> Arc<Kernel> {
        let mut keyring = Keyring::new();
        keyring.add(TrustEntry {
            fingerprint: self.key.fingerprint(),
            public_key: *self.key.public().as_bytes(),
            publisher_name: "dispatch-policy".into(),
            added_at: 0,
            note: String::new(),
        });
        Arc::new(Kernel::new(config, keyring).expect("kernel"))
    }

    pub fn id(&self) -> PluginId {
        format!("{}/demo@0.1.0", self.key.fingerprint_hex())
            .parse()
            .unwrap()
    }

    /// Load `wasm` into `kernel` as [`Publisher::id`], with `extra` lines in
    /// the `[plugin]` table and after it. Its tier is 1, unless they name one.
    pub async fn load(&self, kernel: &Kernel, wasm: &[u8], extra: &str) -> PluginId {
        let id = self.id();
        let dir = tempfile::tempdir().expect("tempdir");
        let tier = if extra.contains("tier = ") {
            ""
        } else {
            "tier = 1\n"
        };
        let manifest = format!(
            "[plugin]\nid = \"{id}\"\nversion = \"0.1.0\"\nruntime = \"wasm\"\n{tier}{extra}\n"
        );
        let signature = sign_artifact(wasm, manifest.as_bytes(), &self.key);
        for (name, bytes) in [
            ("entangle.toml", manifest.as_bytes()),
            ("plugin.wasm", wasm),
            (
                "plugin.wasm.sig",
                toml::to_string(&signature).unwrap().as_bytes(),
            ),
        ] {
            std::fs::write(dir.path().join(name), bytes).unwrap();
        }
        kernel
            .load_plugin_from_dir(dir.path())
            .await
            .expect("loads");
        self.dirs.lock().push(dir);
        id
    }
}
