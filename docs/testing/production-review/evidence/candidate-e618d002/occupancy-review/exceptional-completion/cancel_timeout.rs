use std::{fs, path::Path, sync::Arc, time::Duration};
use entangle_runtime::{Kernel, KernelConfig, LifecyclePhase, RuntimeError};
use entangle_signing::{IdentityKeyPair, Keyring, TrustEntry, sign_artifact};

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let fixture = std::env::args().nth(1).unwrap();
    let wasm = fs::read(Path::new(&fixture).join("guest.wasm")).unwrap();
    let key = IdentityKeyPair::generate();
    let public = key.public();
    let manifest = fs::read_to_string(Path::new(&fixture).join("entangle.toml")).unwrap()
        .replace("PUBLISHER_PLACEHOLDER", &key.fingerprint_hex());
    let directory = tempfile::tempdir().unwrap();
    let sig = sign_artifact(&wasm, manifest.as_bytes(), &key);
    fs::write(directory.path().join("plugin.wasm"), &wasm).unwrap();
    fs::write(directory.path().join("entangle.toml"), &manifest).unwrap();
    fs::write(directory.path().join("plugin.wasm.sig"), toml::to_string(&sig).unwrap()).unwrap();
    let mut ring = Keyring::new();
    ring.add(TrustEntry{fingerprint:public.fingerprint(),public_key:*public.as_bytes(), publisher_name:"finite fixture".into(), added_at:0,note:String::new()});
    let kernel = Arc::new(Kernel::new(KernelConfig::default(), ring).unwrap());
    let plugin = kernel.load_plugin_from_dir(directory.path()).await.unwrap();
    println!("authenticated fixture {plugin}");
    for (cancel, limit, nonce) in [(true, 10_000, "000000000000000000000001"), (false, 250, "000000000000000000000002")] {
        let mut events = kernel.bus().subscribe();
        assert_eq!(kernel.active_one_shot_invocations(), 0);
        let start = std::time::Instant::now();
        let k = Arc::clone(&kernel);
        let p = plugin.clone();
        let call = tokio::spawn(async move { k.invoke(&p, format!("hold {nonce}").as_bytes(), limit).await });
        let event = tokio::time::timeout(Duration::from_secs(2), events.recv()).await.unwrap().unwrap();
        assert_eq!(event.payload.phase, LifecyclePhase::Activated);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(kernel.active_one_shot_invocations(), 1);
        assert!(!call.is_finished());
        if cancel {
            call.abort();
            assert!(call.await.unwrap_err().is_cancelled());
        } else {
            let error = tokio::time::timeout(Duration::from_secs(2),call).await.unwrap().unwrap().unwrap_err();
            assert!(matches!(error, RuntimeError::Host(entangle_host::HostError::Timeout(250))), "{error:?}");
            println!("natural timeout: {error}");
        }
        assert_eq!(kernel.active_one_shot_invocations(), 0);
        println!("cancel={cancel}, elapsed_ms={}, occupancy=0 -> 1 -> 0",start.elapsed().as_millis());
        let output = kernel.invoke(&plugin, format!("brief {nonce}").as_bytes(), 2_000).await.unwrap();
        let text = String::from_utf8(output).unwrap();
        let words: Vec<_> = text.split_whitespace().collect();
        assert_eq!(words.len(),4);
        assert_eq!(words[..2],["brief",nonce]);
        assert!(words[2].parse::<u64>().unwrap() <= words[3].parse::<u64>().unwrap());
        assert_eq!(kernel.active_one_shot_invocations(), 0);
        println!("subsequent valid reply {text}, occupancy=0");
    }
}
