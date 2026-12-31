//! `entangle image dehaze` as a user runs it: the real binary, the real
//! plugin, a daemon, and a second node reached over QUIC on loopback.
//!
//! The nodes run in this process, each with its own identity and kernel. The
//! command is a child process that talks to the daemon over its socket.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::time::Duration;

use entangle_bin::{config as dcfg, server, state::DaemonState};
use entangle_mesh_iroh::{IrohPeer, MeshIroh, MeshIrohConfig, MeshTransport, ALPN_SCHEDULER};
use entangle_peers::{PeerStore, TrustLevel, TrustedPeer};
use entangle_runtime::{Kernel, KernelConfig};
use entangle_scheduler::capability::{CapabilityGate, StaticTokens};
use entangle_scheduler::{
    Dispatcher, Offer, PeerDirectory, RemoteDispatch, RemoteTaskServer, StaticAllowlist,
    WorkerInfo, WorkerPool,
};
use entangle_signing::{sign_artifact, IdentityKeyPair, Keyring, TrustEntry};
use entangle_types::peer_id::PeerId;
use serde_json::Value;

const PLUGIN: &[u8] = include_bytes!("fixtures/image-dehaze.wasm");
const MANIFEST: &str = include_str!("../../../plugins/image-dehaze/entangle.toml");

/// Sign the plugin into `dir`.
fn package(dir: &Path, publisher: &IdentityKeyPair) {
    std::fs::create_dir_all(dir).unwrap();
    let manifest = MANIFEST.replace("PUBLISHER_PLACEHOLDER", &publisher.fingerprint_hex());
    std::fs::write(dir.join("entangle.toml"), &manifest).unwrap();
    std::fs::write(dir.join("plugin.wasm"), PLUGIN).unwrap();
    let signature = sign_artifact(PLUGIN, manifest.as_bytes(), publisher);
    std::fs::write(
        dir.join("plugin.wasm.sig"),
        toml::to_string(&signature).unwrap(),
    )
    .unwrap();
}

fn keyring(publisher: &IdentityKeyPair) -> Keyring {
    let mut keyring = Keyring::new();
    keyring.add(TrustEntry {
        fingerprint: publisher.fingerprint(),
        public_key: *publisher.public().as_bytes(),
        publisher_name: "image tests".into(),
        added_at: 0,
        note: String::new(),
    });
    keyring
}

fn peer(key: &IdentityKeyPair) -> PeerId {
    PeerId::from_public_key_bytes(key.public().as_bytes())
}

fn trust(store: &PeerStore, key: &IdentityKeyPair, name: &str) {
    let public = hex::encode(key.public().as_bytes());
    store
        .add(TrustedPeer::new(peer(key), public, name.into()))
        .unwrap();
}

fn worker_info(peer_id: PeerId) -> WorkerInfo {
    WorkerInfo {
        peer_id,
        display_name: "worker".into(),
        cpu_cores: 4.0,
        memory_bytes: 8 << 30,
        gpu: None,
        npu: None,
        network_bandwidth_bps: 1_000_000_000,
        rtt_ms: 1,
        load: 0.0,
        cost: 1.0,
        custom: Default::default(),
    }
}

async fn endpoint(key: &IdentityKeyPair) -> Arc<MeshIroh> {
    let config = MeshIrohConfig {
        alpn: ALPN_SCHEDULER.to_vec(),
        connect_timeout: Duration::from_secs(3),
        ..MeshIrohConfig::loopback()
    };
    Arc::new(MeshIroh::start(config, key).await.unwrap())
}

/// A daemon that has the plugin and knows two workers: one that has the
/// plugin too, and one that is trusted but switched off.
struct Mesh {
    tmp: tempfile::TempDir,
    local: String,
    worker: String,
    offline: String,
    /// Paired, but only to look: it must not get work.
    observer: String,
    /// The workers that the daemon believes to be reachable.
    pool: WorkerPool,
    _worker_endpoint: Arc<MeshIroh>,
}

impl Mesh {
    async fn start() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let config_dir = tmp.path().join("home/.entangle");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::write(config_dir.join("config.toml"), "").unwrap();
        let publisher = IdentityKeyPair::generate();
        let package_dir = tmp.path().join("package");
        package(&package_dir, &publisher);
        let (a, b, c, d) = (
            IdentityKeyPair::generate(),
            IdentityKeyPair::generate(),
            IdentityKeyPair::generate(),
            IdentityKeyPair::generate(),
        );

        let (endpoint_a, endpoint_b) = (endpoint(&a).await, endpoint(&b).await);
        let worker = Arc::new(Kernel::new(KernelConfig::default(), keyring(&publisher)).unwrap());
        worker.load_plugin_from_dir(&package_dir).await.unwrap();
        tokio::spawn(entangle_scheduler::serve_tasks(
            endpoint_b.clone(),
            Arc::new(
                RemoteTaskServer::new(
                    worker,
                    Arc::new(StaticAllowlist::new().allow(peer(&a))),
                    Arc::new(CapabilityGate::for_identity(&b).unwrap()),
                )
                .with_offer(Offer::new(worker_info(peer(&b)))),
            ),
        ));

        let config = dcfg::load_config(&config_dir.join("config.toml")).unwrap();
        let kernel = Arc::new(
            Kernel::new(
                dcfg::kernel_config(&config, &config_dir),
                keyring(&publisher),
            )
            .unwrap(),
        );
        kernel.load_plugin_from_dir(&package_dir).await.unwrap();
        let pool = WorkerPool::new();
        pool.upsert(worker_info(peer(&b)));
        let directory = PeerDirectory::new();
        let address = endpoint_b
            .local_addrs()
            .into_iter()
            .find(|a| a.ip().is_loopback())
            .unwrap();
        directory.insert(IrohPeer::new(endpoint_b.local_public_key(), address));
        let tokens = StaticTokens::new();
        tokens.paired_with(&b, peer(&a)).unwrap();
        let dispatcher = Dispatcher::new(pool.clone(), kernel.clone(), peer(&a))
            .with_strict_remote(true)
            .with_remote(Arc::new(
                RemoteDispatch::new(endpoint_a as Arc<dyn MeshTransport>, Arc::new(directory))
                    .with_capability_tokens(Arc::new(tokens)),
            ));
        let peers = PeerStore::new();
        trust(&peers, &b, "worker");
        trust(&peers, &c, "offline");
        let mut observer = TrustedPeer::new(
            peer(&d),
            hex::encode(d.public().as_bytes()),
            "observer".into(),
        );
        observer.trust = TrustLevel::Observer;
        peers.add(observer).unwrap();
        let ids = [&a, &b, &c, &d].map(|key| peer(key).to_hex());
        let state = Arc::new(DaemonState::new(
            kernel,
            Arc::new(dispatcher),
            pool.clone(),
            peers,
            a,
            "submitter".into(),
        ));
        let socket = config_dir.join("sock");
        tokio::spawn(server::serve(socket.clone(), state));
        for _ in 0..500 {
            if socket.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(socket.exists(), "the daemon did not start");
        Self {
            tmp,
            local: ids[0].clone(),
            worker: ids[1].clone(),
            offline: ids[2].clone(),
            observer: ids[3].clone(),
            pool,
            _worker_endpoint: endpoint_b,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }

    /// Run `entangle image dehaze` with a small tile, in the directory of
    /// this mesh, with `--json`.
    async fn dehaze(&self, args: &[&str]) -> Output {
        let mut command = entangle(self.tmp.path());
        command
            .args(["image", "dehaze", "--json", "--tile-edge", "16"])
            .args(args);
        tokio::task::spawn_blocking(move || command.output().unwrap())
            .await
            .unwrap()
    }
}

/// The command with `<dir>/home` as home and `dir` as working directory.
fn entangle(dir: &Path) -> std::process::Command {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_entangle"));
    command
        .current_dir(dir)
        .env("HOME", dir.join("home"))
        .env_remove("ENTANGLE_ALLOW_LOCAL")
        .env_remove("XDG_CONFIG_HOME");
    command
}

fn text(out: &Output) -> String {
    format!(
        "{}\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The lines of `--json`; the last one is the summary.
fn rows(out: &Output) -> Vec<Value> {
    out.stdout
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_slice(l).unwrap_or_else(|e| panic!("{e}: {}", text(out))))
        .collect()
}

/// Tiles of `row` that ran on `peer`.
fn tiles(row: &Value, peer: &str) -> u64 {
    row["workers"][peer].as_u64().unwrap_or(0)
}

const WIDTH: u32 = 64;
const HEIGHT: u32 = 48;

/// Blocks of colour, and a sky above them.
fn clear_scene() -> Vec<u8> {
    let colors = [[20, 90, 190], [60, 140, 10], [200, 15, 150]];
    (0..HEIGHT)
        .flat_map(|y| (0..WIDTH).map(move |x| (x, y)))
        .flat_map(|(x, y)| match y {
            0..12 => [225, 235, 245],
            _ => colors[((x / 8 + y / 8) % 3) as usize],
        })
        .collect()
}

/// [`clear_scene`] in even haze: 40 % of the light comes from the air.
fn hazy_scene() -> Vec<u8> {
    let light = |v: f64| ((v / 255.0 + 0.055) / 1.055).powf(2.4);
    let sample = |l: f64| ((1.055 * l.powf(1.0 / 2.4) - 0.055) * 255.0).round() as u8;
    clear_scene()
        .iter()
        .enumerate()
        .map(|(i, &v)| {
            let air = light([225.0, 235.0, 245.0][i % 3]);
            sample(0.6 * light(f64::from(v)) + 0.4 * air)
        })
        .collect()
}

fn write_png(path: &Path, pixels: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut encoder = png::Encoder::new(std::fs::File::create(path).unwrap(), WIDTH, HEIGHT);
    encoder.set_color(png::ColorType::Rgb);
    let mut writer = encoder.write_header().unwrap();
    writer.write_image_data(pixels).unwrap();
}

fn read_png(path: &Path) -> Vec<u8> {
    let file = std::io::BufReader::new(std::fs::File::open(path).unwrap());
    let mut reader = png::Decoder::new(file).read_info().unwrap();
    let mut data = vec![0; reader.output_buffer_size().unwrap()];
    reader.next_frame(&mut data).unwrap();
    assert_eq!((reader.info().width, reader.info().height), (WIDTH, HEIGHT));
    data
}

fn difference(a: &[u8], b: &[u8]) -> u64 {
    a.iter()
        .zip(b)
        .map(|(a, b)| u64::from(a.abs_diff(*b)))
        .sum()
}

/// These tests run a prebuilt component. It must come from the plugin's present
/// sources, or they say nothing about the plugin that users build.
#[test]
fn the_prebuilt_plugin_belongs_to_its_sources() {
    use sha2::Digest as _;
    let plugin = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins/image-dehaze");
    let mut files: Vec<String> = std::fs::read_dir(plugin.join("src"))
        .unwrap()
        .map(|e| format!("src/{}", e.unwrap().file_name().to_str().unwrap()))
        .collect();
    files.extend(["Cargo.lock", "Cargo.toml", "rust-toolchain.toml"].map(String::from));
    files.sort();
    let present: Vec<String> = files
        .iter()
        .map(|name| {
            let hash = sha2::Sha256::digest(std::fs::read(plugin.join(name)).unwrap());
            format!("{}  {name}", hex::encode(hash))
        })
        .collect();
    let mut built: Vec<&str> = include_str!("fixtures/image-dehaze.sha256")
        .lines()
        .collect();
    built.sort_by_key(|line| line.split_once("  ").map(|(_, name)| name));
    assert_eq!(
        built, present,
        "the plugin has changed: run crates/entangle-cli/tests/fixtures/build.sh and commit"
    );
}

/// One command, no options about machines: the tiles are divided over this
/// machine and the reachable peer, the peer that is switched off holds
/// nothing up, and the haze is gone. The machines do not change the result.
#[tokio::test(flavor = "multi_thread")]
async fn one_command_dehazes_a_photo_on_the_mesh() {
    let mesh = Mesh::start().await;
    write_png(&mesh.path("photo.png"), &hazy_scene());
    let out = mesh.dehaze(&["photo.png", "-o", "clear.png"]).await;
    assert!(out.status.success(), "{}", text(&out));

    let row = &rows(&out)[0];
    assert_eq!(row["status"], "processed", "{row}");
    let (here, there) = (tiles(row, &mesh.local), tiles(row, &mesh.worker));
    assert_eq!(here + there, 12, "64 x 48 in tiles of 16: {row}");
    assert!(here > 0 && there > 0, "both machines work: {row}");
    assert_eq!(tiles(row, &mesh.offline), 0);

    let result = read_png(&mesh.path("clear.png"));
    let (before, after) = (
        difference(&hazy_scene(), &clear_scene()),
        difference(&result, &clear_scene()),
    );
    assert!(after * 3 < before, "haze: {before} before, {after} after");

    // Only the other machine; only this one; two that must agree.
    let runs: [(&[&str], &str, u64); 2] = [
        (&["--allow", &mesh.worker], "there.png", 0),
        (&["--allow", &mesh.local], "here.png", 12),
    ];
    for (machines, name, expected_here) in runs {
        let args = [&["photo.png", "-o", name], machines].concat();
        let out = mesh.dehaze(&args).await;
        assert!(out.status.success(), "{}", text(&out));
        let row = &rows(&out)[0];
        assert_eq!(tiles(row, &mesh.local), expected_here, "{row}");
        assert_eq!(tiles(row, &mesh.worker), 12 - expected_here, "{row}");
        assert_eq!(read_png(&mesh.path(name)), result, "{name}");
    }
    let out = mesh
        .dehaze(&["photo.png", "-o", "both.png", "--replicas", "2"])
        .await;
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(read_png(&mesh.path("both.png")), result);

    // There are only two. One of them working twice is not a third.
    let out = mesh
        .dehaze(&["photo.png", "-o", "three.png", "--replicas", "3"])
        .await;
    assert!(!out.status.success(), "{}", text(&out));
    let error = rows(&out)[0]["error"].as_str().unwrap().to_owned();
    assert!(
        error.contains("E0568") && error.contains("and 2 took part"),
        "{error}"
    );
    assert!(!mesh.path("three.png").exists());
    let out = mesh
        .dehaze(&["photo.png", "-o", "three.png", "--replicas", "17"])
        .await;
    assert!(text(&out).contains("2..=16"), "{}", text(&out));
}

/// The daemon still counts on a worker that is switched off. The two that work
/// agree, which is a majority of three, but only two processed the tile.
#[tokio::test(flavor = "multi_thread")]
async fn a_machine_that_fails_does_not_count_as_a_replica() {
    let mesh = Mesh::start().await;
    mesh.pool
        .upsert(worker_info(PeerId::from_hex(&mesh.offline).unwrap()));
    write_png(&mesh.path("photo.png"), &hazy_scene());
    let out = mesh
        .dehaze(&["photo.png", "-o", "three.png", "--replicas", "3"])
        .await;
    assert!(!out.status.success(), "{}", text(&out));
    let error = rows(&out)[0]["error"].as_str().unwrap().to_owned();
    assert!(
        error.contains("E0568")
            && error.contains("and 2 took part")
            && error.contains(&mesh.offline[..8]),
        "{error}"
    );
    assert!(!mesh.path("three.png").exists());
}

/// If no allowed machine can do the work, the command says why, fails, and
/// writes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_job_without_a_usable_machine_fails_and_writes_nothing() {
    let mesh = Mesh::start().await;
    write_png(&mesh.path("photos/a.png"), &hazy_scene());
    write_png(&mesh.path("photos/b.png"), &hazy_scene());
    let out = mesh
        .dehaze(&["-r", "photos", "--output-dir", "out", "--jobs", "1"])
        .await;
    assert!(out.status.success(), "{}", text(&out));
    // One tile at a time goes to the machine that did the fewest, so one that
    // cannot work is asked until it gets a pause. The observer is not asked.
    let warnings = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(warnings.contains(&mesh.offline[..8]), "{warnings}");
    assert!(!warnings.contains(&mesh.observer[..8]), "{warnings}");
    let out = mesh
        .dehaze(&[
            "-r",
            "photos",
            "--output-dir",
            "none",
            "--allow",
            &mesh.offline,
        ])
        .await;
    assert!(!out.status.success(), "{}", text(&out));
    let rows = rows(&out);
    assert_eq!(rows[0]["status"], "failed");
    let error = rows[0]["error"].as_str().unwrap();
    assert!(error.contains("ENTANGLE-E0568"), "{error}");
    assert!(
        error.contains("ENTANGLE-E0404") && error.contains("not known or not trusted"),
        "the reason: {error}"
    );
    let failure = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(failure.contains("ENTANGLE-E0571: 2 of 2"), "{failure}");
    assert!(!mesh.path("none/a.png.dehazed.png").exists());

    let id = "0123456789abcdef0123456789abcdef/compress@0.1.0";
    let out = mesh
        .dehaze(&["photos/a.png", "-o", "x.png", "--plugin", id])
        .await;
    assert!(text(&out).contains("ENTANGLE-E0567"), "{}", text(&out));
}

/// `--json | head`: no message when the reader of the output is gone. A row
/// that is longer than the output buffer fails in another place than a short
/// one.
#[tokio::test(flavor = "multi_thread")]
async fn a_closed_output_ends_the_job_quietly() {
    let mesh = Mesh::start().await;
    write_png(&mesh.path("photo.png"), &hazy_scene());
    let long = format!("{}broken.png", format!("{}/", "d".repeat(200)).repeat(6));
    std::fs::create_dir_all(mesh.path(&long).parent().unwrap()).unwrap();
    std::fs::write(mesh.path(&long), "not a PNG").unwrap();
    for (photo, output) in [("photo.png", "clear.png"), (&long, "none.png")] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let mut command = entangle(mesh.tmp.path());
        command
            .args(["image", "dehaze", "--json", photo, "-o", output])
            .stdout(writer);
        let run = tokio::task::spawn_blocking(move || command.output().unwrap());
        let out = run.await.unwrap();
        assert_eq!(out.status.code(), Some(141), "{output}: {}", text(&out));
        assert_eq!(out.stderr, b"", "{output}: {}", text(&out));
    }
    assert!(mesh.path("clear.png").exists());
}

/// `--resume` keeps what is finished, does what is missing or outdated, and
/// never touches a file that somebody else wrote or changed.
#[tokio::test(flavor = "multi_thread")]
async fn a_batch_can_be_resumed() {
    let mesh = Mesh::start().await;
    let photo = |name: &str| mesh.path("photos").join(name);
    for name in ["a.png", "trip/b.png", "c.png", "d.png"] {
        write_png(&photo(name), &hazy_scene());
    }
    std::fs::write(photo("notes.txt"), "not a photo").unwrap();
    std::fs::write(photo("broken.png"), "not a PNG").unwrap();
    let batch = ["-r", "photos", "--output-dir", "out"];
    let resume = [&batch[..], &["--resume"]].concat();
    let summary = |out: &Output| rows(out).pop().unwrap()["summary"].clone();

    // One damaged file does not stop the others, but the job reports it.
    let out = mesh.dehaze(&batch).await;
    assert!(!out.status.success(), "{}", text(&out));
    let sum = summary(&out);
    assert_eq!(sum["processed"], 4, "{sum}");
    assert_eq!((&sum["failed"], &sum["skipped"]), (&1.into(), &1.into()));
    std::fs::remove_file(photo("broken.png")).unwrap();
    let result = |name: &str| mesh.path("out").join(format!("{name}.dehazed.png"));
    let finished = read_png(&result("trip/b.png"));

    // Missing, outdated, edited by somebody, and up to date.
    std::fs::remove_file(result("a.png")).unwrap();
    write_png(&photo("trip/b.png"), &clear_scene());
    std::fs::write(result("c.png"), "edited").unwrap();
    let out = mesh.dehaze(&resume).await;
    assert!(!out.status.success(), "{}", text(&out));
    let sum = summary(&out);
    assert_eq!(sum["processed"], 2, "{}", text(&out));
    assert_eq!((&sum["resumed"], &sum["failed"]), (&1.into(), &1.into()));
    assert_eq!(std::fs::read(result("c.png")).unwrap(), b"edited");
    assert_eq!(read_png(&result("a.png")), finished);
    assert_ne!(read_png(&result("trip/b.png")), finished);

    std::fs::remove_file(result("c.png")).unwrap();
    let out = mesh.dehaze(&resume).await;
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(summary(&out)["resumed"], 3);
    // Without --resume nothing is replaced.
    let out = mesh.dehaze(&batch).await;
    assert!(text(&out).contains("ENTANGLE-E0564"), "{}", text(&out));
    assert_eq!(summary(&out)["failed"], 4);
}

/// Names that a stranger chose are escaped, both for a photo that fails and
/// when the search for photos does.
#[tokio::test(flavor = "multi_thread")]
async fn control_characters_in_file_names_do_not_reach_the_terminal() {
    let mesh = Mesh::start().await;
    let name = "x\u{1b}]0;title\u{7}";
    let photos = mesh.path("photos");
    std::fs::create_dir_all(photos.join(name)).unwrap();
    std::fs::write(photos.join(name).join("a.png"), "not a PNG").unwrap();
    let inside = format!("photos/{name}");
    let runs = [
        vec!["-r", "photos", "--output-dir", "out"],
        // A directory without --recursive.
        vec![&inside, "--output-dir", "out"],
    ];
    for args in runs {
        let mut command = entangle(mesh.tmp.path());
        command.args(["image", "dehaze"]).args(&args);
        let out = tokio::task::spawn_blocking(move || command.output().unwrap())
            .await
            .unwrap();
        assert!(!out.status.success(), "{}", text(&out));
        let printed = [&out.stdout[..], &out.stderr[..]].concat();
        let printed = String::from_utf8(printed).unwrap();
        assert!(printed.contains("title"), "{printed}");
        let control = |c: char| c.is_control() && c != '\n';
        assert!(!printed.contains(control), "{printed:?}");
    }
}

/// The plugin and its publisher as `--allow-local` finds them in `dir`.
fn install(dir: &Path) {
    let publisher = IdentityKeyPair::generate();
    package(&dir.join("home/.entangle/plugins/image-dehaze"), &publisher);
    keyring(&publisher)
        .save(&dir.join("home/.entangle/keyring.toml"))
        .unwrap();
}

/// A result shows what its source shows, so it is not readable for more people,
/// and the umask applies.
#[test]
fn a_result_is_as_private_as_its_source() {
    use std::os::unix::fs::PermissionsExt as _;
    let tmp = tempfile::tempdir().unwrap();
    install(tmp.path());
    let photo = tmp.path().join("photo.png");
    write_png(&photo, &hazy_scene());
    for (mode, umask, expected) in [
        (0o600, 0o022, 0o600),
        (0o644, 0o022, 0o644),
        (0o644, 0o077, 0o600),
    ] {
        std::fs::set_permissions(&photo, std::fs::Permissions::from_mode(mode)).unwrap();
        let mut command = std::process::Command::new("sh");
        command
            .current_dir(tmp.path())
            .env("HOME", tmp.path().join("home"))
            .args(["-c", "umask $0; exec \"$@\"", &format!("{umask:03o}")])
            .arg(env!("CARGO_BIN_EXE_entangle"))
            .args([
                "--allow-local",
                "image",
                "dehaze",
                "photo.png",
                "-o",
                "out.png",
            ]);
        let out = command.output().unwrap();
        assert!(out.status.success(), "{}", text(&out));
        let result = tmp.path().join("out.png");
        let got = std::fs::metadata(&result).unwrap().permissions().mode() & 0o777;
        assert_eq!(got, expected, "{got:o} from {mode:o} with umask {umask:o}");
        std::fs::remove_file(result).unwrap();
    }
}

/// Without a daemon the command runs in its own process if asked to, and a
/// camera RAW file goes through the converter in the sandbox.
#[test]
fn a_raw_photo_is_developed_and_processed_without_a_daemon() {
    use std::os::unix::fs::PermissionsExt as _;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    install(dir);
    std::fs::write(dir.join("photo.CR2"), "sensor data").unwrap();
    let converter = dir.join("dcraw_emu");
    std::fs::write(
        &converter,
        "#!/bin/sh\nprintf 'P6\\n4 1\\n65535\\nabcdefghijklmnopqrstuvwx'\n",
    )
    .unwrap();
    std::fs::set_permissions(&converter, std::fs::Permissions::from_mode(0o755)).unwrap();
    let run = |path: &Path, args: &[&str]| {
        entangle(dir)
            .env("PATH", path)
            .args(["image", "dehaze", "photo.CR2", "-o", "out.png"])
            .args(args)
            .output()
            .unwrap()
    };

    // Not installed: the command says so before it does anything else.
    let out = run(&dir.join("empty"), &[]);
    assert!(!out.status.success());
    let error = text(&out);
    assert!(error.contains("ENTANGLE-E0565"), "{error}");
    assert!(error.contains("libraw-bin"), "{error}");

    let out = run(dir, &[]);
    assert!(text(&out).contains("daemon not running"), "{}", text(&out));
    assert!(!dir.join("out.png").exists());

    let out = run(dir, &["--allow-local"]);
    if !entangle_sandbox::probe().has_primitive() {
        assert!(text(&out).contains("ENTANGLE-E0700"), "{}", text(&out));
        eprintln!("this host has no sandbox: the converter was refused, nothing more to test");
        return;
    }
    assert!(out.status.success(), "{}", text(&out));
    let file = std::io::BufReader::new(std::fs::File::open(dir.join("out.png")).unwrap());
    let reader = png::Decoder::new(file).read_info().unwrap();
    let info = reader.info();
    assert_eq!((info.width, info.height), (4, 1));
    assert_eq!(info.bit_depth, png::BitDepth::Sixteen);
    assert!(info.srgb.is_some());

    let out = run(dir, &["--allow-local"]);
    assert!(text(&out).contains("ENTANGLE-E0564"), "{}", text(&out));
}
