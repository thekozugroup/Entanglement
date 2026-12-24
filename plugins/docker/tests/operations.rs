//! Every operation and every refusal, against the fake Docker server.

mod support;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use entangle_docker::engine::{NAME_LABEL, PLUGIN_LABEL};
use entangle_docker::{handle, Context};
use serde_json::{json, Value};
use support::{frame, FakeDocker};

const OWNER: &str = "aabbccddeeff00112233445566778899/docker";

struct Setup {
    dir: PathBuf,
    docker: FakeDocker,
    cx: Context,
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A fake Docker with one foreign container, and a plugin whose
/// configuration is `config` plus the socket. `{dir}` in `config` is a
/// private directory with a subdirectory `work`.
fn setup(config: &str) -> Setup {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    // Not CARGO_TARGET_TMPDIR: a socket path is limited to about 100 bytes.
    let dir = std::env::temp_dir().join(format!(
        "ent-docker-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    for d in ["work", "other", "sock", "data/docker"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    let dir = dir.canonicalize().unwrap();
    let docker = FakeDocker::start(&dir.join("sock/docker.sock"));
    docker.0.lock().unwrap().images = vec!["app:1".into(), "other:1".into()];
    docker.add("db", "postgres:17", json!({"team": "data"}));
    let setup = Setup {
        cx: Context {
            data_dir: dir.join("data/docker"),
            owner: OWNER.into(),
        },
        dir,
        docker,
    };
    setup.configure(config);
    setup
}

impl Setup {
    fn configure(&self, config: &str) {
        let dir = self.dir.to_str().unwrap();
        let text = format!(
            "socket = \"{dir}/sock/docker.sock\"\n{}",
            config.replace("{dir}", dir)
        );
        std::fs::write(self.cx.data_dir.join("docker.toml"), text).unwrap();
    }

    fn ask(&self, request: Value) -> Result<Value, String> {
        handle(&self.cx, request.to_string().as_bytes())
            .map(|out| serde_json::from_slice(&out).unwrap())
            .map_err(|e| e.to_string())
    }

    /// `ask`, which must fail with `code` and send Docker nothing but
    /// lookups.
    fn refused(&self, request: Value, code: &str) -> String {
        let before = self.docker.log().len();
        let e = self.ask(request.clone()).expect_err(&request.to_string());
        assert!(e.starts_with(&format!("ENTANGLE-{code}: ")), "{e}");
        for r in &self.docker.log()[before..] {
            assert!(r.starts_with("GET "), "{request} sent {r}");
        }
        e
    }

    fn run(&self) -> String {
        let r = self.ask(json!({"op": "run", "image": "app:1"})).unwrap();
        r["container"].as_str().unwrap().to_owned()
    }
}

const APP: &str = "images = [\"app:1\"]\n";

#[test]
fn list_shows_every_container_and_marks_the_plugins_own() {
    let s = setup(APP);
    let own = s.run();
    s.ask(json!({"op": "stop", "container": own})).unwrap();
    let all = s.ask(json!({"op": "list"})).unwrap();
    assert_eq!(all["total"], 2);
    let find = |name: &str| {
        let list = all["containers"].as_array().unwrap();
        list.iter().find(|c| c["name"] == name).unwrap().clone()
    };
    assert_eq!(
        find("db"),
        json!({
            "id": "000000000000", "name": "db", "image": "postgres:17", "state": "running",
            "status": "Up 1 second", "created": 1_700_000_000, "own": false,
        })
    );
    assert_eq!(find(&own)["own"], true);
    assert_eq!(find(&own)["state"], "exited");
    // Command lines can hold secrets.
    assert!(!all.to_string().contains("secret-in-command"), "{all}");

    let running = s.ask(json!({"op": "list", "all": false})).unwrap();
    assert_eq!(running["total"], 1);
    assert!(s.docker.log().iter().all(|r| !r.contains("limit=")));
}

#[test]
fn list_is_bounded() {
    let s = setup("");
    for i in 0..250 {
        s.docker.add(&format!("c{i}"), "x:1", json!({}));
    }
    let all = s.ask(json!({"op": "list"})).unwrap();
    assert_eq!(all["containers"].as_array().unwrap().len(), 200);
    assert_eq!(all["total"], 251);
}

#[test]
fn run_sends_a_confined_container() {
    let s = setup(
        "images = [\"app:1\"]\nuser = \"1000:1000\"\nmemory_mb = 64\ncpus = 0.5\npids = 10\n\
         [[mounts]]\nname = \"work\"\nsource = \"{dir}/work\"\ntarget = \"/work\"\n\
         read_only = false\n\
         [[mounts]]\nname = \"other\"\nsource = \"{dir}/other\"\ntarget = \"/other\"\n",
    );
    let r = s
        .ask(json!({
            "op": "run", "image": "app:1", "command": ["sh", "-c", "true"],
            "env": {"A": "x=y"}, "mounts": ["work"],
        }))
        .unwrap();
    let name = r["container"].as_str().unwrap();
    assert!(name.starts_with("entangle-"), "{name}");
    let seen = s.docker.0.lock().unwrap().seen.clone();
    let create = seen.iter().find(|r| r.method == "POST").unwrap();
    assert_eq!(create.path, format!("/v1.51/containers/create?name={name}"));
    // The whole body: a field that is added must be added here too.
    assert_eq!(
        create.body,
        json!({
            "Image": "app:1",
            "Cmd": ["sh", "-c", "true"],
            "Env": ["A=x=y"],
            "User": "1000:1000",
            "Labels": {PLUGIN_LABEL: OWNER, NAME_LABEL: name},
            "Tty": false,
            "OpenStdin": false,
            "HostConfig": {
                "Privileged": false,
                "NetworkMode": "none",
                "IpcMode": "private",
                "PidMode": "",
                "UTSMode": "",
                "UsernsMode": "",
                "PublishAllPorts": false,
                "CapAdd": [],
                "CapDrop": ["MKNOD", "NET_RAW", "SETFCAP"],
                "Devices": [],
                "SecurityOpt": ["no-new-privileges"],
                "Mounts": [{
                    "Type": "bind",
                    "Source": s.dir.join("work"),
                    "Target": "/work",
                    "ReadOnly": false,
                    "BindOptions": {"NonRecursive": true},
                }],
                "Memory": 64 * 1024 * 1024,
                "MemorySwap": 64 * 1024 * 1024,
                "NanoCpus": 500_000_000,
                "PidsLimit": 10,
                "RestartPolicy": {"Name": "no"},
                "LogConfig": {
                    "Type": "local",
                    "Config": {"max-size": "10m", "max-file": "2"},
                },
            },
        })
    );
    assert!(seen.last().unwrap().path.ends_with("/start"));
}

#[test]
fn only_listed_images_run_and_only_by_their_exact_name() {
    let s = setup(APP);
    for image in ["other:1", "app", "app:1 ", "docker.io/library/app:1", ""] {
        s.refused(json!({"op": "run", "image": image}), "E0252");
    }
    // No configuration file at all: nothing runs.
    std::fs::remove_file(s.cx.data_dir.join("docker.toml")).unwrap();
    s.refused(json!({"op": "run", "image": "app:1"}), "E0252");
}

#[test]
fn a_request_cannot_ask_for_privileges() {
    let s = setup(APP);
    for (field, value) in [
        ("privileged", json!(true)),
        ("network", json!("host")),
        ("pid", json!("host")),
        ("cap_add", json!(["SYS_ADMIN"])),
        ("devices", json!(["/dev/sda"])),
        ("binds", json!(["/:/host"])),
        ("user", json!("0:0")),
        ("name", json!("db")),
        ("ports", json!([80])),
        ("HostConfig", json!({"Privileged": true})),
    ] {
        let mut r = json!({"op": "run", "image": "app:1"});
        r[field] = value;
        let e = s.refused(r, "E0251");
        assert!(e.contains("unknown field"), "{field}: {e}");
    }
    for r in [
        json!({"op": "exec", "container": "db"}),
        json!({"op": "pull", "image": "app:1"}),
        json!({"container": "db"}),
        json!([]),
        json!({"op": "run", "image": "app:1", "env": {"A=B": "x"}}),
        json!({"op": "run", "image": "app:1", "env": {"": "x"}}),
        json!({"op": "run", "image": "app:1", "env": {"A": "x\0B=y"}}),
        json!({"op": "run", "image": "app:1", "command": ["a\0b"]}),
    ] {
        s.refused(r, "E0251");
    }
}

#[test]
fn mounts_are_chosen_by_name_and_checked_when_used() {
    let s = setup(
        "images = [\"app:1\"]\n\
         [[mounts]]\nname = \"ok\"\nsource = \"{dir}/work\"\ntarget = \"/work\"\n\
         [[mounts]]\nname = \"sock\"\nsource = \"{dir}/sock\"\ntarget = \"/sock\"\n\
         [[mounts]]\nname = \"config\"\nsource = \"{dir}/data\"\ntarget = \"/data\"\n",
    );
    let run = |mounts: Value| json!({"op": "run", "image": "app:1", "mounts": mounts});
    for (mounts, why) in [
        (json!(["/etc"]), "no [[mounts]] entry"),
        (json!(["../work"]), "no [[mounts]] entry"),
        (json!(["ok", "ok"]), "named twice"),
        (json!(["sock"]), "control socket"),
        (json!(["config"]), "configuration directory"),
    ] {
        let e = s.refused(run(mounts), "E0254");
        assert!(e.contains(why), "{e}");
    }
    s.ask(run(json!(["ok"]))).unwrap();

    // The directory is replaced by a link to somewhere else.
    std::fs::remove_dir(s.dir.join("work")).unwrap();
    std::os::unix::fs::symlink("/etc", s.dir.join("work")).unwrap();
    let e = s.refused(run(json!(["ok"])), "E0254");
    assert!(e.contains("symbolic link"), "{e}");
}

#[test]
fn starting_again_applies_the_present_configuration() {
    let mount = "[[mounts]]\nname = \"m\"\nsource = \"{dir}/work\"\ntarget = \"/work\"\n";
    let full = format!("images = [\"app:1\"]\nnetwork = \"bridge\"\n{mount}");
    let s = setup(&full);
    let r = s.ask(json!({"op": "run", "image": "app:1", "mounts": ["m"]}));
    let name = r.unwrap()["container"].clone();
    let start = json!({"op": "start", "container": name});
    assert_eq!(s.ask(start.clone()).unwrap()["started"], false);
    s.ask(json!({"op": "stop", "container": name})).unwrap();

    s.configure(&full.replace("app:1", "other:1"));
    s.refused(start.clone(), "E0252");
    s.configure(&full.replace("bridge", "none"));
    s.refused(start.clone(), "E0259");
    s.configure(&full.replace("/work\"\n", "/elsewhere\"\n"));
    s.refused(start.clone(), "E0254");
    s.configure(&full);
    // A link planted while the container was stopped.
    std::fs::remove_dir(s.dir.join("work")).unwrap();
    std::os::unix::fs::symlink("/etc", s.dir.join("work")).unwrap();
    let e = s.refused(start.clone(), "E0254");
    assert!(e.contains("symbolic link"), "{e}");
    std::fs::remove_file(s.dir.join("work")).unwrap();
    std::fs::create_dir(s.dir.join("work")).unwrap();
    assert_eq!(s.ask(start).unwrap()["started"], true);
}

#[test]
fn only_own_containers_can_be_changed() {
    let s = setup(APP);
    let foreign_id = support::id(1);
    // Labels as an image author would set them, and another installation's.
    s.docker.add(
        "baked",
        "app:1",
        json!({PLUGIN_LABEL: OWNER, NAME_LABEL: "entangle-0000"}),
    );
    s.docker.add(
        "entangle-1",
        "app:1",
        json!({PLUGIN_LABEL: "ffff/docker", NAME_LABEL: "entangle-1"}),
    );
    for container in ["db", foreign_id.as_str(), "baked", "entangle-1"] {
        for op in ["start", "stop", "remove"] {
            s.refused(json!({"op": op, "container": container}), "E0253");
        }
        s.refused(
            json!({"op": "remove", "container": container, "force": true}),
            "E0253",
        );
    }
    for container in ["", "../images", "db/json?x=", "db\r\nX: y"] {
        s.refused(json!({"op": "stop", "container": container}), "E0251");
    }
    s.refused(json!({"op": "stop", "container": "missing"}), "E0256");
}

#[test]
fn own_containers_stop_start_and_go_away() {
    let s = setup(APP);
    let name = s.run();
    let ask = |op: &str| s.ask(json!({"op": op, "container": name}));
    let e = ask("remove").unwrap_err();
    assert!(e.contains("E0256") && e.contains("is running"), "{e}");
    let stop = json!({"op": "stop", "container": name, "grace_secs": 3});
    assert_eq!(s.ask(stop).unwrap()["stopped"], true);
    assert!(s.docker.log().last().unwrap().ends_with("/stop?t=3"));
    assert_eq!(ask("stop").unwrap()["stopped"], false);
    assert_eq!(ask("start").unwrap()["started"], true);
    let force = json!({"op": "remove", "container": name, "force": true});
    assert_eq!(s.ask(force).unwrap()["removed"], true);
    assert_eq!(s.docker.0.lock().unwrap().containers.len(), 1);
    s.refused(
        json!({"op": "stop", "container": name, "grace_secs": 61}),
        "E0251",
    );
}

#[test]
fn the_number_of_containers_is_limited() {
    let s = setup("images = [\"app:1\"]\nmax_containers = 2\n");
    // Foreign containers do not count, whatever labels they carry.
    s.docker.add(
        "baked",
        "app:1",
        json!({PLUGIN_LABEL: OWNER, NAME_LABEL: "x"}),
    );
    let first = s.run();
    s.run();
    s.refused(json!({"op": "run", "image": "app:1"}), "E0258");
    s.ask(json!({"op": "remove", "container": first, "force": true}))
        .unwrap();
    s.run();
}

#[test]
fn a_container_that_does_not_start_is_removed() {
    let s = setup(APP);
    s.docker.0.lock().unwrap().start_error = Some("no such file".into());
    let e = s.ask(json!({"op": "run", "image": "app:1"})).unwrap_err();
    assert!(e.contains("E0256") && e.contains("no such file"), "{e}");
    assert_eq!(s.docker.0.lock().unwrap().containers.len(), 1);
}

#[test]
fn a_missing_image_is_not_downloaded() {
    let s = setup("images = [\"absent:1\"]\n");
    let e = s
        .ask(json!({"op": "run", "image": "absent:1"}))
        .unwrap_err();
    assert!(e.contains("E0256") && e.contains("docker pull"), "{e}");
}

#[test]
fn logs_are_decoded_bounded_and_can_be_limited_to_own() {
    let s = setup(APP);
    let set = |raw: Vec<u8>| s.docker.0.lock().unwrap().containers[0]["logs"] = json!(raw);
    let logs = |extra: Value| {
        let mut r = json!({"op": "logs", "container": "db"});
        for (k, v) in extra.as_object().unwrap() {
            r[k] = v.clone();
        }
        r
    };
    set([frame(1, "out\n"), frame(2, "err\n")].concat());
    let r = s.ask(logs(json!({"tail": 7, "timestamps": true}))).unwrap();
    assert_eq!(
        r,
        json!({"container": "db", "state": "running", "exit_code": 0, "logs": "out\nerr\n",
               "truncated": false})
    );
    let id = support::id(1);
    assert_eq!(
        s.docker.log().last().unwrap(),
        &format!("GET /v1.51/containers/{id}/logs?stdout=true&stderr=true&timestamps=true&tail=7")
    );
    for tail in [0, 2001] {
        s.refused(logs(json!({"tail": tail})), "E0251");
    }

    // Longer than what is returned: the newest part, cut between characters.
    set([
        frame(1, "a"),
        frame(1, &"é".repeat(200_000)),
        frame(1, "END"),
    ]
    .concat());
    let r = s.ask(logs(json!({}))).unwrap();
    let text = r["logs"].as_str().unwrap();
    assert!(text.len() <= 256 * 1024 && text.len() > 256 * 1024 - 4);
    assert!(text.starts_with('é') && text.ends_with("éEND"));
    assert_eq!(r["truncated"], true);

    s.configure("images = [\"app:1\"]\nlogs = \"own\"\n");
    let before = s.docker.log().len();
    s.refused(logs(json!({})), "E0259");
    assert_eq!(s.docker.log().len(), before + 1, "only the lookup");
    let own = s.run();
    let r = s.ask(json!({"op": "logs", "container": own})).unwrap();
    assert_eq!(r["logs"], "hello from the container\n");
}

#[test]
fn hostile_or_unsupported_servers_are_refused() {
    let s = setup("");
    let list = json!({"op": "list"});
    let set = |v: &str| s.docker.0.lock().unwrap().api_version = Some(v.into());
    set("1.40");
    let e = s.refused(list.clone(), "E0257");
    assert!(e.contains("too old"), "{e}");
    set("latest");
    s.refused(list.clone(), "E0257");
    // Between the oldest and the newest known version: the daemon's own.
    set("1.44");
    s.ask(list.clone()).unwrap();
    assert!(s.docker.log().last().unwrap().contains("/v1.44/"));

    s.docker.0.lock().unwrap().raw = Some(b"HTTP/1.1 200 OK\r\n\r\n".to_vec());
    s.refused(list.clone(), "E0257");
    s.docker.0.lock().unwrap().raw = Some(b"\0\0".to_vec());
    s.refused(list.clone(), "E0257");

    std::fs::remove_file(s.dir.join("sock/docker.sock")).unwrap();
    let e = s.refused(list, "E0255");
    assert!(e.contains("docker.sock"), "{e}");
}

#[test]
fn a_broken_configuration_refuses_every_operation() {
    let s = setup(APP);
    s.configure("images = [\"app:1\"]\nprivileged = true\n");
    for r in [
        json!({"op": "help"}),
        json!({"op": "list"}),
        json!({"op": "logs", "container": "db"}),
        json!({"op": "run", "image": "app:1"}),
    ] {
        s.refused(r, "E0250");
    }
    assert!(s.docker.log().is_empty());
}

#[test]
fn help_says_what_is_allowed_without_asking_docker() {
    let s = setup(APP);
    let h = s.ask(json!({"op": "help"})).unwrap();
    assert_eq!(h["allowed"]["images"], json!(["app:1"]));
    assert_eq!(h["allowed"]["network"], "none");
    let ops: Vec<&String> = h["operations"].as_object().unwrap().keys().collect();
    assert_eq!(ops, ["list", "logs", "remove", "run", "start", "stop"]);
    let empty = handle(&s.cx, b" \n").unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&empty).unwrap(), h);
    assert!(s.docker.log().is_empty());

    let long = vec![b' '; entangle_docker::MAX_REQUEST_BYTES + 1];
    let e = handle(&s.cx, &long).unwrap_err().to_string();
    assert!(e.starts_with("ENTANGLE-E0251"), "{e}");
}
