//! What a node can run and how busy it is, as it tells its peers.
//!
//! A submitter asks each worker for a [`WorkerReport`]
//! ([`ControlAction::Capabilities`](crate::wire::ControlAction::Capabilities))
//! and places tasks by it. The report travels as opaque bytes inside the
//! answer, with a version of its own ([`REPORT_VERSION`]):
//!
//! * a new field is added at the end of [`WorkerReport`] and raises the
//!   version;
//! * a reader takes the fields it knows from a newer report and ignores what
//!   follows them;
//! * in a report of the reader's own version, bytes after the last field are
//!   an error.
//!
//! Only a peer that may submit work gets a report: the check that guards
//! task frames runs before any frame is decoded. Control frames carry no
//! capability token, so such a peer can read the report without holding one.
//!
//! A report is a statement of that peer about itself. It can attract work or
//! keep it away, and decides nothing else.

use std::sync::Arc;

use entangle_runtime::Kernel;
use entangle_types::plugin_id::PluginId;
use entangle_types::resource::{GpuRequirement, NpuRequirement};
use serde::{Deserialize, Serialize};

use crate::host_only::host_only_capability;
use crate::stream::StreamServer;
use crate::wire_resources::{backend_number, wire_custom, BACKENDS};
use crate::worker::WorkerInfo;

/// Version of [`WorkerReport`]: 2 added the custom resources.
pub const REPORT_VERSION: u16 = 2;
/// The largest encoded report. A larger one is refused.
pub const MAX_REPORT_BYTES: usize = 48 * 1024;
/// The most plugins in a report.
pub const MAX_REPORTED_PLUGINS: usize = 256;
/// The longest plugin id in a report. (The version part of an id has no
/// limit of its own.)
pub const MAX_REPORTED_ID_BYTES: usize = 256;
/// The most replaced versions listed for one plugin.
pub const MAX_REPORTED_REPLACES: usize = 8;
/// The longest NPU vendor.
pub const MAX_NPU_VENDOR_BYTES: usize = 64;

/// What a node can run and how busy it is. See the module docs.
///
/// The struct has only types of its own, so that a change of the resource
/// types elsewhere does not change the bytes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WorkerReport {
    /// [`REPORT_VERSION`] of the sender.
    pub v: u16,
    /// Logical CPU cores.
    pub cpu_cores: f32,
    /// Memory in bytes; 0 = unknown.
    pub memory_bytes: u64,
    /// The best GPU.
    pub gpu: Option<ReportedGpu>,
    /// Vendor of the NPU, printable ASCII.
    pub npu: Option<String>,
    /// `[scheduler] cost`: higher means used later.
    pub cost: f32,
    /// How many tasks the node wants to run at once.
    pub task_slots: u32,
    /// How many one-shot calls it runs now, whoever started them.
    pub running_tasks: u32,
    /// How many more streams it would accept.
    pub free_stream_slots: u32,
    /// What it can run, sorted by id.
    pub plugins: Vec<ReportedPlugin>,
    /// Ids (replaced ones included) that did not fit. If this is not 0, a
    /// plugin that is not listed may be loaded all the same.
    pub plugins_omitted: u32,
    /// Custom resources (`[compute.resources]`): names, strictly ascending,
    /// and amounts as the bits of an `f32`. Since version 2.
    #[serde(deserialize_with = "crate::wire_resources::custom")]
    pub custom: Vec<(String, u32)>,
}

/// The GPU in a [`WorkerReport`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportedGpu {
    /// Video memory in bytes.
    pub vram_bytes: u64,
    /// 0 any, 1 metal, 2 cuda, 3 vulkan, 4 rocm.
    pub backend: u8,
}

/// A plugin in a [`WorkerReport`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportedPlugin {
    /// Full plugin id.
    pub id: String,
    /// BLAKE3 of the component.
    pub digest: [u8; 32],
    /// Whether it is a stream plugin. The others are one-shot.
    pub stream: bool,
    /// Versions that a hot reload replaced with this one: calls that name
    /// them are answered too.
    pub replaces: Vec<String>,
}

/// Why there is no report from a peer.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ReportError {
    /// The peer answered with something that is not a valid report.
    #[error("ENTANGLE-E0407: invalid capability report: {0}")]
    Invalid(String),
    /// The peer speaks the same protocol but does not know the question.
    #[error("ENTANGLE-E0408: the peer gives no capability report (it runs an older version)")]
    Unsupported,
    /// The peer speaks another version of the scheduler protocol: it refuses
    /// every task of this node.
    #[error(
        "the peer speaks scheduler protocol {got}, this node {}",
        crate::wire::WIRE_VERSION
    )]
    OtherVersion {
        /// The version of the peer.
        got: u16,
    },
    /// The peer does not accept work from this node.
    #[error("the peer does not accept work from this node")]
    NotAuthorized,
    /// No answer.
    #[error("no capability report: {0}")]
    Failed(String),
}

fn invalid(why: impl Into<String>) -> ReportError {
    ReportError::Invalid(why.into())
}

impl WorkerReport {
    /// The bytes that go into the answer.
    pub fn encode(&self) -> Result<Vec<u8>, ReportError> {
        let bytes = postcard::to_allocvec(self).map_err(|e| invalid(format!("encode: {e}")))?;
        if bytes.len() > MAX_REPORT_BYTES {
            return Err(invalid(format!("{} bytes", bytes.len())));
        }
        Ok(bytes)
    }

    /// Read a report of a peer. Checks, in this order: the size, the
    /// version, the structure, and every value.
    pub fn decode(bytes: &[u8]) -> Result<Self, ReportError> {
        if bytes.len() > MAX_REPORT_BYTES {
            return Err(invalid(format!(
                "{} bytes, at most {MAX_REPORT_BYTES} are read",
                bytes.len()
            )));
        }
        let (v, _) = postcard::take_from_bytes::<u16>(bytes)
            .map_err(|e| invalid(format!("reading the version: {e}")))?;
        if v < REPORT_VERSION {
            return Err(invalid(format!("version {v}")));
        }
        let (mut report, rest) = postcard::take_from_bytes::<Self>(bytes)
            .map_err(|e| invalid(format!("decode: {e}")))?;
        if v == REPORT_VERSION && !rest.is_empty() {
            return Err(invalid(format!("{} trailing bytes", rest.len())));
        }
        if let Some(gpu) = report.gpu {
            if usize::from(gpu.backend) >= BACKENDS.len() {
                if v == REPORT_VERSION {
                    return Err(invalid(format!("GPU backend {}", gpu.backend)));
                }
                // A backend this version cannot name is one that no task of
                // this node can ask for.
                report.gpu = None;
            }
        }
        report.check()?;
        Ok(report)
    }

    fn check(&self) -> Result<(), ReportError> {
        for (name, value) in [("cpu_cores", self.cpu_cores), ("cost", self.cost)] {
            if !value.is_finite() || value < 0.0 {
                return Err(invalid(format!("{name} is {value}")));
            }
        }
        if let Some(vendor) = &self.npu {
            // It is shown in a terminal.
            if vendor.len() > MAX_NPU_VENDOR_BYTES || !vendor.bytes().all(is_printable) {
                return Err(invalid("NPU vendor"));
            }
        }
        if self.plugins.len() > MAX_REPORTED_PLUGINS {
            return Err(invalid(format!("{} plugins", self.plugins.len())));
        }
        for plugin in &self.plugins {
            if plugin.replaces.len() > MAX_REPORTED_REPLACES {
                return Err(invalid("too many replaced versions"));
            }
            for id in std::iter::once(&plugin.id).chain(&plugin.replaces) {
                if id.len() > MAX_REPORTED_ID_BYTES || id.parse::<PluginId>().is_err() {
                    return Err(invalid("plugin id"));
                }
            }
        }
        Ok(())
    }

    /// Whether the peer has `plugin` as a one-shot (`stream` false) or
    /// stream plugin. `plugin` is the text of the id.
    pub fn knows(&self, plugin: &str, stream: bool) -> PluginState {
        let mut other_kind = false;
        for p in &self.plugins {
            if p.id == plugin || p.replaces.iter().any(|r| r == plugin) {
                if p.stream == stream {
                    return PluginState::Loaded;
                }
                other_kind = true;
            }
        }
        if other_kind {
            PluginState::OtherKind
        } else if self.plugins_omitted > 0 {
            PluginState::Unknown
        } else {
            PluginState::Missing
        }
    }

    /// The component of `plugin` there (see [`WorkerReport::knows`]).
    pub(crate) fn component(&self, plugin: &str, stream: bool) -> Option<[u8; 32]> {
        self.plugins
            .iter()
            .find(|p| {
                p.stream == stream && (p.id == plugin || p.replaces.iter().any(|r| r == plugin))
            })
            .map(|p| p.digest)
    }

    /// Write the hardware and the cost into `info`.
    pub(crate) fn describe(&self, info: &mut WorkerInfo) {
        info.cpu_cores = self.cpu_cores;
        info.memory_bytes = self.memory_bytes;
        info.gpu = self.gpu.and_then(|gpu| {
            Some(GpuRequirement {
                vram_min_bytes: gpu.vram_bytes,
                backend: *BACKENDS.get(usize::from(gpu.backend))?,
            })
        });
        info.npu = self.npu.clone().map(|vendor| NpuRequirement { vendor });
        info.cost = self.cost;
        info.custom = self
            .custom
            .iter()
            .map(|(name, bits)| (name.clone(), f32::from_bits(*bits)))
            .collect();
    }

    /// Put `plugins` in, sorted, as many as fit.
    fn fill(&mut self, mut plugins: Vec<ReportedPlugin>) {
        plugins.sort_by(|a, b| a.id.cmp(&b.id));
        let mut omitted = 0usize;
        // The rest of the report, with the longest length prefixes.
        let mut size = postcard::to_allocvec(self).map_or(MAX_REPORT_BYTES, |b| b.len()) + 16;
        for mut plugin in plugins {
            let names = 1 + plugin.replaces.len();
            plugin
                .replaces
                .retain(|id| id.len() <= MAX_REPORTED_ID_BYTES);
            plugin.replaces.truncate(MAX_REPORTED_REPLACES);
            let len = postcard::to_allocvec(&plugin).map_or(MAX_REPORT_BYTES, |b| b.len());
            if plugin.id.len() > MAX_REPORTED_ID_BYTES
                || self.plugins.len() == MAX_REPORTED_PLUGINS
                || size + len > MAX_REPORT_BYTES
            {
                omitted += names;
                continue;
            }
            size += len;
            omitted += names - 1 - plugin.replaces.len();
            self.plugins.push(plugin);
        }
        self.plugins_omitted = u32::try_from(omitted).unwrap_or(u32::MAX);
    }
}

fn is_printable(b: u8) -> bool {
    (0x20..0x7F).contains(&b)
}

/// What a node knows about a plugin on another one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PluginState {
    /// Loaded there.
    Loaded,
    /// There is no recent report, or it could not list everything.
    Unknown,
    /// Loaded there, but as a stream plugin where a one-shot plugin is
    /// needed, or the reverse.
    OtherKind,
    /// Not loaded there.
    Missing,
}

/// What this node can run and how busy it is: the source of the report it
/// gives to peers, and of its own entry in the placement of its tasks.
pub struct NodeCapabilities {
    kernel: Arc<Kernel>,
    hardware: WorkerInfo,
    task_slots: u32,
    streams: Option<Arc<StreamServer>>,
}

impl std::fmt::Debug for NodeCapabilities {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeCapabilities")
            .field("hardware", &self.hardware)
            .field("task_slots", &self.task_slots)
            .finish_non_exhaustive()
    }
}

/// `task_slots` for a node with `cpu_cores`: one per whole core, at least 1.
pub(crate) fn slots_for(cpu_cores: f32) -> u32 {
    // A float-to-int cast saturates, and gives 0 for NaN.
    (cpu_cores as u32).max(1)
}

impl NodeCapabilities {
    /// This node: its `kernel`, and `hardware` (whose `load`, round trip and
    /// bandwidth are not used).
    pub fn new(kernel: Arc<Kernel>, hardware: WorkerInfo) -> Self {
        Self {
            kernel,
            task_slots: slots_for(hardware.cpu_cores),
            hardware: WorkerInfo {
                load: 0.0,
                rtt_ms: 0,
                ..hardware
            },
            streams: None,
        }
    }

    /// How many tasks this node wants to run at once; 0 keeps one per whole
    /// core.
    #[must_use]
    pub fn with_task_slots(mut self, slots: u32) -> Self {
        if slots > 0 {
            self.task_slots = slots;
        }
        self
    }

    /// Also report the plugins of the executors added to `streams`, and its
    /// free places.
    #[must_use]
    pub fn with_streams(mut self, streams: Arc<StreamServer>) -> Self {
        self.streams = Some(streams);
        self
    }

    /// The kernel.
    pub const fn kernel(&self) -> &Arc<Kernel> {
        &self.kernel
    }

    /// The hardware and the cost of this node.
    pub const fn worker_info(&self) -> &WorkerInfo {
        &self.hardware
    }

    /// How many tasks this node wants to run at once.
    pub const fn task_slots(&self) -> u32 {
        self.task_slots
    }

    /// One-shot calls that run here now.
    pub fn running_tasks(&self) -> u32 {
        u32::try_from(self.kernel.active_invocations()).unwrap_or(u32::MAX)
    }

    /// Whether this node can run `plugin` now.
    pub fn knows(&self, plugin: &PluginId, stream: bool) -> PluginState {
        let world = |stream| if stream { "stream-plugin" } else { "plugin" };
        let added = |id: &PluginId| {
            self.streams
                .as_ref()
                .is_some_and(|s| s.added_plugins().iter().any(|(added, _)| added == id))
        };
        if self.kernel.serves(plugin, world(stream)) || (stream && added(plugin)) {
            PluginState::Loaded
        } else if self.kernel.serves(plugin, world(!stream)) || added(plugin) {
            PluginState::OtherKind
        } else {
            PluginState::Missing
        }
    }

    /// BLAKE3 of the component that answers for `plugin` here.
    pub fn component(&self, plugin: &PluginId) -> Option<[u8; 32]> {
        let added = self.streams.as_ref().and_then(|s| {
            let mut added = s.added_plugins().into_iter();
            added.find(|(id, _)| id == plugin).map(|(_, digest)| digest)
        });
        added.or_else(|| self.kernel.component(plugin))
    }

    /// The report as of now. It leaves out the plugins that never run for a
    /// peer ([`crate::host_only`]); [`NodeCapabilities::knows`], which this
    /// node uses for its own tasks, has them.
    pub fn report(&self) -> WorkerReport {
        let hw = &self.hardware;
        let mut plugins: Vec<ReportedPlugin> = self
            .kernel
            .inventory()
            .into_iter()
            .filter(|p| host_only_capability(&self.kernel, &p.id).is_none())
            .map(|p| ReportedPlugin {
                id: p.id.to_string(),
                digest: p.digest,
                stream: p.world == "stream-plugin",
                replaces: p.replaces.iter().map(ToString::to_string).collect(),
            })
            .collect();
        let mut free_stream_slots = 0;
        if let Some(streams) = &self.streams {
            free_stream_slots = streams
                .ceilings()
                .max_concurrent_streams
                .saturating_sub(streams.in_flight_len());
            plugins.extend(streams.added_plugins().into_iter().map(|(id, digest)| {
                ReportedPlugin {
                    id: id.to_string(),
                    digest,
                    stream: true,
                    replaces: Vec::new(),
                }
            }));
        }
        let mut report = WorkerReport {
            v: REPORT_VERSION,
            cpu_cores: hw.cpu_cores,
            memory_bytes: hw.memory_bytes,
            gpu: hw.gpu.as_ref().map(|gpu| ReportedGpu {
                vram_bytes: gpu.vram_min_bytes,
                backend: backend_number(gpu.backend),
            }),
            npu: hw.npu.as_ref().map(|npu| {
                npu.vendor
                    .bytes()
                    .filter(|b| is_printable(*b))
                    .take(MAX_NPU_VENDOR_BYTES)
                    .map(char::from)
                    .collect()
            }),
            cost: hw.cost,
            task_slots: self.task_slots,
            running_tasks: self.running_tasks(),
            free_stream_slots: u32::try_from(free_stream_slots).unwrap_or(u32::MAX),
            plugins: Vec::new(),
            plugins_omitted: 0,
            custom: wire_custom(&hw.custom),
        };
        report.fill(plugins);
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUBLISHER: &str = "0123456789abcdef0123456789abcdef";

    fn plugin(id: &str) -> ReportedPlugin {
        ReportedPlugin {
            id: id.to_owned(),
            digest: [0xAB; 32],
            stream: false,
            replaces: Vec::new(),
        }
    }

    fn report() -> WorkerReport {
        WorkerReport {
            v: 2,
            cpu_cores: 8.0,
            memory_bytes: 1 << 34,
            gpu: Some(ReportedGpu {
                vram_bytes: 1 << 33,
                backend: 2,
            }),
            npu: Some("apple".into()),
            cost: 1.5,
            task_slots: 8,
            running_tasks: 3,
            free_stream_slots: 64,
            plugins: vec![ReportedPlugin {
                stream: true,
                replaces: vec![format!("{PUBLISHER}/x@0.9.0")],
                ..plugin(&format!("{PUBLISHER}/x@1.0.0"))
            }],
            plugins_omitted: 2,
            custom: vec![("scanner".into(), 1.5f32.to_bits())],
        }
    }

    /// The bytes of version 2. A change here needs a new `REPORT_VERSION`.
    #[test]
    fn a_report_keeps_its_bytes() {
        let bytes = report().encode().unwrap();
        let id = hex::encode(format!("{PUBLISHER}/x@1.0.0"));
        let scanner = hex::encode("scanner");
        let old = hex::encode(format!("{PUBLISHER}/x@0.9.0"));
        assert_eq!(
            hex::encode(&bytes),
            format!(
                "02000000418080808040018080808020020105{}0000c03f080340\
                 0128{id}{}010128{old}020107{scanner}808080fe03",
                hex::encode("apple"),
                "ab".repeat(32)
            )
        );
        assert_eq!(WorkerReport::decode(&bytes).unwrap(), report());
    }

    #[test]
    fn a_newer_report_is_read_and_its_new_fields_are_ignored() {
        let mut newer = report();
        newer.v = REPORT_VERSION + 1;
        newer.gpu = Some(ReportedGpu {
            vram_bytes: 1,
            backend: 9,
        });
        let mut bytes = newer.encode().unwrap();
        bytes.extend([7, 7, 7]);
        let read = WorkerReport::decode(&bytes).unwrap();
        assert_eq!(read.plugins, newer.plugins);
        assert_eq!(read.gpu, None, "a backend this version cannot name");
    }

    #[test]
    fn bad_values_are_refused() {
        let mut trailing = report().encode().unwrap();
        trailing.push(0);
        assert!(WorkerReport::decode(&trailing).is_err());
        assert!(WorkerReport::decode(&[]).is_err());

        // Nothing is wrong with this one but its size.
        let mut big = report();
        big.plugins = (0..256)
            .map(|i| plugin(&format!("{PUBLISHER}/x@1.0.0-{i:03}{}", "a".repeat(170))))
            .collect();
        big.check().unwrap();
        let bytes = postcard::to_allocvec(&big).unwrap();
        assert!(bytes.len() > MAX_REPORT_BYTES);
        let why = WorkerReport::decode(&bytes).unwrap_err().to_string();
        assert!(why.contains("bytes, at most"), "{why}");
        assert!(big.encode().is_err());

        type Spoil = fn(&mut WorkerReport);
        let cases: [(&str, Spoil); 14] = [
            ("version", |r| r.v = 1),
            ("a NaN resource", |r| r.custom[0].1 = f32::NAN.to_bits()),
            ("a resource twice", |r| r.custom.push(r.custom[0].clone())),
            ("NaN cores", |r| r.cpu_cores = f32::NAN),
            ("negative cores", |r| r.cpu_cores = -1.0),
            ("infinite cost", |r| r.cost = f32::INFINITY),
            ("negative cost", |r| r.cost = -0.5),
            ("escape in the vendor", |r| {
                r.npu = Some("a\u{1b}[2J".into())
            }),
            ("long vendor", |r| r.npu = Some("a".repeat(65))),
            ("GPU backend", |r| {
                r.gpu = Some(ReportedGpu {
                    vram_bytes: 0,
                    backend: 5,
                })
            }),
            ("plugin id", |r| r.plugins[0].id = "../x".into()),
            ("long plugin id", |r| {
                r.plugins[0].id = format!("{PUBLISHER}/x@1.0.0-{}", "a".repeat(230))
            }),
            ("replaced ids", |r| {
                r.plugins[0].replaces = vec![format!("{PUBLISHER}/x@0.9.0"); 9]
            }),
            ("plugins", |r| {
                r.plugins = vec![plugin(&format!("{PUBLISHER}/x@1.0.0")); 257]
            }),
        ];
        for (what, spoil) in cases {
            let mut bad = report();
            spoil(&mut bad);
            let bytes = postcard::to_allocvec(&bad).unwrap();
            assert!(
                matches!(WorkerReport::decode(&bytes), Err(ReportError::Invalid(_))),
                "{what}"
            );
        }
    }

    /// Whatever is loaded, the report is one that other nodes accept, and it
    /// says when something is missing from it.
    #[test]
    fn a_report_never_exceeds_its_limits() {
        let long = "a".repeat(200);
        let many = |n: usize, version: &str| -> Vec<ReportedPlugin> {
            (0..n)
                .map(|i| plugin(&format!("{PUBLISHER}/p{i:04}@1.0.0{version}")))
                .collect()
        };
        for (plugins, kept_all) in [
            (many(MAX_REPORTED_PLUGINS, ""), true),
            (many(MAX_REPORTED_PLUGINS + 1, ""), false),
            (many(300, &format!("-{long}")), false),
        ] {
            let loaded = plugins.len();
            let mut r = report();
            r.plugins.clear();
            r.fill(plugins);
            let bytes = r.encode().expect("fits");
            assert_eq!(WorkerReport::decode(&bytes).unwrap(), r);
            assert_eq!(r.plugins.len() + r.plugins_omitted as usize, loaded);
            assert_eq!(r.plugins_omitted == 0, kept_all);
        }

        // An id that is too long, and one replaced version too many.
        let mut reloaded = plugin(&format!("{PUBLISHER}/x@1.0.0"));
        reloaded.replaces = (0..9).map(|i| format!("{PUBLISHER}/x@0.{i}.0")).collect();
        let mut r = report();
        r.plugins.clear();
        r.fill(vec![
            reloaded,
            plugin(&format!("{PUBLISHER}/y@1.0.0-{}", "a".repeat(260))),
        ]);
        assert_eq!((r.plugins.len(), r.plugins_omitted), (1, 2));
        WorkerReport::decode(&r.encode().unwrap()).unwrap();
        let absent = format!("{PUBLISHER}/z@1.0.0");
        assert_eq!(r.knows(&absent, false), PluginState::Unknown);
    }

    #[test]
    fn a_plugin_is_known_by_its_kind_and_by_the_versions_it_replaced() {
        let mut r = report();
        let id = |v: &str| format!("{PUBLISHER}/x@{v}");
        assert_eq!(r.knows(&id("1.0.0"), true), PluginState::Loaded);
        assert_eq!(r.knows(&id("0.9.0"), true), PluginState::Loaded);
        assert_eq!(r.knows(&id("1.0.0"), false), PluginState::OtherKind);
        assert_eq!(r.knows(&id("2.0.0"), true), PluginState::Unknown);
        r.plugins_omitted = 0;
        assert_eq!(r.knows(&id("2.0.0"), true), PluginState::Missing);
    }

    #[test]
    fn a_node_has_one_slot_per_whole_core() {
        for (cores, slots) in [(4.0, 4), (0.5, 1), (0.0, 1), (7.9, 7), (f32::NAN, 1)] {
            assert_eq!(slots_for(cores), slots, "{cores}");
        }
    }
}
