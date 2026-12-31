//! `entangle image dehaze`: remove haze from photos on this machine and on
//! paired machines, in one command.
//!
//! PNG and JPEG files are decoded here; camera RAW files by an external
//! converter in the OS sandbox ([`raw`]). Each image is divided into tiles
//! ([`raster`]), the tiles are processed by the `image-dehaze` plugin on the
//! machines of the job ([`workers`]), and the result is written as a PNG
//! ([`photo`]). A worker receives pixels: no file names and no metadata.

mod batch;
mod error;
mod photo;
mod raster;
mod raw;
mod workers;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Args, Subcommand};
use entangle_rpc::{Client, RpcError};
use entangle_scheduler::integrity::MAX_REPLICAS;
use entangle_scheduler::{Dispatcher, WorkerPool};
use entangle_types::peer_id::PeerId;
use entangle_types::plugin_id::PluginId;
use serde::Serialize;
use tokio::task::JoinSet;

use super::logs::escape_controls;
use crate::{config, daemon_not_running_error};
use batch::{Existing, Item, Items, Record, Records};
use error::{ImageError, Result};
use photo::{Format, Photo};
use raster::{Raster, DEFAULT_TILE_EDGE, MAX_TILE_EDGE, MIN_TILE_EDGE};
use workers::Workers;

/// Name of the plugin that does the work.
const PLUGIN: &str = "image-dehaze";

/// Tiles in work at once without `--jobs`: two per machine, so one is
/// travelling while the other is computed, up to this many.
const MAX_DEFAULT_JOBS: usize = 8;

#[derive(Args)]
pub struct ImageArgs {
    #[command(subcommand)]
    cmd: ImageCmd,
}

#[derive(Subcommand)]
enum ImageCmd {
    /// Remove haze from photos, on this machine and on paired machines.
    #[command(long_about = "\
Remove haze from photos, on this machine and on paired machines.

  entangle image dehaze photo.jpg -o clear.png
  entangle image dehaze --recursive ./photos --output-dir ./clear --resume

Reads PNG, JPEG and camera RAW files and writes PNG files. Camera RAW files
need LibRaw's `dcraw_emu` on this machine; it runs in the OS sandbox.

Every image is divided into tiles, which the `image-dehaze` plugin processes on
this machine and on every trusted peer that is reachable and has the plugin
loaded. Use --allow to choose the machines. The other machines receive pixels,
but no file names and no metadata.")]
    Dehaze(DehazeArgs),
}

#[derive(Args)]
struct DehazeArgs {
    /// Photos, or directories with --recursive.
    #[arg(required = true, value_name = "PHOTO")]
    inputs: Vec<PathBuf>,

    /// Write the result of a single photo to this file.
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,

    /// Write the results below this directory, as `<name>.dehazed.png`.
    #[arg(
        long,
        value_name = "DIR",
        conflicts_with = "output",
        required_unless_present = "output"
    )]
    output_dir: Option<PathBuf>,

    /// Process the photos in directories and everything below them.
    #[arg(short, long, conflicts_with = "output")]
    recursive: bool,

    /// Keep results that are finished and up to date, process the rest.
    #[arg(long, conflicts_with = "output")]
    resume: bool,

    /// Peer id (hex) of a machine that may process tiles; repeat for more.
    /// This machine only takes part if its id is among them. Default: this
    /// machine and all trusted peers.
    #[arg(long = "allow", value_name = "PEER")]
    allow: Vec<String>,

    /// Have every tile processed by this many different machines, and accept
    /// it only if most of them agree. The scheduler chooses the machines. A
    /// photo fails if fewer take part; a machine that fails does not count.
    #[arg(long, value_name = "N", conflicts_with = "allow",
          value_parser = clap::value_parser!(u8).range(2..=i64::from(MAX_REPLICAS)))]
    replicas: Option<u8>,

    /// Id of the image-dehaze plugin. Default: the one that is loaded.
    #[arg(long, value_name = "ID")]
    plugin: Option<PluginId>,

    /// Tiles in work at once. Default: two per machine, at most 8. Each takes
    /// about 60 MiB of memory here and in the daemon at the default tile size.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=64))]
    jobs: Option<u32>,

    /// Longest side of a tile in pixels.
    #[arg(long, default_value_t = DEFAULT_TILE_EDGE,
          value_parser = clap::value_parser!(u32).range(i64::from(MIN_TILE_EDGE)..=i64::from(MAX_TILE_EDGE)))]
    tile_edge: u32,

    /// Time for one tile on one machine, in milliseconds.
    #[arg(long, default_value_t = 30_000, value_parser = clap::value_parser!(u64).range(1..=300_000))]
    timeout_ms: u64,

    /// Path of `dcraw_emu` for camera RAW files. Default: the one on PATH.
    #[arg(long, value_name = "FILE")]
    raw_converter: Option<PathBuf>,

    /// `--allow-local` only: the signed package of the plugin.
    /// Default: `~/.entangle/plugins/image-dehaze`.
    #[arg(long, value_name = "DIR")]
    plugin_dir: Option<PathBuf>,

    /// Print one JSON object per photo, and one for the whole job.
    #[arg(long)]
    json: bool,
}

pub async fn run(args: ImageArgs) -> anyhow::Result<()> {
    match args.cmd {
        ImageCmd::Dehaze(args) => dehaze(args).await,
    }
}

/// The last line of `--json`.
#[derive(Default, Serialize)]
struct Summary {
    processed: usize,
    resumed: usize,
    failed: usize,
    /// Photos not tried, because no machine was left.
    not_started: usize,
    /// Files in the directories that are not photos.
    skipped: usize,
}

struct Job {
    workers: Arc<Workers>,
    jobs: usize,
    tile_edge: u32,
    resume: bool,
    raw_converter: Option<PathBuf>,
    /// `None` with `--output`.
    records: Option<Records>,
}

async fn dehaze(args: DehazeArgs) -> anyhow::Result<()> {
    // The file arguments first: a wrong one should not wait for the daemon.
    let Items { items, skipped } = match (&args.output, &args.output_dir) {
        (Some(output), _) => single(&args.inputs, output)?,
        (None, Some(dir)) => batch::collect(&args.inputs, args.recursive, dir)?,
        // clap requires one of them.
        (None, None) => anyhow::bail!("give --output or --output-dir"),
    };
    // One missing program would fail every RAW photo of the job.
    let raw_converter = if items.iter().any(|i| raw::is_raw(&i.input)) {
        Some(raw::find_converter(args.raw_converter.as_deref())?)
    } else {
        None
    };
    let workers = connect(&args).await?;
    let job = Job {
        jobs: args.jobs.map_or_else(
            || (2 * workers.count()).min(MAX_DEFAULT_JOBS),
            |n| n as usize,
        ),
        workers: Arc::new(workers),
        tile_edge: args.tile_edge,
        resume: args.resume,
        raw_converter,
        records: args.output_dir.as_deref().map(Records::open).transpose()?,
    };

    let mut summary = Summary {
        skipped,
        ..Summary::default()
    };
    for (index, item) in items.iter().enumerate() {
        if job.workers.all_gave_up() {
            summary.not_started = items.len() - index;
            break;
        }
        let started = Instant::now();
        match job.process(item).await {
            Ok((record, resumed)) => {
                let status = if resumed {
                    summary.resumed += 1;
                    "resumed"
                } else {
                    summary.processed += 1;
                    "processed"
                };
                report(args.json, status, item, &record, started.elapsed())?;
            }
            Err(e) => {
                summary.failed += 1;
                let input = item.input.to_string_lossy();
                if args.json {
                    print_json(&serde_json::json!({
                        "status": "failed", "input": input, "error": e.to_string(),
                    }))?;
                } else {
                    eprintln!(
                        "failed: {}: {}",
                        escape_controls(&input),
                        escape_controls(&e.to_string())
                    );
                }
            }
        }
    }
    if args.json {
        print_json(&serde_json::json!({ "status": "summary", "summary": summary }))?;
    } else if items.len() > 1 {
        println!(
            "{} processed, {} up to date, {} failed, {} not started, {} other files skipped",
            summary.processed,
            summary.resumed,
            summary.failed,
            summary.not_started,
            summary.skipped
        );
    }
    let missing = summary.failed + summary.not_started;
    if missing > 0 {
        return Err(ImageError::Incomplete {
            failed: missing,
            total: items.len(),
        }
        .into());
    }
    Ok(())
}

fn print_json(value: &impl Serialize) -> anyhow::Result<()> {
    let mut out = std::io::stdout().lock();
    // The conversion gives back the error of the write itself.
    let written = serde_json::to_writer(&mut out, value).map_err(std::io::Error::from);
    crate::output::written(written.and_then(|()| writeln!(out)))
}

fn report(
    json: bool,
    status: &str,
    item: &Item,
    record: &Record,
    elapsed: Duration,
) -> anyhow::Result<()> {
    if json {
        #[derive(Serialize)]
        struct Row<'a> {
            status: &'a str,
            elapsed_ms: u64,
            #[serde(flatten)]
            record: &'a Record,
        }
        return print_json(&Row {
            status,
            elapsed_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
            record,
        });
    }
    println!(
        "{status}: {} ({} x {}, {} tile(s) on {} machine(s), {:.1} s)",
        escape_controls(&item.output.to_string_lossy()),
        record.width,
        record.height,
        record.workers.values().sum::<usize>(),
        record.workers.len(),
        elapsed.as_secs_f64()
    );
    Ok(())
}

/// The one photo of `--output`.
fn single(inputs: &[PathBuf], output: &Path) -> Result<Items> {
    let [input] = inputs else {
        return Err(ImageError::Input(
            "--output takes the result of one photo; use --output-dir for more".into(),
        ));
    };
    if std::fs::symlink_metadata(output).is_ok() {
        return Err(ImageError::OutputExists {
            path: output.to_owned(),
            reason: "already exists and is not replaced".into(),
        });
    }
    let meta = std::fs::metadata(input).map_err(ImageError::io(input))?;
    if meta.is_dir() {
        return Err(ImageError::Input(format!(
            "{} is a directory; use --recursive and --output-dir",
            input.display()
        )));
    }
    Ok(Items::one(input.clone(), output.to_owned()))
}

/// Find the plugin and the machines.
async fn connect(args: &DehazeArgs) -> anyhow::Result<Workers> {
    if let Some(id) = args.plugin.as_ref().filter(|id| id.name != PLUGIN) {
        return Err(ImageError::Plugin(format!("--plugin {id} is not a build of {PLUGIN}")).into());
    }
    let mut allow = Vec::new();
    for id in &args.allow {
        let id = PeerId::from_hex(id)
            .map_err(|e| ImageError::Input(format!("--allow {id}: {e}")))?
            .to_hex();
        if !allow.contains(&id) {
            allow.push(id);
        }
    }

    let client = Client::new(Client::default_socket());
    let loaded = match client.plugins_list().await {
        Ok(list) => list.plugins,
        Err(RpcError::DaemonNotRunning(_)) if super::plugins::allow_local() => {
            if !allow.is_empty() || args.replicas.is_some() {
                return Err(ImageError::Input(
                    "--allow and --replicas need the daemon: without it, only this machine works"
                        .into(),
                )
                .into());
            }
            return in_process(args).await;
        }
        Err(RpcError::DaemonNotRunning(_)) => return Err(daemon_not_running_error()),
        Err(e) => return Err(e.into()),
    };
    let plugin = choose_plugin(args.plugin.as_ref(), &loaded)?;
    if let Some(replicas) = args.replicas {
        return Ok(Workers::replicated(
            client,
            plugin,
            args.timeout_ms,
            replicas,
        ));
    }
    let local = client.mesh_status().await?.local_peer_id;
    let peers = if allow.is_empty() {
        // Peers that are not reachable now fail at their first tile, which
        // then goes to another machine.
        let trusted = client.mesh_peers().await?.peers.into_iter();
        std::iter::once(local.clone())
            .chain(trusted.filter(|p| p.trusted).map(|p| p.peer_id))
            .collect()
    } else {
        allow
    };
    Ok(Workers::spread(
        client,
        plugin,
        args.timeout_ms,
        local,
        peers,
    ))
}

/// The plugin to use out of those the daemon has loaded.
fn choose_plugin(wanted: Option<&PluginId>, loaded: &[String]) -> Result<PluginId> {
    let candidates: Vec<PluginId> = loaded
        .iter()
        .filter_map(|id| id.parse().ok())
        .filter(|id: &PluginId| id.name == PLUGIN && wanted.is_none_or(|w| w == id))
        .collect();
    match (candidates.as_slice(), wanted) {
        ([one], _) => Ok(one.clone()),
        ([], Some(id)) => Err(ImageError::Plugin(format!(
            "{id} is not loaded in the daemon; load it with `entangle plugins load <DIR>`"
        ))),
        ([], None) => Err(ImageError::Plugin(format!(
            "no {PLUGIN} plugin is loaded in the daemon. Build it with `entangle plugins build \
             plugins/{PLUGIN}` and load it with `entangle plugins load`, here and on each worker"
        ))),
        (several, _) => Err(ImageError::Plugin(format!(
            "several {PLUGIN} plugins are loaded; choose one with --plugin: {}",
            several
                .iter()
                .map(PluginId::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

/// `--allow-local` without a daemon: load the package into this process.
async fn in_process(args: &DehazeArgs) -> anyhow::Result<Workers> {
    let dir = args
        .plugin_dir
        .clone()
        .unwrap_or_else(|| config::entangle_dir().join("plugins").join(PLUGIN));
    if !dir.is_dir() {
        return Err(ImageError::Plugin(format!(
            "--allow-local needs the signed package of {PLUGIN}: pass --plugin-dir <DIR> \
             (looked in {})",
            dir.display()
        ))
        .into());
    }
    let kernel = Arc::new(super::compute::build_kernel()?);
    let plugin = kernel
        .load_plugin_from_dir(&dir)
        .await
        .map_err(|e| anyhow::anyhow!("loading plugin from {}: {e}", dir.display()))?;
    if plugin.name != PLUGIN || args.plugin.as_ref().is_some_and(|id| *id != plugin) {
        return Err(ImageError::Plugin(format!(
            "the package in {} holds {plugin}, not the wanted {PLUGIN}",
            dir.display()
        ))
        .into());
    }
    let local = PeerId::from_public_key_bytes(&[0; 32]);
    let dispatcher = Dispatcher::new(WorkerPool::new(), kernel, local);
    Ok(Workers::in_process(dispatcher, plugin, args.timeout_ms))
}

impl Job {
    /// Process one photo. `true` when an up-to-date result was kept.
    async fn process(&self, item: &Item) -> Result<(Record, bool)> {
        let (source, mode) = item.read()?;
        let source_name = item.source()?;
        let input_blake3 = blake3::hash(&source).to_hex().to_string();
        let plugin = self.workers.plugin.to_string();
        let mut outdated = None;
        if let Some(records) = &self.records {
            match records.existing(item, self.resume, &plugin, &source_name, &input_blake3)? {
                Existing::UpToDate(record) => return Ok((*record, true)),
                Existing::Outdated(record) => outdated = Some(record),
                Existing::Missing => {}
            }
        }

        let photo = match self
            .raw_converter
            .as_ref()
            .filter(|_| raw::is_raw(&item.input))
        {
            Some(converter) => {
                let (converter, input) = (converter.clone(), item.input.clone());
                blocking(move || raw::develop(&converter, &source, &input).map(Photo::developed))
                    .await?
            }
            None => blocking(move || Photo::decode(&source)).await?,
        };
        let Photo { raster, format } = photo;
        let size = (raster.width, raster.height);
        let format = Arc::new(format);
        let (clear, workers) = self.render(raster, Arc::clone(&format)).await?;
        let result = blocking(move || format.encode_png(&clear)).await?;

        let record = Record::new(
            plugin,
            item,
            source_name,
            input_blake3,
            &result,
            size,
            workers,
        );
        match &self.records {
            Some(records) => records.store(item, &record, &result, mode, outdated.as_deref())?,
            None => batch::write_result(item, &result, mode)?,
        }
        Ok((record, false))
    }

    /// Have all tiles processed; the result and the tiles per machine.
    async fn render(
        &self,
        raster: Raster,
        format: Arc<Format>,
    ) -> Result<(Raster, BTreeMap<String, usize>)> {
        let mut clear = Raster::new(raster.width, raster.height, vec![0; raster.samples.len()])?;
        let raster = Arc::new(raster);
        let source = Arc::clone(&raster);
        let atmosphere = blocking(move || Ok(source.atmosphere(format.alpha()))).await?;
        let mut counts = BTreeMap::new();
        // Dropped on the first error, which ends the tiles still in work.
        let mut active = JoinSet::new();
        let mut waiting = raster.tiles(self.tile_edge).into_iter();
        loop {
            while active.len() < self.jobs {
                let Some(tile) = waiting.next() else { break };
                let (raster, workers) = (Arc::clone(&raster), Arc::clone(&self.workers));
                active.spawn(async move {
                    let request = blocking(move || raster.tile_request(&tile, atmosphere)).await?;
                    let done = workers.process(tile, request).await?;
                    Ok::<_, ImageError>((tile, done))
                });
            }
            let Some(finished) = active.join_next().await else {
                return Ok((clear, counts));
            };
            let (tile, done) =
                finished.map_err(|_| ImageError::BadTile("a tile task failed".into()))??;
            clear.put(&tile, &done.samples);
            *counts.entry(done.peer).or_insert(0) += 1;
        }
    }
}

/// Run `work` on a thread for blocking work. A panic in it, for example of an
/// image decoder on a damaged file, is an error of this photo only.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|_| Err(ImageError::Decode("processing it failed".into())))
}
