//! The flags that say what a task needs, for `compute dispatch` and
//! `compute stream`.

use clap::Args;
use entangle_types::resource::{GpuBackend, GpuRequirement, ResourceSpec};

/// What the node that runs the task must have.
#[derive(Args, Clone, Debug, Default)]
pub struct ResourceArgs {
    /// Required CPU cores (fractional; 0 = no requirement).
    #[arg(long, default_value_t = 0.0, value_parser = parse_cpu_cores, allow_negative_numbers = true)]
    pub cpu_cores: f32,

    /// Required host memory in bytes (0 = no requirement).
    #[arg(long, default_value_t = 0)]
    pub memory_bytes: u64,

    /// Require a GPU (any backend).
    #[arg(long)]
    pub gpu: bool,

    /// Minimum GPU VRAM required in mebibytes (0 = no requirement).
    #[arg(long, default_value_t = 0)]
    pub gpu_vram_min_mib: u64,

    /// Require a GPU with this backend: any, metal, cuda, vulkan or rocm.
    #[arg(long)]
    pub gpu_backend: Option<GpuBackend>,

    /// Require an NPU of this vendor, or `any`.
    #[arg(long, value_name = "VENDOR")]
    pub npu: Option<String>,

    /// Network bandwidth the task wants, in bits per second. A node with less
    /// is chosen later, not left out; nodes do not measure it yet.
    #[arg(long, default_value_t = 0, value_name = "BITS")]
    pub network_bps: u64,

    /// Require this much of a custom resource, which the operator of a node
    /// declares in `[compute.resources]`. May be repeated.
    #[arg(long = "resource", value_name = "NAME=AMOUNT", value_parser = parse_custom)]
    pub resources: Vec<(String, f32)>,
}

impl ResourceArgs {
    /// The resources that the flags ask for.
    pub fn spec(&self) -> anyhow::Result<ResourceSpec> {
        let vram_min_bytes = gpu_vram_min_bytes(self.gpu_vram_min_mib)?;
        let mut spec = ResourceSpec {
            cpu_cores: self.cpu_cores,
            memory_bytes: self.memory_bytes,
            gpu: (self.gpu || vram_min_bytes > 0 || self.gpu_backend.is_some()).then(|| {
                GpuRequirement {
                    vram_min_bytes,
                    backend: self.gpu_backend.unwrap_or(GpuBackend::Any),
                }
            }),
            npu: self.npu.as_deref().map(entangle_bin::compute_rpc::npu),
            network_bandwidth_bps: self.network_bps,
            ..ResourceSpec::default()
        };
        for (name, amount) in &self.resources {
            if spec.custom.insert(name.clone(), *amount).is_some() {
                anyhow::bail!("ENTANGLE-E0605: --resource {name} is given twice");
            }
        }
        spec.validate()?;
        Ok(spec)
    }
}

/// `--cpu-cores`: a finite number, 0 or more. `f32` also parses `nan`,
/// `inf` and negative numbers.
fn parse_cpu_cores(s: &str) -> Result<f32, String> {
    match s.parse::<f32>() {
        Ok(n) if n.is_finite() && n >= 0.0 => Ok(n),
        _ => Err("ENTANGLE-E0605: must be a finite number, 0 or more".to_owned()),
    }
}

/// `--resource name=amount`.
fn parse_custom(s: &str) -> Result<(String, f32), String> {
    let (name, amount) = s
        .split_once('=')
        .ok_or("ENTANGLE-E0605: expected <name>=<amount>")?;
    Ok((name.to_owned(), parse_cpu_cores(amount)?))
}

/// `--gpu-vram-min-mib` in bytes.
fn gpu_vram_min_bytes(mib: u64) -> anyhow::Result<u64> {
    mib.checked_mul(1024 * 1024).ok_or_else(|| {
        anyhow::anyhow!(
            "ENTANGLE-E0605: --gpu-vram-min-mib {mib} is more bytes than fit in 64 bits"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser as _;

    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        a: ResourceArgs,
    }

    fn spec(argv: &[&str]) -> anyhow::Result<ResourceSpec> {
        let argv = std::iter::once("x").chain(argv.iter().copied());
        Cli::try_parse_from(argv)?.a.spec()
    }

    #[test]
    fn numbers_out_of_range_are_refused() {
        for bad in ["nan", "NaN", "inf", "-inf", "-1", "-0.5", "1e39", "two"] {
            for flag in ["--cpu-cores=", "--resource=x="] {
                let flag = format!("{flag}{bad}");
                let err = spec(&[&flag]).expect_err(&flag).to_string();
                assert!(err.contains("ENTANGLE-E0605"), "{flag}: {err}");
            }
        }
        assert_eq!(spec(&["--cpu-cores", "0"]).unwrap().cpu_cores, 0.0);
        assert_eq!(spec(&["--cpu-cores", "2.5"]).unwrap().cpu_cores, 2.5);
        for (argv, code) in [
            (&["--gpu-vram-min-mib", "18446744073709551615"][..], "E0605"),
            (&["--resource", "x=1", "--resource", "x=2"], "E0605"),
            (&["--resource", "x"], "E0605"),
            (&["--resource", "A b=1"], "E0218"),
            (&["--gpu-backend", "opencl"], "E0218"),
        ] {
            let err = spec(argv).unwrap_err().to_string();
            assert!(err.contains(code), "{argv:?}: {err}");
        }
    }

    #[test]
    fn every_flag_is_in_the_specification() {
        assert_eq!(spec(&[]).unwrap(), ResourceSpec::default());
        let got = spec(&[
            "--cpu-cores=2",
            "--memory-bytes=3",
            "--gpu-backend=vulkan",
            "--gpu-vram-min-mib=4",
            "--npu=any",
            "--network-bps=5",
            "--resource=scanner=1",
            "--resource=licence=0.5",
        ])
        .unwrap();
        let want = ResourceSpec {
            cpu_cores: 2.0,
            memory_bytes: 3,
            gpu: Some(GpuRequirement {
                vram_min_bytes: 4 << 20,
                backend: GpuBackend::Vulkan,
            }),
            npu: Some(entangle_bin::compute_rpc::npu("any")),
            network_bandwidth_bps: 5,
            custom: [("scanner".to_owned(), 1.0), ("licence".to_owned(), 0.5)].into(),
        };
        assert_eq!(got, want);
        for flags in [
            &["--gpu"][..],
            &["--gpu-backend=any"],
            &["--gpu-vram-min-mib=1"],
        ] {
            let gpu = spec(flags).unwrap().gpu.expect("a GPU");
            assert_eq!(gpu.backend, GpuBackend::Any);
        }
    }
}
