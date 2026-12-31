//! [`ResourceSpec`] and related types describing compute-resource requirements.

use std::collections::BTreeMap;

/// The most custom resources one task or one node names.
pub const MAX_CUSTOM_RESOURCES: usize = 16;
/// The longest name of a custom resource, in bytes.
pub const MAX_CUSTOM_NAME_BYTES: usize = 64;
/// The longest NPU vendor name, in bytes.
pub const MAX_NPU_VENDOR_BYTES: usize = 64;

/// Hardware GPU acceleration backend.
#[derive(Copy, Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GpuBackend {
    /// Apple Metal.
    Metal,
    /// NVIDIA CUDA.
    Cuda,
    /// Khronos Vulkan.
    Vulkan,
    /// AMD ROCm.
    Rocm,
    /// Accept any available backend.
    Any,
}

impl GpuBackend {
    /// Every backend.
    pub const ALL: [Self; 5] = [Self::Metal, Self::Cuda, Self::Vulkan, Self::Rocm, Self::Any];

    /// The name of the backend, as [`FromStr`](std::str::FromStr) reads it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Metal => "metal",
            Self::Cuda => "cuda",
            Self::Vulkan => "vulkan",
            Self::Rocm => "rocm",
            Self::Any => "any",
        }
    }
}

impl std::str::FromStr for GpuBackend {
    type Err = ResourceSpecError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|b| b.as_str() == s)
            .ok_or_else(|| {
                ResourceSpecError(format!(
                    "{s:?} is not a GPU backend (any, metal, cuda, vulkan or rocm)"
                ))
            })
    }
}

/// Minimum GPU requirements for a task.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct GpuRequirement {
    /// Minimum required video RAM in bytes.
    pub vram_min_bytes: u64,
    /// Required GPU compute backend.
    pub backend: GpuBackend,
}

/// Minimum NPU requirements for a task.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct NpuRequirement {
    /// NPU vendor string (e.g. `"apple"`, `"qualcomm"`); empty in a task
    /// means any vendor.
    pub vendor: String,
}

/// Compute and memory resource requirements for a task.
///
/// All fields are optional minimums; zero/`None` means "no requirement".
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ResourceSpec {
    /// Number of logical CPU cores required (fractional cores allowed).
    pub cpu_cores: f32,
    /// GPU requirement, if any.
    pub gpu: Option<GpuRequirement>,
    /// NPU requirement, if any.
    pub npu: Option<NpuRequirement>,
    /// Minimum host memory in bytes.
    pub memory_bytes: u64,
    /// Required network bandwidth in bits per second.
    pub network_bandwidth_bps: u64,
    /// Custom resources: how much of each a node must offer. The operator of
    /// a node declares what it offers; running tasks do not reduce it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub custom: BTreeMap<String, f32>,
}

impl ResourceSpec {
    /// Check the numbers and names against the limits of this module.
    pub fn validate(&self) -> Result<(), ResourceSpecError> {
        if !is_amount(self.cpu_cores) {
            return Err(ResourceSpecError::amount("cpu_cores", self.cpu_cores));
        }
        if let Some(npu) = &self.npu {
            if npu.vendor.len() > MAX_NPU_VENDOR_BYTES {
                return Err(ResourceSpecError(format!(
                    "the NPU vendor name has {} bytes, at most {MAX_NPU_VENDOR_BYTES} are possible",
                    npu.vendor.len()
                )));
            }
        }
        validate_custom(&self.custom)
    }
}

/// Whether `value` can be an amount of a resource: finite and not negative.
pub fn is_amount(value: f32) -> bool {
    value.is_finite() && value >= 0.0
}

/// Whether `name` can name a custom resource: 1 to 64 characters of
/// `[a-z0-9._-]`.
pub fn is_custom_name(name: &str) -> bool {
    (1..=MAX_CUSTOM_NAME_BYTES).contains(&name.len())
        && name
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

/// Check a map of custom resources, of a task or of a node.
pub fn validate_custom(custom: &BTreeMap<String, f32>) -> Result<(), ResourceSpecError> {
    if custom.len() > MAX_CUSTOM_RESOURCES {
        return Err(ResourceSpecError(format!(
            "{} custom resources given, at most {MAX_CUSTOM_RESOURCES} are possible",
            custom.len()
        )));
    }
    for (name, &value) in custom {
        if !is_custom_name(name) {
            return Err(ResourceSpecError(format!(
                "{:?} cannot name a custom resource (1 to {MAX_CUSTOM_NAME_BYTES} characters of \
                 a-z, 0-9, '.', '_' and '-')",
                name.chars().take(MAX_CUSTOM_NAME_BYTES).collect::<String>()
            )));
        }
        if !is_amount(value) {
            return Err(ResourceSpecError::amount(name, value));
        }
    }
    Ok(())
}

/// A task or a node states its resources, or its preferred nodes, wrongly.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("ENTANGLE-E0218: {0}")]
pub struct ResourceSpecError(String);

impl ResourceSpecError {
    /// An error with this explanation.
    pub fn new(why: impl Into<String>) -> Self {
        Self(why.into())
    }

    fn amount(name: &str, value: f32) -> Self {
        Self(format!(
            "resource {name}: {value} is not a finite number of at least 0"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_all_zero() {
        let r = ResourceSpec::default();
        assert_eq!(r.cpu_cores, 0.0);
        assert_eq!(r.memory_bytes, 0);
        assert!(r.gpu.is_none());
        assert!(r.npu.is_none());
        assert_eq!(r.validate(), Ok(()));
    }

    #[test]
    fn a_backend_is_read_by_its_serialized_name() {
        for backend in GpuBackend::ALL {
            assert_eq!(backend.as_str().parse(), Ok(backend));
            let json = serde_json::to_string(&backend).unwrap();
            assert_eq!(json, format!("{:?}", backend.as_str()));
        }
        assert!("CUDA".parse::<GpuBackend>().is_err());
    }

    #[test]
    fn numbers_names_and_counts_out_of_range_are_refused() {
        let with = |name: &str, value: f32| ResourceSpec {
            custom: [(name.to_owned(), value)].into(),
            ..ResourceSpec::default()
        };
        assert_eq!(with("lab.scanner-2_a", 1.5).validate(), Ok(()));
        assert_eq!(with(&"a".repeat(64), 0.0).validate(), Ok(()));
        for bad in [
            with("x", f32::NAN),
            with("x", f32::INFINITY),
            with("x", -1.0),
            with("", 1.0),
            with("Scanner", 1.0),
            with("a b", 1.0),
            with(&"a".repeat(65), 1.0),
            ResourceSpec {
                cpu_cores: f32::NAN,
                ..ResourceSpec::default()
            },
            ResourceSpec {
                cpu_cores: -0.5,
                ..ResourceSpec::default()
            },
            ResourceSpec {
                npu: Some(NpuRequirement {
                    vendor: "v".repeat(65),
                }),
                ..ResourceSpec::default()
            },
            ResourceSpec {
                custom: (0..17).map(|i| (format!("r{i}"), 1.0)).collect(),
                ..ResourceSpec::default()
            },
        ] {
            let text = bad.validate().expect_err("refused").to_string();
            assert!(text.starts_with("ENTANGLE-E0218"), "{text}");
        }
        let full = ResourceSpec {
            custom: (0..16).map(|i| (format!("r{i}"), 1.0)).collect(),
            ..ResourceSpec::default()
        };
        assert_eq!(full.validate(), Ok(()));
    }
}
