//! The resource specification of a task as it travels in a frame.
//!
//! [`WireResources`] has fields of its own, so that a change of
//! [`ResourceSpec`] cannot change the frame. Numbers travel as their bits,
//! because the frames are compared for equality.
//!
//! Every limit is checked **while the frame is decoded**: a list that is too
//! long is given up at its first surplus entry and a long string before it is
//! copied, so a large frame cannot become a much larger value before the
//! capability token of the request has been looked at.

use std::collections::BTreeMap;
use std::fmt;

use entangle_types::resource::{
    is_amount, is_custom_name, GpuBackend, GpuRequirement, NpuRequirement, ResourceSpec,
    MAX_CUSTOM_NAME_BYTES, MAX_CUSTOM_RESOURCES, MAX_NPU_VENDOR_BYTES,
};
use serde::de::{Deserializer, Error as _, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

/// GPU backends by their number in a frame and in a report.
pub(crate) const BACKENDS: [GpuBackend; 5] = [
    GpuBackend::Any,
    GpuBackend::Metal,
    GpuBackend::Cuda,
    GpuBackend::Vulkan,
    GpuBackend::Rocm,
];

/// The number of `backend` in [`BACKENDS`].
pub(crate) const fn backend_number(backend: GpuBackend) -> u8 {
    match backend {
        GpuBackend::Any => 0,
        GpuBackend::Metal => 1,
        GpuBackend::Cuda => 2,
        GpuBackend::Vulkan => 3,
        GpuBackend::Rocm => 4,
    }
}

/// A [`ResourceSpec`] in a frame. A decoded value keeps the limits of
/// [`ResourceSpec::validate`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireResources {
    /// CPU cores, as the bits of an `f32`.
    #[serde(deserialize_with = "amount")]
    cpu_cores: u32,
    memory_bytes: u64,
    network_bandwidth_bps: u64,
    /// Video memory, and the backend by its number in [`BACKENDS`].
    #[serde(deserialize_with = "gpu")]
    gpu: Option<(u64, u8)>,
    /// Vendor; empty for any.
    #[serde(deserialize_with = "vendor")]
    npu: Option<String>,
    /// Names, strictly ascending, and amounts as the bits of an `f32`.
    #[serde(deserialize_with = "custom")]
    custom: Vec<(String, u32)>,
}

impl From<&ResourceSpec> for WireResources {
    fn from(spec: &ResourceSpec) -> Self {
        Self {
            cpu_cores: spec.cpu_cores.to_bits(),
            memory_bytes: spec.memory_bytes,
            network_bandwidth_bps: spec.network_bandwidth_bps,
            gpu: spec
                .gpu
                .as_ref()
                .map(|gpu| (gpu.vram_min_bytes, backend_number(gpu.backend))),
            npu: spec.npu.as_ref().map(|npu| npu.vendor.clone()),
            custom: wire_custom(&spec.custom),
        }
    }
}

impl WireResources {
    /// The specification for the checks of the executor.
    pub fn to_spec(&self) -> ResourceSpec {
        ResourceSpec {
            cpu_cores: f32::from_bits(self.cpu_cores),
            memory_bytes: self.memory_bytes,
            network_bandwidth_bps: self.network_bandwidth_bps,
            gpu: self.gpu.map(|(vram_min_bytes, backend)| GpuRequirement {
                vram_min_bytes,
                // The decoder refuses other numbers.
                backend: BACKENDS
                    .get(usize::from(backend))
                    .copied()
                    .unwrap_or(GpuBackend::Any),
            }),
            npu: self.npu.clone().map(|vendor| NpuRequirement { vendor }),
            custom: self
                .custom
                .iter()
                .map(|(name, bits)| (name.clone(), f32::from_bits(*bits)))
                .collect(),
        }
    }

    /// Whether a GPU is asked for.
    pub const fn requests_gpu(&self) -> bool {
        self.gpu.is_some()
    }

    /// The bytes that are bound into the capability token and into the
    /// signatures of a stream: every field, numbers big endian, every string
    /// after its length.
    pub fn canonical(&self) -> Vec<u8> {
        // Without `..`, so that a new field cannot be left unbound.
        let Self {
            cpu_cores,
            memory_bytes,
            network_bandwidth_bps,
            gpu,
            npu,
            custom,
        } = self;
        let mut out = Vec::with_capacity(64);
        out.extend(cpu_cores.to_be_bytes());
        out.extend(memory_bytes.to_be_bytes());
        out.extend(network_bandwidth_bps.to_be_bytes());
        match gpu {
            None => out.push(0),
            Some((vram, backend)) => {
                out.push(1);
                out.extend(vram.to_be_bytes());
                out.push(*backend);
            }
        }
        let string = |out: &mut Vec<u8>, s: &str| {
            // Every string here is far below 4 GiB.
            out.extend(u32::try_from(s.len()).unwrap_or(u32::MAX).to_be_bytes());
            out.extend(s.as_bytes());
        };
        match npu {
            None => out.push(0),
            Some(vendor) => {
                out.push(1);
                string(&mut out, vendor);
            }
        }
        out.extend(
            u32::try_from(custom.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for (name, bits) in custom {
            string(&mut out, name);
            out.extend(bits.to_be_bytes());
        }
        out
    }
}

/// `custom` in the form of [`WireResources`] and of a report.
pub(crate) fn wire_custom(custom: &BTreeMap<String, f32>) -> Vec<(String, u32)> {
    custom
        .iter()
        .map(|(name, value)| (name.clone(), value.to_bits()))
        .collect()
}

fn amount<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    let bits = u32::deserialize(d)?;
    if is_amount(f32::from_bits(bits)) {
        Ok(bits)
    } else {
        Err(D::Error::custom("not a finite number of at least 0"))
    }
}

fn gpu<'de, D: Deserializer<'de>>(d: D) -> Result<Option<(u64, u8)>, D::Error> {
    let gpu = Option::<(u64, u8)>::deserialize(d)?;
    match gpu {
        Some((_, backend)) if usize::from(backend) >= BACKENDS.len() => {
            Err(D::Error::custom("unknown GPU backend"))
        }
        gpu => Ok(gpu),
    }
}

fn vendor<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(Option::<ShortText<MAX_NPU_VENDOR_BYTES>>::deserialize(d)?.map(|t| t.0))
}

/// A string of at most `MAX` bytes. A longer one is not copied.
struct ShortText<const MAX: usize>(String);

impl<'de, const MAX: usize> Deserialize<'de> for ShortText<MAX> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Text<const MAX: usize>;
        impl<const MAX: usize> Visitor<'_> for Text<MAX> {
            type Value = ShortText<MAX>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a string of at most {MAX} bytes")
            }
            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Self::Value, E> {
                if s.len() > MAX {
                    return Err(E::custom("string too long"));
                }
                Ok(ShortText(s.to_owned()))
            }
        }
        d.deserialize_str(Text::<MAX>)
    }
}

/// Reads custom resources: at most [`MAX_CUSTOM_RESOURCES`], names strictly
/// ascending, amounts finite and not negative.
pub(crate) fn custom<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<(String, u32)>, D::Error> {
    struct Entries;
    impl<'de> Visitor<'de> for Entries {
        type Value = Vec<(String, u32)>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "at most {MAX_CUSTOM_RESOURCES} custom resources")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            // Not `size_hint`: the peer chose it.
            let mut out: Vec<(String, u32)> = Vec::new();
            while let Some((name, bits)) =
                seq.next_element::<(ShortText<MAX_CUSTOM_NAME_BYTES>, u32)>()?
            {
                if out.len() == MAX_CUSTOM_RESOURCES {
                    return Err(A::Error::custom("too many custom resources"));
                }
                if !is_custom_name(&name.0) || !is_amount(f32::from_bits(bits)) {
                    return Err(A::Error::custom("bad custom resource"));
                }
                if out.last().is_some_and(|(last, _)| *last >= name.0) {
                    return Err(A::Error::custom("custom resources are not in order"));
                }
                out.push((name.0, bits));
            }
            Ok(out)
        }
    }
    d.deserialize_seq(Entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full() -> ResourceSpec {
        ResourceSpec {
            cpu_cores: 2.5,
            memory_bytes: 3,
            network_bandwidth_bps: 4,
            gpu: Some(GpuRequirement {
                vram_min_bytes: 5,
                backend: GpuBackend::Rocm,
            }),
            npu: Some(NpuRequirement { vendor: "x".into() }),
            custom: [("a".to_owned(), 1.0), ("b".to_owned(), 0.5)].into(),
        }
    }

    fn decode(value: &impl Serialize) -> Result<WireResources, postcard::Error> {
        postcard::from_bytes(&postcard::to_allocvec(value).unwrap())
    }

    /// The layout of [`WireResources`], without its checks.
    type Raw = (
        u32,
        u64,
        u64,
        Option<(u64, u8)>,
        Option<String>,
        Vec<(String, u32)>,
    );

    fn raw() -> Raw {
        (0, 0, 0, None, None, Vec::new())
    }

    #[test]
    fn a_specification_survives_the_frame() {
        for spec in [ResourceSpec::default(), full()] {
            let wire = WireResources::from(&spec);
            assert_eq!(decode(&wire).unwrap(), wire);
            assert_eq!(wire.to_spec(), spec);
        }
        for (number, backend) in BACKENDS.iter().enumerate() {
            assert_eq!(usize::from(backend_number(*backend)), number);
        }
    }

    #[test]
    fn values_out_of_range_do_not_decode() {
        assert_eq!(decode(&raw()).unwrap(), WireResources::default());
        let one = 1f32.to_bits();
        let entry = |n: usize| (format!("r{n:07}"), one);
        let bad: Vec<(&str, Raw)> = vec![
            ("NaN cores", (f32::NAN.to_bits(), 0, 0, None, None, vec![])),
            (
                "negative cores",
                ((-1f32).to_bits(), 0, 0, None, None, vec![]),
            ),
            ("backend 9", (0, 0, 0, Some((0, 9)), None, vec![])),
            (
                "a long vendor",
                (0, 0, 0, None, Some("v".repeat(65)), vec![]),
            ),
            (
                "17 entries",
                (0, 0, 0, None, None, (0..17).map(entry).collect()),
            ),
            (
                "a million entries",
                (0, 0, 0, None, None, (0..1_000_000).map(entry).collect()),
            ),
            (
                "a name twice",
                (0, 0, 0, None, None, vec![entry(1), entry(1)]),
            ),
            ("disorder", (0, 0, 0, None, None, vec![entry(2), entry(1)])),
            (
                "a NaN amount",
                (0, 0, 0, None, None, vec![("a".into(), f32::NAN.to_bits())]),
            ),
            ("a bad name", (0, 0, 0, None, None, vec![("A".into(), one)])),
            (
                "a long name",
                (0, 0, 0, None, None, vec![("a".repeat(65), one)]),
            ),
        ];
        for (what, value) in bad {
            assert!(decode(&value).is_err(), "{what}");
        }
        let sixteen: Raw = (0, 0, 0, None, None, (0..16).map(entry).collect());
        assert!(decode(&sixteen).is_ok());
    }

    /// Two specifications never have the same bytes.
    #[test]
    fn every_field_changes_the_canonical_bytes() {
        let base = full();
        let mut variants = vec![base.clone(), ResourceSpec::default()];
        let mut vary = |change: &dyn Fn(&mut ResourceSpec)| {
            let mut spec = base.clone();
            change(&mut spec);
            variants.push(spec);
        };
        vary(&|s| s.cpu_cores = 1.0);
        vary(&|s| s.memory_bytes = 9);
        vary(&|s| s.network_bandwidth_bps = 9);
        vary(&|s| s.gpu = None);
        vary(&|s| s.gpu.as_mut().unwrap().vram_min_bytes = 9);
        vary(&|s| s.gpu.as_mut().unwrap().backend = GpuBackend::Any);
        vary(&|s| s.npu = None);
        vary(&|s| s.npu.as_mut().unwrap().vendor = String::new());
        vary(&|s| s.custom.clear());
        vary(&|s| {
            s.custom.insert("a".into(), 2.0);
        });
        vary(&|s| {
            s.custom.insert("c".into(), 1.0);
        });
        let mut bytes: Vec<Vec<u8>> = variants
            .iter()
            .map(|s| WireResources::from(s).canonical())
            .collect();
        let count = bytes.len();
        bytes.sort();
        bytes.dedup();
        assert_eq!(bytes.len(), count);
    }
}
