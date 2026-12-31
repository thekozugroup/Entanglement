//! Compiling a component before its first load, while the daemon has nothing
//! else to do (spec §9.5).
//!
//! Nobody asked for this compilation, so it is bounded where a load is not:
//! by the size of the component and of its largest function, and by using one
//! thread. The single thread also keeps all of the compiler inside the
//! caller's `entangle_core::fault::contain`, which covers only the thread it
//! runs on; Wasmtime's default is to compile on a thread pool.

use crate::engine::HostEngine;
use crate::errors::HostError;

/// The largest component compiled ahead of its first load.
pub const MAX_COMPONENT_BYTES: usize = 8 * 1024 * 1024;
/// The largest function body compiled ahead of its first load. The compiler's
/// memory use grows with the function it is compiling, to more than a thousand
/// times the size of the body for some code.
pub const MAX_FUNCTION_BYTES: usize = 256 * 1024;

const MODULE: &[u8] = b"\0asm\x01\0\0\0";
const COMPONENT: &[u8] = b"\0asm\x0d\0\x01\0";

/// Compile `bytes` on this thread. The result is what
/// [`HostEngine::engine`] would produce, serialized.
pub fn compile(bytes: &[u8]) -> Result<Vec<u8>, HostError> {
    let engine = HostEngine::single_threaded_compiler()?;
    Ok(engine.precompile_component(bytes)?)
}

/// Why `bytes` should not be compiled ahead of a load, or `None`. Reads only
/// the section structure, before anything is compiled.
pub fn unsuitable(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() > MAX_COMPONENT_BYTES {
        return Some("it is too large to compile unasked");
    }
    let Some((plugin, largest)) = survey(bytes) else {
        return Some("it is not a well-formed component");
    };
    if !plugin {
        // The metric loader compiles for itself, without the cache.
        return Some("it exports no plugin entry point (a metric, for example)");
    }
    (largest > MAX_FUNCTION_BYTES).then_some("it has a function too large to compile unasked")
}

/// Whether the component exports `run` or `start-stream`, and the size of the
/// largest function body in it. `None` for malformed input.
fn survey(bytes: &[u8]) -> Option<(bool, usize)> {
    let (mut plugin, mut largest) = (false, 0);
    // Components nest; the outermost one comes first.
    let mut nested = vec![(bytes.strip_prefix(COMPONENT)?, true)];
    while let Some((mut rest, outermost)) = nested.pop() {
        while !rest.is_empty() {
            let (id, body) = section(&mut rest)?;
            match id {
                // A core module.
                1 => largest = largest.max(largest_function(body.strip_prefix(MODULE)?)?),
                // A component.
                4 => nested.push((body.strip_prefix(COMPONENT)?, false)),
                // Exports. A name is stored as its length and its bytes.
                11 if outermost => {
                    plugin |= contains(body, b"\x03run") || contains(body, b"\x0cstart-stream");
                }
                _ => {}
            }
        }
    }
    Some((plugin, largest))
}

/// The size of the largest function body of a core module's sections.
fn largest_function(mut rest: &[u8]) -> Option<usize> {
    let mut largest = 0;
    while !rest.is_empty() {
        let (id, mut code) = section(&mut rest)?;
        if id == 10 {
            for _ in 0..leb_u32(&mut code)? {
                largest = largest.max(sized(&mut code)?.len());
            }
        }
    }
    Some(largest)
}

fn section<'a>(rest: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let id = rest.split_off_first()?;
    Some((*id, sized(rest)?))
}

/// A length and that many bytes.
fn sized<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::try_from(leb_u32(rest)?).ok()?;
    rest.split_off(..len)
}

fn leb_u32(rest: &mut &[u8]) -> Option<u32> {
    let mut value = 0u64;
    for shift in (0..35).step_by(7) {
        let byte = rest.split_off_first()?;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return u32::try_from(value).ok();
        }
    }
    None
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HELLO: &[u8] = include_bytes!("../tests/fixtures/hello-pong.wasm");
    const STREAM: &[u8] = include_bytes!("../tests/fixtures/stream-caps-probe.wasm");
    const METRIC: &[u8] =
        include_bytes!("../../entangle-scheduler/tests/fixtures/metric-bleu-4.wasm");

    /// A plugin-like component with one function of about `size` bytes, inside
    /// `depth` further components.
    fn component(size: usize, depth: usize) -> Vec<u8> {
        let body = "nop\n".repeat(size);
        let mut inner = format!("(core module (func {body}))");
        for _ in 0..depth {
            inner = format!("(component {inner})");
        }
        wat::parse_str(format!(
            r#"(component {inner}
                 (core module $m (func (export "f")))
                 (core instance $i (instantiate $m))
                 (func $f (canon lift (core func $i "f")))
                 (export "run" (func $f)))"#
        ))
        .unwrap()
    }

    #[test]
    fn plugins_are_suitable_and_metrics_are_not() {
        assert_eq!(unsuitable(HELLO), None);
        assert_eq!(unsuitable(STREAM), None);
        assert!(unsuitable(METRIC).unwrap().contains("metric"));
    }

    #[test]
    fn a_large_function_or_component_is_refused_at_any_depth() {
        assert_eq!(unsuitable(&component(1000, 3)), None);
        for depth in [0, 3] {
            let why = unsuitable(&component(MAX_FUNCTION_BYTES + 1, depth)).unwrap();
            assert!(why.contains("function"), "{why}");
        }
        let why = unsuitable(&vec![0; MAX_COMPONENT_BYTES + 1]).unwrap();
        assert!(why.contains("too large"), "{why}");
    }

    /// A length that lies must not hide a function from the limit.
    #[test]
    fn malformed_input_is_refused() {
        let whole = component(1000, 1);
        assert!(unsuitable(&whole[..whole.len() - 1]).is_some());
        assert!(unsuitable(&HELLO[..HELLO.len() / 2]).is_some());
        assert!(unsuitable(b"").is_some());
        assert!(unsuitable(MODULE).is_some());
        let mut overlong = COMPONENT.to_vec();
        overlong.extend([1, 0xff, 0xff, 0xff, 0xff, 0xff]);
        assert!(unsuitable(&overlong).is_some());
    }
}
