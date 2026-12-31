//! How long one request line may be, per method.
//!
//! The daemon enforces these; the client checks them before it sends, so that
//! an oversized request gets a clear error and not a closed connection. A
//! method that is not listed in the table gets [`MAX_CONTROL_REQUEST_BYTES`],
//! and so does the authentication line.

use crate::methods::method;
use entangle_types::task::OneShotTask;

/// The limit of a method that carries task input.
///
/// Input travels as a JSON array of numbers (`[255,255,…]`), at most 4 bytes
/// per input byte, and [`OneShotTask::DEFAULT_MAX_INPUT_BYTES`] is 16 MiB:
/// 64 MiB, plus 64 KiB for the envelope and the other parameters.
pub const MAX_INPUT_REQUEST_BYTES: usize =
    4 * OneShotTask::DEFAULT_MAX_INPUT_BYTES as usize + 64 * 1024;

/// The limit of `security/apply-max-tier`, whose parameters list every plugin
/// the operator agreed to unload: about 10,000 ids of 100 bytes.
pub const MAX_PLUGIN_LIST_REQUEST_BYTES: usize = 1024 * 1024;

/// The limit of every other method.
pub const MAX_CONTROL_REQUEST_BYTES: usize = 64 * 1024;

/// The methods whose limit is not [`MAX_CONTROL_REQUEST_BYTES`].
const LIMITS: &[(&str, usize)] = &[
    (method::PLUGINS_INVOKE, MAX_INPUT_REQUEST_BYTES),
    (method::COMPUTE_DISPATCH, MAX_INPUT_REQUEST_BYTES),
    (
        method::SECURITY_APPLY_MAX_TIER,
        MAX_PLUGIN_LIST_REQUEST_BYTES,
    ),
];

/// The largest limit of any method: what the daemon reads at most.
pub const MAX_REQUEST_BYTES: usize = {
    let mut max = MAX_CONTROL_REQUEST_BYTES;
    let mut i = 0;
    while i < LIMITS.len() {
        if LIMITS[i].1 > max {
            max = LIMITS[i].1;
        }
        i += 1;
    }
    max
};

/// The longest request line (without the trailing `\n`) the daemon accepts
/// for `method`.
pub fn max_request_bytes(method: &str) -> usize {
    LIMITS
        .iter()
        .find(|(m, _)| *m == method)
        .map_or(MAX_CONTROL_REQUEST_BYTES, |&(_, limit)| limit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_task_input_and_the_list_of_plugins_get_more_than_the_small_limit() {
        for m in method::ALL {
            let want = match *m {
                method::PLUGINS_INVOKE | method::COMPUTE_DISPATCH => MAX_INPUT_REQUEST_BYTES,
                method::SECURITY_APPLY_MAX_TIER => MAX_PLUGIN_LIST_REQUEST_BYTES,
                _ => MAX_CONTROL_REQUEST_BYTES,
            };
            assert_eq!(max_request_bytes(m), want, "{m}");
        }
        assert_eq!(max_request_bytes("no/such"), MAX_CONTROL_REQUEST_BYTES);
        assert_eq!(MAX_REQUEST_BYTES, MAX_INPUT_REQUEST_BYTES);
        // Every entry names a method that exists.
        assert!(LIMITS.iter().all(|(m, _)| method::ALL.contains(m)));
    }
}
