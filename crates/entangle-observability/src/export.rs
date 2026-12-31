//! What of a recorded span leaves the node over OTLP.
//!
//! Spec §9.4: telemetry never carries plugin payload. The span store and the
//! log buffers on this node keep everything; only the OTLP exporter applies
//! the rules here, to each finished span before it is queued.
//!
//! * Span attributes are sent only if their name is in [`SPAN_ATTRIBUTES`],
//!   event attributes only if it is in [`EVENT_ATTRIBUTES`].
//! * Without [`include_plugin_output`](crate::otel::OtelConfig::include_plugin_output),
//!   events that are lines a plugin printed are left out, and a failed span's
//!   status message is cut down to its `ENTANGLE-` code, because the rest of
//!   an error message can quote the plugin (a returned error, a trap, the end
//!   of a native plugin's stderr).
//! * With it, those events and messages are sent, together with the event
//!   attributes in [`PLUGIN_TEXT_ATTRIBUTES`].
//! * Whatever is sent has also passed [`crate::redact`].
//!
//! Not covered: the message of an event the daemon itself logs is sent as it
//! is. Code that logs inside a span must put error text in a field (`error =
//! %e`), which the allowlist drops, and not in the message.

use crate::context::{AttrValue, SpanRecord, SpanStatus};

/// Span attribute names that are exported.
pub const SPAN_ATTRIBUTES: &[&str] = &[
    "checker",
    "checker_remote",
    "input_bytes",
    "method",
    "peer",
    "plugin",
    "policy",
    "task_id",
    "transport",
    "world",
];

/// Attribute names of daemon events that are exported.
pub const EVENT_ATTRIBUTES: &[&str] = &[
    "code",
    "contained",
    "event",
    "exit_code",
    "peer",
    "peer_id",
    "plugin",
    "policy",
    "task",
    "task_id",
    "transport",
];

/// Event attribute names that hold or describe plugin text: exported only
/// with `include_plugin_output`.
pub const PLUGIN_TEXT_ATTRIBUTES: &[&str] = &["error", "stream"];

/// The first `ENTANGLE-Xnnnn` code in `message`.
pub fn error_code(message: &str) -> Option<&str> {
    const PREFIX: &str = "ENTANGLE-";
    message.match_indices(PREFIX).find_map(|(at, _)| {
        let code = message.get(at..at + PREFIX.len() + 5)?;
        let (class, digits) = code.as_bytes()[PREFIX.len()..].split_first()?;
        (matches!(class, b'E' | b'W' | b'I') && digits.iter().all(u8::is_ascii_digit))
            .then_some(code)
    })
}

/// `span` as it may be exported.
pub fn for_export(mut span: SpanRecord, include_plugin_output: bool) -> SpanRecord {
    let listed = |attrs: &mut Vec<(String, AttrValue)>, names: &[&str]| {
        attrs.retain(|(k, _)| names.contains(&k.as_str()));
    };
    listed(&mut span.attributes, SPAN_ATTRIBUTES);
    if include_plugin_output {
        let names = [EVENT_ATTRIBUTES, PLUGIN_TEXT_ATTRIBUTES].concat();
        for e in &mut span.events {
            listed(&mut e.attributes, &names);
        }
    } else {
        span.events.retain(|e| !e.plugin_output);
        for e in &mut span.events {
            listed(&mut e.attributes, EVENT_ATTRIBUTES);
        }
        if let SpanStatus::Error(message) = &mut span.status {
            *message = error_code(message).unwrap_or_default().to_owned();
        }
    }
    crate::traces::redact_span(span)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{SpanEvent, SpanKind};
    use std::time::SystemTime;

    fn attrs(pairs: &[(&str, &str)]) -> Vec<(String, AttrValue)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), AttrValue::Str((*v).to_owned())))
            .collect()
    }

    fn event(name: &str, plugin_output: bool, pairs: &[(&str, &str)]) -> SpanEvent {
        SpanEvent {
            time: SystemTime::UNIX_EPOCH,
            name: name.to_owned(),
            attributes: attrs(pairs),
            plugin_output,
        }
    }

    fn failed_span() -> SpanRecord {
        SpanRecord {
            trace_id: [1; 16],
            span_id: [2; 8],
            parent_span_id: None,
            name: "plugin.invoke".to_owned(),
            kind: SpanKind::Internal,
            start: SystemTime::UNIX_EPOCH,
            end: SystemTime::UNIX_EPOCH,
            attributes: attrs(&[("plugin", "p"), ("document", "dear diary")]),
            events: vec![
                event("dear diary", true, &[("plugin", "p"), ("stream", "stderr")]),
                event(
                    "remote task failed",
                    false,
                    &[("peer", "abc"), ("error", "dear diary")],
                ),
            ],
            status: SpanStatus::Error(
                "native: ENTANGLE-E0723: plugin returned error: dear diary".to_owned(),
            ),
        }
    }

    #[test]
    fn plugin_text_is_left_out_by_default() {
        let out = for_export(failed_span(), false);
        assert!(!format!("{out:?}").contains("dear diary"), "{out:?}");
        assert_eq!(out.attributes, attrs(&[("plugin", "p")]));
        assert_eq!(out.events.len(), 1);
        assert_eq!(out.events[0].name, "remote task failed");
        assert_eq!(out.events[0].attributes, attrs(&[("peer", "abc")]));
        assert_eq!(out.status, SpanStatus::Error("ENTANGLE-E0723".to_owned()));
    }

    #[test]
    fn the_opt_in_sends_plugin_text_but_still_only_listed_span_attributes() {
        let out = for_export(failed_span(), true);
        assert_eq!(out.attributes, attrs(&[("plugin", "p")]));
        assert_eq!(out.events[0].name, "dear diary");
        assert_eq!(
            out.events[1].attributes,
            attrs(&[("peer", "abc"), ("error", "dear diary")])
        );
        assert_eq!(out.status, failed_span().status);
    }

    #[test]
    fn what_is_sent_is_still_redacted() {
        let mut span = failed_span();
        span.events = vec![event("password=hunter2", true, &[])];
        span.status = SpanStatus::Error("token=abc123".to_owned());
        let text = format!("{:?}", for_export(span, true));
        assert!(!text.contains("hunter2"), "{text}");
        assert!(!text.contains("abc123"), "{text}");
    }

    #[test]
    fn only_a_well_formed_code_survives() {
        assert_eq!(error_code("ENTANGLE-E0300: x"), Some("ENTANGLE-E0300"));
        assert_eq!(
            error_code("ENTANGLE-nope ENTANGLE-W0214"),
            Some("ENTANGLE-W0214")
        );
        for bad in [
            "",
            "plugin said no",
            "ENTANGLE-E12",
            "ENTANGLE-Eabcd",
            "ENTANGLE-é0000",
        ] {
            assert_eq!(error_code(bad), None, "{bad}");
        }
    }
}
