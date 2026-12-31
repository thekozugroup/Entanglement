//! The exact bytes of the scheduler's frames.
//!
//! Nodes of different builds exchange these frames, so a change of one byte
//! needs a new `WIRE_VERSION`. A test that fails here means that the format
//! changed; do not update the expected bytes without raising the version.

use entangle_scheduler::wire::{
    decode_request, decode_response, encode_request, encode_response, ControlFrame,
    RemoteErrorCode, RemoteRequest, RemoteTaskRequest, RemoteTaskResponse,
};
use entangle_scheduler::work_unit::hash_canonical;
use entangle_types::task::TaskId;

const TASK_ID: [u8; 16] = [0x11; 16];

fn task_request() -> RemoteRequest {
    let policy = vec![0x01, 0x02];
    RemoteRequest::task(RemoteTaskRequest {
        task_id: TASK_ID,
        plugin: "ab/x@1.0.0".into(),
        input: (0..=255).collect(),
        timeout_ms: 30_000,
        max_input_bytes: 1024,
        max_output_bytes: 2048,
        policy_hash: hash_canonical(&policy),
        policy,
        traceparent: None,
        capability: None,
        report_component: false,
    })
}

#[test]
fn request_frames_keep_their_bytes() {
    let policy_hash = "a12871fee210fb8619291eaea194581cbd2531e4b23759d225f6806923f63222";
    let all_bytes: String = (0..=255u8).map(|b| format!("{b:02x}")).collect();
    let task = format!(
        "0300{}0a61622f7840312e302e308002{all_bytes}b0ea0180088010020102{policy_hash}",
        "11".repeat(16)
    );
    let cancel = format!("0301{}01", "11".repeat(16));
    for (frame, expected) in [
        (task_request(), task),
        (
            RemoteRequest::control(ControlFrame::cancel(TaskId::from_bytes(TASK_ID))),
            cancel,
        ),
        (
            RemoteRequest::control(ControlFrame::capabilities()),
            format!("0301{}02", "00".repeat(16)),
        ),
    ] {
        let bytes = encode_request(&frame).expect("encode");
        assert_eq!(hex::encode(&bytes), expected);
        assert_eq!(decode_request(&bytes).expect("decode"), frame);
    }
}

#[test]
fn response_frames_keep_their_bytes() {
    let hash = hash_canonical(&[0x01, 0x02]);
    let h = hex::encode(hash.0);
    for (frame, expected) in [
        (
            RemoteTaskResponse::ok(vec![0xAA, 0x00, 0xFF], hash),
            format!("030003aa00ff{h}"),
        ),
        (
            RemoteTaskResponse::ack(TASK_ID, hash),
            format!("0301{}{h}", "11".repeat(16)),
        ),
        (
            RemoteTaskResponse::err(RemoteErrorCode::PluginNotLoaded, "no"),
            "03020302".to_owned() + "6e6f",
        ),
        (
            RemoteTaskResponse::capabilities(vec![1, 2, 255]),
            "0303030102ff".to_owned(),
        ),
    ] {
        let bytes = encode_response(&frame).expect("encode");
        assert_eq!(hex::encode(&bytes), expected);
        assert_eq!(decode_response(&bytes, 1024).expect("decode"), frame);
    }
}
