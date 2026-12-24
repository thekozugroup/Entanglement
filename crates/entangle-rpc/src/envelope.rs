//! The JSON-RPC envelope as the client writes and reads it.
//!
//! Task input and output travel as JSON arrays of numbers. Both directions go
//! straight between the typed value and the text: an intermediate
//! `serde_json::Value` would allocate one node for every byte.

use crate::errors::RpcError;
use crate::methods::ErrorData;
use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

/// One request line.
#[derive(Serialize)]
pub(crate) struct Request<'a, P> {
    pub jsonrpc: &'static str,
    pub id: u64,
    pub method: &'a str,
    pub params: P,
}

/// Every response field except the result's content.
#[derive(Deserialize)]
struct Head {
    #[serde(default)]
    jsonrpc: Value,
    #[serde(default, deserialize_with = "present")]
    id: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    result: Option<IgnoredAny>,
    #[serde(default, deserialize_with = "present")]
    error: Option<Value>,
}

#[derive(Deserialize)]
struct Success<R> {
    result: R,
}

/// `null` is a result (several methods return it), so only a missing field
/// means absent.
fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// Decode the response to the request with id `id`.
///
/// The version must be `"2.0"`, exactly one of `result` and `error` must be
/// there, and the id must be the request's. An error may carry `"id": null`
/// instead: the daemon answers that when it could not read the request's id.
pub(crate) fn decode<R: DeserializeOwned>(line: &str, id: u64) -> Result<R, RpcError> {
    let head: Head = serde_json::from_str(line)?;
    if head.jsonrpc != "2.0" {
        return Err(RpcError::Envelope(format!(
            "the JSON-RPC version is {}, not \"2.0\"",
            head.jsonrpc
        )));
    }
    if head.result.is_some() && head.error.is_some() {
        return Err(RpcError::Envelope(
            "the response has both a result and an error".into(),
        ));
    }
    if head.result.is_none() && head.error.is_none() {
        return Err(RpcError::Malformed("missing result".into()));
    }
    let id_matches = match &head.id {
        Some(Value::Null) => head.error.is_some(),
        Some(got) => got.as_u64() == Some(id),
        None => false,
    };
    if !id_matches {
        let got = head.id.map_or_else(|| "missing".into(), |v| v.to_string());
        let said = head
            .error
            .as_ref()
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .map(|m| format!(" (it carries the error: {m})"))
            .unwrap_or_default();
        return Err(RpcError::Envelope(format!(
            "the response id is {got}, not {id}{said}"
        )));
    }
    match head.error {
        Some(error) => Err(rpc_error(&error)),
        None => Ok(serde_json::from_str::<Success<R>>(line)?.result),
    }
}

fn rpc_error(error: &Value) -> RpcError {
    let code = error.get("code").and_then(Value::as_i64).unwrap_or(-32000) as i32;
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let data = error
        .get("data")
        .and_then(|d| ErrorData::deserialize(d).ok());
    RpcError::Rpc {
        code,
        message,
        data,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_matching_response_is_decoded() {
        let out: Vec<u8> = decode(r#"{"jsonrpc":"2.0","id":7,"result":[0,255]}"#, 7).unwrap();
        assert_eq!(out, [0, 255]);
        // A null result is a result, not an absent one.
        let null: Value = decode(r#"{"jsonrpc":"2.0","id":7,"result":null}"#, 7).unwrap();
        assert!(null.is_null());
    }

    #[test]
    fn a_wrong_version_or_id_is_refused() {
        for bad in [
            r#"{"id":7,"result":1}"#,
            r#"{"jsonrpc":"1.0","id":7,"result":1}"#,
            r#"{"jsonrpc":2.0,"id":7,"result":1}"#,
            r#"{"jsonrpc":"2.0","result":1}"#,
            r#"{"jsonrpc":"2.0","id":8,"result":1}"#,
            r#"{"jsonrpc":"2.0","id":"7","result":1}"#,
            r#"{"jsonrpc":"2.0","id":null,"result":1}"#,
            r#"{"jsonrpc":"2.0","id":8,"error":{"code":-32000,"message":"x"}}"#,
            r#"{"jsonrpc":"2.0","error":{"code":-32000,"message":"x"}}"#,
            r#"{"jsonrpc":"2.0","id":7,"result":1,"error":{"code":1,"message":"x"}}"#,
        ] {
            let err = decode::<u32>(bad, 7).unwrap_err();
            assert!(matches!(err, RpcError::Envelope(_)), "{bad}: {err}");
            assert!(err.to_string().starts_with("ENTANGLE-E0603: "), "{err}");
        }
    }

    #[test]
    fn an_error_is_accepted_with_the_request_id_or_null() {
        for reply in [
            r#"{"jsonrpc":"2.0","id":7,"error":{"code":-32601,"message":"no"}}"#,
            r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32601,"message":"no"}}"#,
        ] {
            match decode::<u32>(reply, 7) {
                Err(RpcError::Rpc { code, message, .. }) => {
                    assert_eq!((code, message.as_str()), (-32601, "no"));
                }
                other => panic!("{reply}: {other:?}"),
            }
        }
    }

    #[test]
    fn error_data_is_passed_on() {
        let reply = r#"{"jsonrpc":"2.0","id":7,"error":{"code":-32000,"message":"m",
            "data":{"code":"ENTANGLE-E0403","remote_code":"not-authorized","new":1}}}"#;
        let Err(RpcError::Rpc { data, .. }) = decode::<u32>(reply, 7) else {
            panic!("an error reply");
        };
        let data = data.expect("data");
        assert_eq!(data.code.as_deref(), Some("ENTANGLE-E0403"));
        assert_eq!(data.remote_code.as_deref(), Some("not-authorized"));
    }

    #[test]
    fn the_server_message_is_kept_when_the_id_is_wrong() {
        let err = decode::<u32>(
            r#"{"jsonrpc":"2.0","id":8,"error":{"code":1,"message":"plugin not loaded"}}"#,
            7,
        )
        .unwrap_err();
        assert!(err.to_string().contains("plugin not loaded"), "{err}");
    }
}
