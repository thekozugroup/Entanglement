//! The bytes of a capability token on their way between nodes.
//!
//! What a token means, and how one is minted and verified, is defined in
//! `entangle-biscuits`. The type is here because crates that do not verify
//! tokens carry and store them too.

use serde::de::{Error as _, SeqAccess, Visitor};

/// Largest token a verifier parses. A `mesh.peer` token plus one
/// per-request block is about 500 bytes.
pub const MAX_TOKEN_BYTES: usize = 4_096;

/// A capability token of at most [`MAX_TOKEN_BYTES`] bytes.
///
/// Decoding refuses a longer one before it reserves memory for it. The
/// encoding is the one of `Vec<u8>`. `Debug` prints the length only: whoever
/// has the bytes of a token can store it, and its holder can use it.
///
/// The bytes are not checked: a value can hold something that is no token.
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
#[serde(transparent)]
pub struct TokenBytes(Vec<u8>);

/// Bytes that are too long for a [`TokenBytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a capability token of {len} bytes exceeds the {MAX_TOKEN_BYTES}-byte limit")]
pub struct TokenTooLong {
    /// The length that was refused.
    pub len: usize,
}

impl TokenBytes {
    /// Take over `bytes`, or refuse them when they are too long.
    pub fn new(bytes: Vec<u8>) -> Result<Self, TokenTooLong> {
        if bytes.len() > MAX_TOKEN_BYTES {
            return Err(TokenTooLong { len: bytes.len() });
        }
        Ok(Self(bytes))
    }

    /// The bytes of the token.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The bytes of the token, without a copy.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl TryFrom<Vec<u8>> for TokenBytes {
    type Error = TokenTooLong;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
        Self::new(bytes)
    }
}

impl std::fmt::Debug for TokenBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TokenBytes({} bytes)", self.0.len())
    }
}

impl<'de> serde::Deserialize<'de> for TokenBytes {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Bounded;

        impl<'de> Visitor<'de> for Bounded {
            type Value = TokenBytes;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "a capability token of at most {MAX_TOKEN_BYTES} bytes")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<TokenBytes, A::Error> {
                // The announced length, when the format has one.
                let announced = seq.size_hint().unwrap_or(0);
                if announced > MAX_TOKEN_BYTES {
                    return Err(A::Error::custom(TokenTooLong { len: announced }));
                }
                let mut bytes = Vec::with_capacity(announced);
                while let Some(byte) = seq.next_element::<u8>()? {
                    if bytes.len() == MAX_TOKEN_BYTES {
                        return Err(A::Error::custom(format_args!(
                            "a capability token exceeds the {MAX_TOKEN_BYTES}-byte limit"
                        )));
                    }
                    bytes.push(byte);
                }
                Ok(TokenBytes(bytes))
            }
        }

        d.deserialize_seq(Bounded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::de::value::{Error, SeqDeserializer};
    use serde::Deserialize as _;

    #[test]
    fn the_limit_is_inclusive() {
        assert_eq!(TokenBytes::new(vec![]).unwrap().as_bytes(), b"");
        let max = TokenBytes::new(vec![7; MAX_TOKEN_BYTES]).unwrap();
        assert_eq!(max.into_bytes(), vec![7; MAX_TOKEN_BYTES]);
        let err = TokenBytes::try_from(vec![7; MAX_TOKEN_BYTES + 1]).unwrap_err();
        assert_eq!(err.len, MAX_TOKEN_BYTES + 1);
    }

    #[test]
    fn debug_and_errors_show_no_token_bytes() {
        let token = TokenBytes::new(vec![0xab, 0xcd, 171]).unwrap();
        assert_eq!(format!("{token:?}"), "TokenBytes(3 bytes)");
        assert_eq!(format!("{:?}", Some(&token)), "Some(TokenBytes(3 bytes))");
        assert_eq!(
            TokenTooLong { len: 5000 }.to_string(),
            "a capability token of 5000 bytes exceeds the 4096-byte limit"
        );
    }

    #[test]
    fn json_is_the_encoding_of_a_byte_vector() {
        let token = TokenBytes::new(vec![0, 1, 255]).unwrap();
        let json = serde_json::to_string(&token).unwrap();
        assert_eq!(json, "[0,1,255]");
        assert_eq!(serde_json::from_str::<TokenBytes>(&json).unwrap(), token);
        for bad in ["\"AAH/\"", "[256]", "[-1]", "[[1]]", "null", "3"] {
            assert!(serde_json::from_str::<TokenBytes>(bad).is_err(), "{bad}");
        }
    }

    /// An announced length over the limit is refused before the first byte
    /// is read, so nothing was reserved for it.
    #[test]
    fn an_announced_length_over_the_limit_reads_nothing() {
        let mut read = 0;
        let bytes = (0..MAX_TOKEN_BYTES + 1).map(|_| {
            read += 1;
            0u8
        });
        let result = TokenBytes::deserialize(SeqDeserializer::<_, Error>::new(bytes));
        assert!(result.unwrap_err().to_string().contains("4097 bytes"));
        assert_eq!(read, 0);
    }

    /// A format that announces no length: reading stops at the first byte
    /// over the limit.
    #[test]
    fn an_endless_sequence_stops_at_the_limit() {
        let mut read = 0;
        let bytes = std::iter::from_fn(|| {
            read += 1;
            Some(0u8)
        });
        assert!(TokenBytes::deserialize(SeqDeserializer::<_, Error>::new(bytes)).is_err());
        assert_eq!(read, MAX_TOKEN_BYTES + 1);

        let exact = std::iter::repeat_n(0u8, MAX_TOKEN_BYTES).filter(|_| true);
        let token = TokenBytes::deserialize(SeqDeserializer::<_, Error>::new(exact)).unwrap();
        assert_eq!(token.as_bytes().len(), MAX_TOKEN_BYTES);
    }
}
