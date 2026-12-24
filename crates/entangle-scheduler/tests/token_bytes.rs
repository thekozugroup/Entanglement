//! `TokenBytes` in the codec of the mesh frames (postcard).

use entangle_types::token::{TokenBytes, MAX_TOKEN_BYTES};

#[test]
fn a_token_has_the_encoding_of_a_byte_vector() {
    for len in [0, 1, 127, 128, 500, MAX_TOKEN_BYTES] {
        let bytes = vec![0xa5; len];
        let encoded = postcard::to_allocvec(&bytes).unwrap();
        let token = TokenBytes::new(bytes).unwrap();
        assert_eq!(postcard::to_allocvec(&token).unwrap(), encoded, "{len}");
        assert_eq!(
            postcard::from_bytes::<TokenBytes>(&encoded).unwrap(),
            token,
            "{len}"
        );
    }
}

#[test]
fn a_length_over_the_limit_is_refused_with_and_without_the_bytes() {
    let whole = postcard::to_allocvec(&vec![0u8; MAX_TOKEN_BYTES + 1]).unwrap();
    assert!(postcard::from_bytes::<TokenBytes>(&whole).is_err());
    // A length prefix without the bytes it announces.
    for len in [1, MAX_TOKEN_BYTES as u64, u64::from(u32::MAX), u64::MAX] {
        let mut frame = postcard::to_allocvec(&len).unwrap();
        frame.extend([0; 3][..usize::from(len != 1) * 3].iter());
        assert!(postcard::from_bytes::<TokenBytes>(&frame).is_err(), "{len}");
    }
}
