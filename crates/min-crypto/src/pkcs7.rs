// SPDX-License-Identifier: Apache-2.0
//! PKCS#7 padding for AES-CBC (16-byte block).

const BLOCK: usize = 16;

#[cfg(test)]
pub fn pad(data: &[u8]) -> Vec<u8> {
    let pad_len = BLOCK - (data.len() % BLOCK);
    let mut out = Vec::with_capacity(data.len() + pad_len);
    out.extend_from_slice(data);
    out.resize(data.len() + pad_len, pad_len as u8);
    out
}

/// Strip PKCS#7 padding. Returns `None` if the padding is invalid.
pub fn unpad(data: &[u8]) -> Option<Vec<u8>> {
    if data.is_empty() || data.len() % BLOCK != 0 {
        return None;
    }
    let pad_len = *data.last()? as usize;
    if pad_len == 0 || pad_len > BLOCK || pad_len > data.len() {
        return None;
    }
    let plain_len = data.len() - pad_len;
    if !data[plain_len..].iter().all(|&b| b as usize == pad_len) {
        return None;
    }
    Some(data[..plain_len].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pad_unpad_roundtrip() {
        for n in [0usize, 1, 5, 15, 16, 17, 31, 32, 100] {
            let data = vec![0xABu8; n];
            let padded = pad(&data);
            assert_eq!(padded.len() % BLOCK, 0);
            assert_eq!(unpad(&padded).unwrap(), data);
        }
    }

    #[test]
    fn unpad_rejects_invalid_length() {
        assert!(unpad(&[0u8; 0]).is_none());
        assert!(unpad(&[0u8; 7]).is_none()); // not a multiple of 16
    }

    #[test]
    fn unpad_rejects_bad_pad_byte() {
        let mut bad = vec![0u8; 16];
        bad[15] = 17; // pad_len > BLOCK
        assert!(unpad(&bad).is_none());
        bad[15] = 0; // pad_len = 0
        assert!(unpad(&bad).is_none());
    }

    #[test]
    fn unpad_rejects_inconsistent_pad_bytes() {
        let mut bad = vec![0u8; 16];
        bad[14] = 0xFF;
        bad[15] = 2; // must be [2, 2] at the end
        assert!(unpad(&bad).is_none());
    }
}
