// SPDX-License-Identifier: Apache-2.0
use super::*;

/// "v1 identity" sealed by the v1 writer under DEK `[0x3D; 32]` and the
/// identity domain; opened by the pre-v2 reader when it was taken.
const V1_IDENTITY: &str = "4d4e4b3101b8d948b0c1cf1677039069a8f6a4cadda4e7b24cb2d0d2def70df17f5f646f367cf653c4e08e13a18a922ebb5cb6ac2e53270abb66bf46f68faddcf33a3e548f";

/// A v1 identity file is refused under its own DEK and left as it was:
/// nothing reads v1 any more (TASK-174).
#[test]
fn a_version_1_identity_is_refused() {
    let dek = [0x3Du8; 32];
    let dir = std::env::temp_dir().join(format!(
        "min-ffi-at-rest-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("v1.identity");

    let v2 = at_rest::seal(&[7u8; 64], &dek, ID_AT_REST_DOMAIN, ID_AT_REST_PLACE);
    std::fs::write(&path, &v2).unwrap();
    assert!(
        NodeApi::read_identity_with_dek(&path, Some(dek)).is_ok(),
        "control: v2 opens"
    );

    let v1 = hex::decode(V1_IDENTITY).unwrap();
    std::fs::write(&path, &v1).unwrap();
    assert!(NodeApi::read_identity_with_dek(&path, Some(dek)).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), v1, "left as it was");
    std::fs::remove_dir_all(&dir).ok();
}
