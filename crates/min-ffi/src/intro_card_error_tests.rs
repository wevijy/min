// SPDX-License-Identifier: Apache-2.0
//! `ONBOARD-1`: the UI tells an expired card apart from a broken one only
//! by the FFI variant, so the mapping is the whole contract.
use super::*;
use min_node::pq_bundle_session::IntroCardError;

#[test]
fn expired_intro_card_gets_its_own_variant() {
    let err = intro_card_error_to_ffi(IntroCardError::Expired {
        valid_until: 1,
        grace: 2,
        now: 10,
    });
    assert!(matches!(err, FfiError::IntroCardExpired(_)), "{err:?}");
}

#[test]
fn card_rejections_stay_invalid_argument() {
    let mapped = intro_card_error_to_ffi(IntroCardError::Malformed("short".into()));
    assert!(matches!(mapped, FfiError::InvalidArgument(_)), "{mapped:?}");
}

/// TASK-190: a failed local write is not a bad card; the UI tells them
/// apart only by the variant.
#[test]
fn local_store_failure_is_not_a_card_rejection() {
    let mapped = intro_card_error_to_ffi(IntroCardError::Store("disk".into()));
    assert!(matches!(mapped, FfiError::Store(_)), "{mapped:?}");
}

/// A card of our own is not a broken card: the UI says so by the variant.
#[test]
fn own_intro_card_gets_its_own_variant() {
    let mapped = intro_card_error_to_ffi(IntroCardError::Own);
    assert!(matches!(mapped, FfiError::IntroCardOwn), "{mapped:?}");
}
