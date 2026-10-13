// SPDX-License-Identifier: Apache-2.0
use super::*;

#[test]
fn a_chunk_into_a_full_inbound_lane_is_counted() {
    let api = super::event_channel_closed_tests::bare_api();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (tx, _rx) = mpsc::channel::<BleInbound>(1);
        *api.ble_inbound.lock().await = Some(tx);
        let peer = vec![0x11; ADDRESS_LEN];
        api.ingest_ble_chunk(peer.clone(), vec![1])
            .await
            .expect("the first chunk fits");
        assert_eq!(
            api.metrics().ble_chunks_dropped,
            0,
            "a chunk that fit is not counted"
        );
        let err = api.ingest_ble_chunk(peer, vec![2]).await.unwrap_err();
        assert!(matches!(err, FfiError::Transport(_)), "got {err:?}");
        assert_eq!(api.metrics().ble_chunks_dropped, 1);
        assert_eq!(api.metrics.snapshot().ble_inbound_dropped, 1);
    });
}
