-- min-store schema v19: PQ-BODY-1 P3-C — static ML-KEM-1024 offline
-- pre-key of the peer (1568B), extracted from the announce profile (v2, `profile.rs`).
-- NULL = the peer announced a legacy/v1 announce (no offline PQ path) or has not yet
-- announced. Public key: the sender seals the offline
-- PQ envelope with it; the private decapsulation part stays on the recipient's device.
ALTER TABLE known_destinations ADD COLUMN mlkem_prekey BLOB;
