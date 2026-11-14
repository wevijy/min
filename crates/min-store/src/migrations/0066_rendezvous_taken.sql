-- TASK-595: the owner of a contact card said that somebody else used it.
--
-- A card serves one contact. Its second holder dials the addresses derived
-- from the card's secret, proves itself, and is told `UPG_REFUSED`: the
-- secret this row holds finds nobody and never will. `taken_at_ms` marks
-- that, so that the app can say it and a later card of the same owner can
-- replace the secret — a pair without the mark keeps its secret against any
-- card (a replayed one must not move a working pair).
--
-- NULL: not refused. Setting the pair's secret anew clears it.

ALTER TABLE rendezvous_secrets ADD COLUMN taken_at_ms INTEGER;
