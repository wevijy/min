-- TASK-812: how an incoming message reached this phone, for "Message info":
-- the kind of interface its last packet came over and the Reticulum header
-- hops it carried (0 = straight from the sender's phone). Written by the
-- receiving node after the row goes in; never sent anywhere.
--
-- A fact about this copy's arrival, not content: kept plain, as `voice`.
-- NULL = not known: every row before this migration, and a message that
-- waited in the sealed spool while the store was locked.

ALTER TABLE inbox ADD COLUMN arrival_link INTEGER;
ALTER TABLE inbox ADD COLUMN arrival_hops INTEGER;
