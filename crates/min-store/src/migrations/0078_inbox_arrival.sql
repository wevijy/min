-- TASK-812: how an incoming message reached this phone, for "Message info":
-- the kind of interface its delivering packet came over, the Reticulum
-- header hops it carried (0 = straight from the sender's phone) and whether
-- a mail (storage) node handed it over. Written by the receiving node after
-- the row goes in; never sent anywhere.
--
-- Sealed under the device DEK (`cells::INBOX_ARRIVAL`), as the body is:
-- "Bluetooth, directly" says the sender was physically near, and a seized
-- phone must not give that away. NULL = not known: every row before this
-- migration, and a message that waited in the sealed spool while the store
-- was locked.

ALTER TABLE inbox ADD COLUMN arrival BLOB;
