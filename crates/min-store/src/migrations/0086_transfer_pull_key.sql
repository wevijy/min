-- TASK-935: what a pull shows the storage node that holds its file, sent
-- with the node's address in the reference. In the clear beside the address,
-- so a pull goes on while the store is locked; it opens nothing, the node
-- only hands out the sealed file for it.
ALTER TABLE file_transfers ADD COLUMN pull_key BLOB;
-- A pull recorded before has none, and no node serves it: its file comes
-- from the sender.
UPDATE file_transfers SET holder = NULL;
