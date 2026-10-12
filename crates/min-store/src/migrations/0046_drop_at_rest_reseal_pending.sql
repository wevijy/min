-- TASK-174: nothing reads the version 1 at-rest envelope any more, so the
-- marker of the one-shot v1 → v2 reseal walk (migration 39) goes with it.

DROP TABLE at_rest_reseal_pending;
