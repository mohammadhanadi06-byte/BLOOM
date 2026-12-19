-- 0004: remembers which batch a student chose at sign-up (optional; Worker works without it).
-- Run ONCE. If it fails with "duplicate column name: batch_id" skip it.
ALTER TABLE users ADD COLUMN batch_id INTEGER;
