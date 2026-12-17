-- 0002: lets admins save material extras (several files, videos, checklist, code) -> PUT /materials/:id/extra
-- Run ONCE. If it fails with "duplicate column name: extra_json" the column already exists: skip it.
ALTER TABLE materials ADD COLUMN extra_json TEXT;
