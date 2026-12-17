-- 0003: per-student settings (theme, font, wallpaper style, tracker, calendar, notes, ...) -> GET/PUT /me/state
-- New table only. Safe to re-run.
CREATE TABLE IF NOT EXISTS user_state (
  user_id INTEGER PRIMARY KEY,
  state_json TEXT NOT NULL,
  updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
