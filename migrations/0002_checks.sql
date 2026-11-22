-- Home dashboard: one row per health check of one service (moved from kutup-home-dashboard).
CREATE TABLE checks (
    id         INTEGER PRIMARY KEY,
    service    TEXT    NOT NULL,           -- service key (slug of its name)
    ts         INTEGER NOT NULL,           -- unix seconds
    up         INTEGER NOT NULL,           -- 1 = up, 0 = down
    latency_ms INTEGER,
    detail     TEXT                        -- e.g. "HTTP 200", "timeout"
);
CREATE INDEX checks_ts ON checks (ts);
CREATE INDEX checks_service_ts ON checks (service, ts);
