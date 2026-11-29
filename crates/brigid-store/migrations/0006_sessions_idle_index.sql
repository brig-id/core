-- Expired sessions are deleted at each sign-in, on either deadline
-- (`expires_at <= now OR idle_expires_at <= now`). Without an index on the
-- idle deadline that statement read the whole table, under the write lock,
-- at every sign-in: measured with brigid-bench, it made a grove of 10,000
-- accounts fall behind at 30 sign-ins per second, as sessions piled up.
CREATE INDEX idx_sessions_idle_expires_at ON sessions(idle_expires_at);
