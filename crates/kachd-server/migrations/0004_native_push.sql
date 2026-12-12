-- Older registrations were not attached to a login. Keep them inert until the
-- corresponding native app explicitly opts in and registers again.
ALTER TABLE push_devices
    ADD COLUMN session_id UUID REFERENCES user_sessions(id) ON DELETE CASCADE,
    ADD COLUMN time_zone TEXT NOT NULL DEFAULT 'UTC';
CREATE UNIQUE INDEX push_devices_session_platform ON push_devices(session_id, platform);

-- Logout, password resets and remote session revocation take the same path.
CREATE FUNCTION forget_session_push() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM push_devices WHERE session_id = NEW.id;
    RETURN NEW;
END;
$$;
CREATE TRIGGER push_session_revoked AFTER UPDATE OF revoked_at ON user_sessions
    FOR EACH ROW WHEN (NEW.revoked_at IS NOT NULL) EXECUTE FUNCTION forget_session_push();

-- No copies of tokens, user text or conversation ids. The captured session
-- prevents a queued job from following a token when the account changes.
CREATE TABLE push_outbox (
    notification_id UUID NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
    device_id UUID NOT NULL REFERENCES push_devices(id) ON DELETE CASCADE,
    session_id UUID NOT NULL REFERENCES user_sessions(id) ON DELETE CASCADE,
    attempts INTEGER NOT NULL DEFAULT 0,
    due_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL DEFAULT now() + interval '15 minutes',
    PRIMARY KEY (notification_id, device_id)
);
CREATE INDEX push_outbox_due ON push_outbox(due_at);
CREATE INDEX push_outbox_device ON push_outbox(device_id);
CREATE INDEX push_outbox_session ON push_outbox(session_id);
