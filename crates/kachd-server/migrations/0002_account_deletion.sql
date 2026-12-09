-- Keep object cleanup durable across account deletion, storage outages and restarts.
CREATE TABLE pending_object_deletions (
    storage_key TEXT PRIMARY KEY,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    upload_expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX pending_object_deletions_due ON pending_object_deletions (next_attempt_at);

CREATE FUNCTION queue_deleted_storage_object() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO pending_object_deletions (storage_key, upload_expires_at)
    VALUES (OLD.storage_key, COALESCE(OLD.upload_expires_at, now()))
    ON CONFLICT (storage_key) DO UPDATE SET
        next_attempt_at = now(),
        upload_expires_at = GREATEST(pending_object_deletions.upload_expires_at, EXCLUDED.upload_expires_at);
    RETURN OLD;
END;
$$;

CREATE TRIGGER queue_deleted_attachment AFTER DELETE ON attachments
    FOR EACH ROW EXECUTE FUNCTION queue_deleted_storage_object();
CREATE TRIGGER queue_deleted_vault_file AFTER DELETE ON vault_files
    FOR EACH ROW EXECUTE FUNCTION queue_deleted_storage_object();
CREATE TRIGGER queue_deleted_mls_blob AFTER DELETE ON secure_mls_blobs
    FOR EACH ROW EXECUTE FUNCTION queue_deleted_storage_object();
