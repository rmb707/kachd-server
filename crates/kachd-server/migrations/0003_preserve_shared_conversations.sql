-- Removing a thread or MLS group's creator must leave other participants' messages available.
ALTER TABLE threads
    ALTER COLUMN created_by DROP NOT NULL,
    DROP CONSTRAINT threads_created_by_fkey,
    ADD CONSTRAINT threads_created_by_fkey FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE secure_dm_groups
    ALTER COLUMN creator_user_id DROP NOT NULL,
    DROP CONSTRAINT secure_dm_groups_creator_user_id_fkey,
    ADD CONSTRAINT secure_dm_groups_creator_user_id_fkey FOREIGN KEY (creator_user_id) REFERENCES users(id) ON DELETE SET NULL;
