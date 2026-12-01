-- A burst of notifications for an email, Telegram or Discord destination can be sent as one
-- message. Every event keeps its own delivery row; the rows sent together share a group id, and
-- the group's size is kept on each so that the delivery says why there was no message of its
-- own. Webhook deliveries and deliveries sent alone leave both columns empty.
ALTER TABLE notification_deliveries
    ADD COLUMN group_id uuid,
    ADD COLUMN group_size integer,
    ADD CONSTRAINT notification_deliveries_group_pair
        CHECK ((group_id IS NULL) = (group_size IS NULL));

CREATE INDEX notification_deliveries_group ON notification_deliveries (group_id)
    WHERE group_id IS NOT NULL;
