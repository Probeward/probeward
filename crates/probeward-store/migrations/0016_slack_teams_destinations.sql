-- Slack and Microsoft Teams join the chat destinations. Both post through a webhook URL kept in
-- the vault, so nothing else about the table changes.
ALTER TABLE notification_destinations DROP CONSTRAINT notification_destinations_kind_check;
ALTER TABLE notification_destinations ADD CONSTRAINT notification_destinations_kind_check
    CHECK (kind IN ('email', 'webhook', 'discord', 'telegram', 'slack', 'teams'));
