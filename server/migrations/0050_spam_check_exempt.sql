-- Mailboxes whose outgoing mail is not checked for spam.
ALTER TABLE accounts ADD COLUMN outbound_spam_exempt INTEGER NOT NULL DEFAULT 0;
