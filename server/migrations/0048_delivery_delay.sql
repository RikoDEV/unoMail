-- Seconds a message waited in the queue before it was delivered to a remote server; NULL for
-- everything else. The dashboard shows how long delivery takes.
ALTER TABLE delivery_log ADD COLUMN delay INTEGER;
