-- When a calendar object was last stored; 0 for objects that existed before this was kept.
ALTER TABLE calendar_objects ADD COLUMN changed_at INTEGER NOT NULL DEFAULT 0;

-- How the personal spam filter's verdict compared with what users decided about a message,
-- per UTC day: caught (spam, judged spam), missed (spam, judged ham), cleared (ham, judged ham)
-- and wrong (ham, judged spam). Counts only; nothing about the messages or who decided.
CREATE TABLE spam_feedback (
    day     INTEGER NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('caught', 'missed', 'cleared', 'wrong')),
    count   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, outcome)
) STRICT;
