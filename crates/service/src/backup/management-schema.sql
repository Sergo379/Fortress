CREATE TABLE configuration_revisions (
    revision INTEGER PRIMARY KEY,
    scope TEXT NOT NULL,
    utc_ms INTEGER NOT NULL,
    principal TEXT NOT NULL,
    operation TEXT NOT NULL CHECK (operation IN ('apply','rollback')),
    previous TEXT NOT NULL,
    current TEXT NOT NULL
) STRICT;
CREATE INDEX configuration_revisions_scope ON configuration_revisions(scope, revision DESC);
