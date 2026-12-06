CREATE TABLE risk_policies (
    scope TEXT PRIMARY KEY, revision INTEGER NOT NULL UNIQUE, body TEXT NOT NULL, updated_utc INTEGER NOT NULL
) STRICT;
CREATE TABLE incidents (
    id TEXT PRIMARY KEY, first_utc INTEGER NOT NULL, updated_utc INTEGER NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('investigating','open','awaiting_decision','resolved')),
    level TEXT NOT NULL, peak INTEGER NOT NULL CHECK(peak BETWEEN 0 AND 100),
    coverage INTEGER NOT NULL CHECK(coverage BETWEEN 0 AND 100), incomplete INTEGER NOT NULL CHECK(incomplete IN (0,1)),
    affected INTEGER NOT NULL, revision INTEGER NOT NULL, policy TEXT NOT NULL, evidence TEXT NOT NULL,
    recommendation TEXT NOT NULL, result TEXT, resolved_utc INTEGER
) STRICT;
CREATE INDEX incidents_state ON incidents(state,id DESC);
CREATE TABLE incident_roots (
    incident TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE, directory TEXT NOT NULL,
    onset INTEGER NOT NULL, last_utc INTEGER NOT NULL, protect INTEGER NOT NULL CHECK(protect IN (0,1)),
    gap_pending INTEGER NOT NULL CHECK(gap_pending IN (0,1)), participates INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY(incident,directory)
) STRICT, WITHOUT ROWID;
CREATE INDEX incident_root_directory ON incident_roots(directory,incident);
CREATE TABLE incident_history (
    seq INTEGER PRIMARY KEY, incident TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE, utc INTEGER NOT NULL,
    code TEXT NOT NULL, detail TEXT NOT NULL
) STRICT;
CREATE INDEX incident_history_order ON incident_history(incident,seq);
CREATE TABLE incident_points (
    incident TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    snapshot TEXT NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    directory TEXT NOT NULL, relation TEXT NOT NULL CHECK(relation IN ('previous','later')),
    leased INTEGER NOT NULL CHECK(leased IN (0,1)),
    PRIMARY KEY(incident,snapshot)
) STRICT, WITHOUT ROWID;
CREATE INDEX incident_point_snapshot ON incident_points(snapshot) WHERE leased=1;
ALTER TABLE snapshots ADD COLUMN risk_suspect INTEGER NOT NULL DEFAULT 0 CHECK(risk_suspect IN (0,1));
