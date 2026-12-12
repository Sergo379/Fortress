-- Derived recovery counters. Entries remain the canonical journal.
CREATE TABLE recovery_totals (
    job TEXT PRIMARY KEY REFERENCES recovery_jobs(id) ON DELETE CASCADE,
    files INTEGER NOT NULL,
    processed INTEGER NOT NULL,
    restored INTEGER NOT NULL,
    skipped INTEGER NOT NULL,
    errors INTEGER NOT NULL,
    published_bytes INTEGER NOT NULL,
    processed_bytes INTEGER NOT NULL,
    estimated_bytes INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

INSERT INTO recovery_totals(job,files,processed,restored,skipped,errors,published_bytes,processed_bytes,estimated_bytes)
SELECT e.job,
    sum((e.object_id IS NOT NULL OR e.version_label IS NOT NULL)),
    sum((e.state NOT IN ('planned','preparing','prepared','publishing','verifying'))),
    sum((e.state='completed' AND (e.object_id IS NOT NULL OR e.version_label IS NOT NULL))),
    sum((e.state='skipped')),
    sum((e.state IN ('failed','conflict','unavailable','recovery_required'))),
    sum((CASE WHEN e.state='completed' THEN e.length ELSE 0 END)),
    sum(e.processed_bytes),
    sum((CASE WHEN e.state NOT IN ('skipped','unavailable','conflict','directory_exists')
            THEN e.length + coalesce(json_extract(e.expected,'$.length'),0) ELSE 0 END))
FROM recovery_entries e GROUP BY e.job;

CREATE TRIGGER recovery_totals_insert AFTER INSERT ON recovery_entries BEGIN
    INSERT INTO recovery_totals(job,files,processed,restored,skipped,errors,published_bytes,processed_bytes,estimated_bytes)
    VALUES(NEW.job,
        (NEW.object_id IS NOT NULL OR NEW.version_label IS NOT NULL),
        (NEW.state NOT IN ('planned','preparing','prepared','publishing','verifying')),
        (NEW.state='completed' AND (NEW.object_id IS NOT NULL OR NEW.version_label IS NOT NULL)),
        (NEW.state='skipped'),
        (NEW.state IN ('failed','conflict','unavailable','recovery_required')),
        (CASE WHEN NEW.state='completed' THEN NEW.length ELSE 0 END),
        NEW.processed_bytes,
        (CASE WHEN NEW.state NOT IN ('skipped','unavailable','conflict','directory_exists')
            THEN NEW.length + coalesce(json_extract(NEW.expected,'$.length'),0) ELSE 0 END))
    ON CONFLICT(job) DO UPDATE SET
        files=files+excluded.files,
        processed=processed+excluded.processed,
        restored=restored+excluded.restored,
        skipped=skipped+excluded.skipped,
        errors=errors+excluded.errors,
        published_bytes=published_bytes+excluded.published_bytes,
        processed_bytes=processed_bytes+excluded.processed_bytes,
        estimated_bytes=estimated_bytes+excluded.estimated_bytes;
END;

CREATE TRIGGER recovery_totals_update
AFTER UPDATE OF object_id,version_label,state,length,expected,processed_bytes ON recovery_entries BEGIN
    UPDATE recovery_totals SET
        files=files+(NEW.object_id IS NOT NULL OR NEW.version_label IS NOT NULL)-(OLD.object_id IS NOT NULL OR OLD.version_label IS NOT NULL),
        processed=processed+(NEW.state NOT IN ('planned','preparing','prepared','publishing','verifying'))-(OLD.state NOT IN ('planned','preparing','prepared','publishing','verifying')),
        restored=restored+(NEW.state='completed' AND (NEW.object_id IS NOT NULL OR NEW.version_label IS NOT NULL))-(OLD.state='completed' AND (OLD.object_id IS NOT NULL OR OLD.version_label IS NOT NULL)),
        skipped=skipped+(NEW.state='skipped')-(OLD.state='skipped'),
        errors=errors+(NEW.state IN ('failed','conflict','unavailable','recovery_required'))-(OLD.state IN ('failed','conflict','unavailable','recovery_required')),
        published_bytes=published_bytes+(CASE WHEN NEW.state='completed' THEN NEW.length ELSE 0 END)-(CASE WHEN OLD.state='completed' THEN OLD.length ELSE 0 END),
        processed_bytes=processed_bytes+NEW.processed_bytes-OLD.processed_bytes,
        estimated_bytes=estimated_bytes+(CASE WHEN NEW.state NOT IN ('skipped','unavailable','conflict','directory_exists')
            THEN NEW.length + coalesce(json_extract(NEW.expected,'$.length'),0) ELSE 0 END)-(CASE WHEN OLD.state NOT IN ('skipped','unavailable','conflict','directory_exists')
            THEN OLD.length + coalesce(json_extract(OLD.expected,'$.length'),0) ELSE 0 END)
    WHERE job=NEW.job;
END;

CREATE TRIGGER recovery_totals_delete AFTER DELETE ON recovery_entries BEGIN
    UPDATE recovery_totals SET
        files=files-(OLD.object_id IS NOT NULL OR OLD.version_label IS NOT NULL),
        processed=processed-(OLD.state NOT IN ('planned','preparing','prepared','publishing','verifying')),
        restored=restored-(OLD.state='completed' AND (OLD.object_id IS NOT NULL OR OLD.version_label IS NOT NULL)),
        skipped=skipped-(OLD.state='skipped'),
        errors=errors-(OLD.state IN ('failed','conflict','unavailable','recovery_required')),
        published_bytes=published_bytes-(CASE WHEN OLD.state='completed' THEN OLD.length ELSE 0 END),
        processed_bytes=processed_bytes-OLD.processed_bytes,
        estimated_bytes=estimated_bytes-(CASE WHEN OLD.state NOT IN ('skipped','unavailable','conflict','directory_exists')
            THEN OLD.length + coalesce(json_extract(OLD.expected,'$.length'),0) ELSE 0 END)
    WHERE job=OLD.job;
END;
