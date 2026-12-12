use std::cmp::Ordering;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, Row, functions::FunctionFlags, params};

use super::{Entry, Kind};
use crate::Stop;
use crate::backup::database::{natural, sql};
use crate::inventory::{Budget, MAX_NAME_BYTES, MAX_PATH_BYTES};
#[cfg(windows)]
use crate::path_starts_with;
use crate::settings::{SavedDirectory, verify_components};

pub(super) struct Snapshot {
    db: Connection,
    budget: Budget,
    pub files: usize,
}

impl Snapshot {
    #[cfg(test)]
    pub(super) fn invalidate_for_test(&self) {
        self.db.execute_batch("DROP TABLE paths;").unwrap();
    }

    fn new(saved: &SavedDirectory) -> io::Result<Self> {
        let db = crate::inventory::workspace()?;
        db.execute_batch(
            "PRAGMA temp.cache_size=-512; PRAGMA temp.max_page_count=131072;
            CREATE TEMP TABLE paths(path BLOB PRIMARY KEY, kind INTEGER NOT NULL, size INTEGER,
                modified BLOB, pending INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
            CREATE INDEX pending_paths ON paths(path) WHERE pending=1;",
        )
        .map_err(sql)?;
        let saved = saved.clone();
        let flags = FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC;
        db.create_scalar_function("watched", 1, flags, move |ctx| {
            Ok(!saved.ignores(&decode(ctx.get_raw(0).as_blob()?)?))
        })
        .map_err(sql)?;
        #[cfg(windows)]
        db.create_scalar_function("below", 2, flags, |ctx| {
            let path = decode(ctx.get_raw(0).as_blob()?)?;
            let parent = decode(ctx.get_raw(1).as_blob()?)?;
            Ok(path.components().count() > parent.components().count()
                && path_starts_with(&path, &parent))
        })
        .map_err(sql)?;
        Ok(Self {
            db,
            budget: Budget::default(),
            files: 0,
        })
    }

    pub fn len(&self) -> usize {
        self.budget.entries
    }

    pub fn get(&self, path: &Path) -> io::Result<Option<Entry>> {
        self.get_key(&encode(path))
    }

    fn get_key(&self, key: &[u8]) -> io::Result<Option<Entry>> {
        self.db
            .prepare_cached("SELECT kind,size,modified FROM paths WHERE path=?1")
            .map_err(sql)?
            .query_row([key], |row| metadata(row, 0))
            .optional()
            .map_err(sql)
    }

    pub fn insert(&mut self, path: &Path, entry: Entry) -> io::Result<()> {
        let key = encode(path);
        let old = self.get_key(&key)?;
        let mut budget = Budget {
            entries: self.budget.entries,
            bytes: self.budget.bytes,
        };
        if old.is_none() {
            budget.add(key.len())?;
        }
        self.db.prepare_cached("INSERT INTO paths(path,kind,size,modified) VALUES(?1,?2,?3,?4)
            ON CONFLICT(path) DO UPDATE SET kind=excluded.kind,size=excluded.size,modified=excluded.modified")
            .map_err(sql)?.execute(params![key, entry.kind as i64, entry.size.map(|size| size as i64),
                entry.modified.map(time_bytes)]).map_err(sql)?;
        self.files += usize::from(entry.kind == Kind::File);
        self.files -= usize::from(old.is_some_and(|entry| entry.kind == Kind::File));
        self.budget = budget;
        Ok(())
    }

    pub fn remove_subtree(&mut self, path: &Path, directory: bool) -> io::Result<()> {
        if directory {
            return self.replace_subtree(path, directory, None);
        }
        let key = encode(path);
        if let Some(entry) = self.get_key(&key)? {
            self.db
                .prepare_cached("DELETE FROM paths WHERE path=?1")
                .map_err(sql)?
                .execute([&key])
                .map_err(sql)?;
            self.budget.bytes -= key.len();
            self.budget.entries -= 1;
            self.files -= usize::from(entry.kind == Kind::File);
        }
        Ok(())
    }

    pub fn rename(
        &mut self,
        from: &Path,
        to: &Path,
        entry: Entry,
        include_to: bool,
    ) -> io::Result<()> {
        self.replace_subtree(
            from,
            entry.kind == Kind::Directory,
            include_to.then_some((to, entry)),
        )
    }

    fn replace_subtree(
        &mut self,
        path: &Path,
        directory: bool,
        to: Option<(&Path, Entry)>,
    ) -> io::Result<()> {
        let key = encode(path);
        let mut low = key.clone();
        low.extend(SEPARATOR);
        let mut high = low.clone();
        *high.last_mut().expect("path separator") += 1;
        let tx = self.db.unchecked_transaction().map_err(sql)?;
        // Linux byte order permits a key range. Windows needs the same
        // ordinal case-insensitive component comparison as the native adapter.
        #[cfg(target_os = "linux")]
        const DESCENDANTS: &str = "path>=?3 AND path<?4";
        #[cfg(windows)]
        const DESCENDANTS: &str = "below(path,?1)";
        let directory_scope = format!("path=?1 OR (?2 AND ({DESCENDANTS}))");
        #[cfg(windows)]
        let directory_args = params![key, directory];
        #[cfg(target_os = "linux")]
        let directory_args = params![key, directory, low, high];
        let (scope, scope_args) = if directory {
            (directory_scope.as_str(), directory_args)
        } else {
            ("path=?1", params![key])
        };
        if let Some((to, _)) = to.filter(|_| directory) {
            let mut prefix = encode(to);
            prefix.extend(SEPARATOR);
            tx.execute_batch(
                "CREATE TEMP TABLE moved(path BLOB PRIMARY KEY, kind INTEGER,
                size INTEGER, modified BLOB) WITHOUT ROWID;",
            )
            .map_err(sql)?;
            let statement = format!(
                "INSERT INTO moved SELECT CAST(?5 || substr(path,?6) AS BLOB),
                kind,size,modified FROM paths WHERE path!=?1 AND ?2 AND ({DESCENDANTS})"
            );
            // SQLite binds numbered placeholders up to the largest index.
            tx.execute(
                &statement,
                params![key, directory, low, high, prefix, low.len() as i64 + 1],
            )
            .map_err(sql)?;
        }
        let before = summary(&tx, &format!("FROM paths WHERE {scope}"), scope_args)?;
        tx.execute(&format!("DELETE FROM paths WHERE {scope}"), scope_args)
            .map_err(sql)?;
        let mut result = (
            self.budget.entries - before.0,
            self.budget.bytes - before.1,
            self.files - before.2,
        );
        if let Some((to, entry)) = to {
            let to = encode(to);
            if directory {
                tx.execute("DELETE FROM moved WHERE NOT watched(path)", [])
                    .map_err(sql)?;
                let moved = summary(
                    &tx,
                    "FROM moved WHERE NOT EXISTS(SELECT 1 FROM paths p WHERE p.path=moved.path)",
                    [],
                )?;
                let oversized: bool = tx
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM moved WHERE length(path)>?1)",
                        [MAX_PATH_BYTES as i64],
                        |row| row.get(0),
                    )
                    .map_err(sql)?;
                let overwritten = summary(
                    &tx,
                    "FROM paths WHERE EXISTS(SELECT 1 FROM moved m WHERE m.path=paths.path)",
                    [],
                )?;
                let moved_files = summary(&tx, "FROM moved", [])?.2;
                result.0 += moved.0;
                result.1 += moved.1;
                result.2 = result.2 + moved_files - overwritten.2;
                if oversized
                    || result.0 > crate::inventory::MAX_ENTRIES
                    || result.1 > MAX_NAME_BYTES
                {
                    return Err(crate::inventory::limit());
                }
                tx.execute(
                    "INSERT OR REPLACE INTO paths(path,kind,size,modified)
                    SELECT path,kind,size,modified FROM moved",
                    [],
                )
                .map_err(sql)?;
                tx.execute_batch("DROP TABLE moved;").map_err(sql)?;
            }
            let old = tx
                .query_row("SELECT kind FROM paths WHERE path=?1", [&to], |row| {
                    row.get::<_, i64>(0)
                })
                .optional()
                .map_err(sql)?;
            if old.is_none() {
                let mut budget = Budget {
                    entries: result.0,
                    bytes: result.1,
                };
                budget.add(to.len())?;
                (result.0, result.1) = (budget.entries, budget.bytes);
            }
            result.2 += usize::from(entry.kind == Kind::File);
            result.2 -= usize::from(old == Some(Kind::File as i64));
            tx.execute(
                "INSERT OR REPLACE INTO paths(path,kind,size,modified) VALUES(?1,?2,?3,?4)",
                params![
                    to,
                    entry.kind as i64,
                    entry.size.map(|s| s as i64),
                    entry.modified.map(time_bytes)
                ],
            )
            .map_err(sql)?;
        }
        tx.commit().map_err(sql)?;
        (self.budget.entries, self.budget.bytes, self.files) = result;
        Ok(())
    }

    pub fn scan(directory: &SavedDirectory, stop: &Stop) -> io::Result<Self> {
        let mut snapshot = Self::new(directory)?;
        let root = Path::new(&directory.options.path);
        let tx = snapshot.db.unchecked_transaction().map_err(sql)?;
        {
            let mut insert = tx
                .prepare("INSERT INTO paths VALUES(?1,?2,?3,?4,?5)")
                .map_err(sql)?;
            let mut frontier = tx
                .prepare("SELECT path FROM paths WHERE pending=1 ORDER BY path LIMIT 1")
                .map_err(sql)?;
            let mut pop = tx
                .prepare("UPDATE paths SET pending=0 WHERE path=?1")
                .map_err(sql)?;
            let mut relative = PathBuf::new();
            loop {
                check(stop)?;
                let path = root.join(&relative);
                verify_components(&path)?;
                #[cfg(windows)]
                let entries = fs::read_dir(&path)?;
                #[cfg(target_os = "linux")]
                let (_directory, entries) = fortress_platform_linux::read_directory(&path)?;
                for entry in entries {
                    check(stop)?;
                    let entry = entry?;
                    let relative = relative.join(entry.file_name());
                    if directory.ignores(&relative) {
                        continue;
                    }
                    let entry = match entry.metadata() {
                        Ok(metadata) => Entry::metadata(&metadata),
                        Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                        Err(error) => return Err(error),
                    };
                    let key = encode(&relative);
                    snapshot.budget.add(key.len())?;
                    snapshot.files += usize::from(entry.kind == Kind::File);
                    let pending = directory.options.recursive && entry.kind == Kind::Directory;
                    insert
                        .execute(params![
                            key,
                            entry.kind as i64,
                            entry.size.map(|s| s as i64),
                            entry.modified.map(time_bytes),
                            pending
                        ])
                        .map_err(sql)?;
                }
                let Some(key) = frontier
                    .query_row([], |row| row.get::<_, Vec<u8>>(0))
                    .optional()
                    .map_err(sql)?
                else {
                    break;
                };
                relative = decode(&key).map_err(sql)?;
                pop.execute([key]).map_err(sql)?;
            }
        }
        tx.commit().map_err(sql)?;
        #[cfg(test)]
        crate::inventory::report_workspace("watch", &snapshot.db);
        Ok(snapshot)
    }

    pub fn differences(&self, new: &Self, stop: &Stop) -> io::Result<u64> {
        const ROWS: &str = "SELECT path,kind,size,modified FROM paths ORDER BY path";
        let mut old = self.db.prepare(ROWS).map_err(sql)?;
        let mut new = new.db.prepare(ROWS).map_err(sql)?;
        let mut old = old.query([]).map_err(sql)?;
        let mut new = new.query([]).map_err(sql)?;
        fn next(rows: &mut rusqlite::Rows<'_>) -> io::Result<Option<(Vec<u8>, Entry)>> {
            rows.next()
                .and_then(|row| {
                    row.map(|row| Ok((row.get(0)?, metadata(row, 1)?)))
                        .transpose()
                })
                .map_err(sql)
        }
        let mut left = next(&mut old)?;
        let mut right = next(&mut new)?;
        let mut changed = 0;
        loop {
            check(stop)?;
            match (&left, &right) {
                (None, None) => return Ok(changed),
                (Some(_), None) => {
                    left = next(&mut old)?;
                    changed += 1;
                }
                (None, Some(_)) => {
                    right = next(&mut new)?;
                    changed += 1;
                }
                (Some((a, before)), Some((b, after))) => match a.cmp(b) {
                    Ordering::Less => {
                        left = next(&mut old)?;
                        changed += 1;
                    }
                    Ordering::Greater => {
                        right = next(&mut new)?;
                        changed += 1;
                    }
                    Ordering::Equal => {
                        changed += u64::from(before != after);
                        left = next(&mut old)?;
                        right = next(&mut new)?;
                    }
                },
            }
        }
    }
}

fn summary(
    db: &Connection,
    scope: &str,
    params: impl rusqlite::Params,
) -> io::Result<(usize, usize, usize)> {
    db.query_row(
        &format!("SELECT count(*),coalesce(sum(length(path)),0),coalesce(sum(kind=0),0) {scope}"),
        params,
        |row| {
            Ok((
                natural(row, 0)? as usize,
                natural(row, 1)? as usize,
                natural(row, 2)? as usize,
            ))
        },
    )
    .map_err(sql)
}

fn metadata(row: &Row<'_>, start: usize) -> rusqlite::Result<Entry> {
    let kind = match row.get::<_, i64>(start)? {
        0 => Kind::File,
        1 => Kind::Directory,
        2 => Kind::Link,
        3 => Kind::Unknown,
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    let size = row
        .get::<_, Option<i64>>(start + 1)?
        .map(|size| size as u64);
    let modified = row.get::<_, Option<[u8; 13]>>(start + 2)?.and_then(|data| {
        let seconds = u64::from_le_bytes(data[1..9].try_into().ok()?);
        let nanos = u32::from_le_bytes(data[9..].try_into().ok()?);
        let duration = Duration::new(seconds, nanos);
        if data[0] == 0 {
            UNIX_EPOCH.checked_add(duration)
        } else {
            UNIX_EPOCH.checked_sub(duration)
        }
    });
    Ok(Entry {
        kind,
        size,
        modified,
    })
}

fn time_bytes(time: SystemTime) -> [u8; 13] {
    let mut data = [0; 13];
    let duration = time.duration_since(UNIX_EPOCH).unwrap_or_else(|error| {
        data[0] = 1;
        error.duration()
    });
    data[1..9].copy_from_slice(&duration.as_secs().to_le_bytes());
    data[9..].copy_from_slice(&duration.subsec_nanos().to_le_bytes());
    data
}

fn check(stop: &Stop) -> io::Result<()> {
    if stop.wait(Some(Duration::ZERO))? {
        return Err(io::ErrorKind::Interrupted.into());
    }
    Ok(())
}

#[cfg(windows)]
const SEPARATOR: [u8; 2] = [0, b'\\'];
#[cfg(target_os = "linux")]
const SEPARATOR: [u8; 1] = [b'/'];

#[cfg(windows)]
fn encode(path: &Path) -> Vec<u8> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str()
        .encode_wide()
        .map(|unit| {
            if unit == u16::from(b'/') {
                u16::from(b'\\')
            } else {
                unit
            }
        })
        .flat_map(u16::to_be_bytes)
        .collect()
}

#[cfg(windows)]
fn decode(key: &[u8]) -> rusqlite::Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    let (units, remainder) = key.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(rusqlite::Error::InvalidQuery);
    }
    let wide: Vec<_> = units.iter().copied().map(u16::from_be_bytes).collect();
    Ok(OsString::from_wide(&wide).into())
}

#[cfg(target_os = "linux")]
fn encode(path: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    path.as_os_str().as_bytes().to_vec()
}

#[cfg(target_os = "linux")]
fn decode(key: &[u8]) -> rusqlite::Result<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    Ok(OsString::from_vec(key.to_vec()).into())
}
