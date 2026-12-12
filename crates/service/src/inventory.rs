use std::io;

use rusqlite::Connection;

use crate::backup::database::sql;

pub const MAX_ENTRIES: usize = 1_000_000;
pub const MAX_NAME_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_PATH_BYTES: usize = 32_768;

#[cfg(windows)]
pub fn configure_workspace(state: &std::path::Path) -> io::Result<()> {
    let directory = state.join("sqlite-temp");
    crate::backup::filesystem::private_directory(&directory)?;
    let directory = directory.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    let db = Connection::open_in_memory().map_err(sql)?;
    let quoted: String = db
        .query_row("SELECT quote(?1)", [directory], |row| row.get(0))
        .map_err(sql)?;
    // The bundled SQLite Windows VFS otherwise inherits the host TEMP ACL.
    // This process-wide pragma is written once, before other SQLite clients
    // or worker threads start, and changes no OS setting.
    db.execute_batch(&format!("PRAGMA temp_store_directory={quoted};"))
        .map_err(sql)?;
    let actual: String = db
        .pragma_query_value(None, "temp_store_directory", |row| row.get(0))
        .map_err(sql)?;
    if actual != directory {
        return Err(io::Error::other(
            "SQLite temporary directory was not secured",
        ));
    }
    Ok(())
}

// SQLite owns and deletes the temporary database. Dirty pages may spill when
// the bounded page cache fills.
pub fn workspace() -> io::Result<Connection> {
    let db = Connection::open_in_memory().map_err(sql)?;
    db.execute_batch(
        "PRAGMA temp_store=FILE; PRAGMA temp.cache_size=-2048; PRAGMA temp.max_page_count=524288;",
    )
    .map_err(sql)?;
    Ok(db)
}

#[derive(Default)]
pub struct Budget {
    pub entries: usize,
    pub bytes: usize,
}

impl Budget {
    pub fn add(&mut self, bytes: usize) -> io::Result<()> {
        if bytes > MAX_PATH_BYTES
            || self.entries >= MAX_ENTRIES
            || bytes > MAX_NAME_BYTES.saturating_sub(self.bytes)
        {
            return Err(limit());
        }
        self.entries += 1;
        self.bytes += bytes;
        Ok(())
    }
}

pub fn limit() -> io::Error {
    io::Error::new(
        io::ErrorKind::FileTooLarge,
        "directory inventory budget exceeded",
    )
}

#[cfg(test)]
pub fn report_workspace(label: &str, db: &Connection) {
    if std::env::var_os("FORTRESS_STAGE92_REPORT_TEMP").is_none() {
        return;
    }
    let read = |pragma| {
        db.pragma_query_value(Some("temp"), pragma, |row| {
            crate::backup::database::natural(row, 0)
        })
        .unwrap()
    };
    println!(
        "STAGE92_TEMP label={label} pages={} bytes={}",
        read("page_count"),
        read("page_count") * read("page_size")
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_backed_workspace_applies_a_hard_sqlite_size_limit() {
        let db = workspace().unwrap();
        db.execute_batch("PRAGMA temp.max_page_count=4; CREATE TEMP TABLE sample(value BLOB);")
            .unwrap();
        let error = db
            .execute("INSERT INTO sample VALUES(zeroblob(65536))", [])
            .unwrap_err();
        assert_eq!(sql(error).kind(), io::ErrorKind::StorageFull);
        let count: i64 = db
            .query_row("SELECT count(*) FROM sample", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }
}
