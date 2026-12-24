use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::AtomicBool;

use fortress_core::{DirectoryId, IncidentId, ProtectionProfile, SnapshotId};
use fortress_ipc::{
    AdminCommand, BackupCommand, BackupMode, BackupPolicy, Command, ConflictPolicy,
    DirectoryOptions, FileFilter, IncidentFilter, JournalFilter, Page, Password, RecoveryCommand,
    ReplyError, RiskCommand, SnapshotFilter,
};
use serde_json::Value;
use slint::SharedString;

use crate::{
    Action, Entry, Metric,
    client::Session,
    preferences::{Preferences, size},
    recovery::{Draft, conflict},
};

#[path = "management.rs"]
mod management;
use management::Management;

const PAGE: u16 = 24;
const OVERVIEW: i32 = 0;
const DIRECTORIES: i32 = 1;
const BACKUPS: i32 = 2;
const RECOVERY: i32 = 3;
const INCIDENTS: i32 = 4;
const JOURNAL: i32 = 5;
const SETTINGS: i32 = 6;
const ADMINISTRATION: i32 = 7;

#[derive(Clone, Copy, Default, Eq, PartialEq)]
enum Catalog {
    #[default]
    Points,
    Tree,
    Search,
    Versions,
    Jobs,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Dialog {
    Login,
    Enroll,
    Folder,
    RenameDirectory,
    Remove,
    Prepare,
    Destination,
    Confirm,
    CancelJob,
    Refuse,
    Filters,
    Severity,
    Preferences,
    Setup,
    About,
    Management(management::Prompt),
}

pub enum Event {
    Action {
        code: String,
        key: String,
        index: i32,
    },
    Submit {
        first: zeroize::Zeroizing<String>,
        second: zeroize::Zeroizing<String>,
        index: i32,
    },
}

pub struct Delivery {
    pub screen: Screen,
    pub modal: Modal,
    pub prefs: Preferences,
    pub notice: SharedString,
    pub error: bool,
    pub field: Option<SharedString>,
    pub reset_fields: bool,
    pub reset_query: bool,
}

#[derive(Default)]
pub struct Screen {
    pub page: i32,
    pub service_tone: i32,
    pub filter: i32,
    pub title: SharedString,
    pub summary: SharedString,
    pub service: SharedString,
    pub mode: SharedString,
    pub coverage: SharedString,
    pub hero_title: SharedString,
    pub hero_body: SharedString,
    pub headline: SharedString,
    pub detail_title: SharedString,
    pub detail: SharedString,
    pub query: SharedString,
    pub search_label: SharedString,
    pub empty: SharedString,
    pub page_label: SharedString,
    pub progress_label: SharedString,
    pub path: SharedString,
    pub administrator: SharedString,
    pub signed_in: bool,
    pub is_overview: bool,
    pub searchable: bool,
    pub paging: bool,
    pub previous: bool,
    pub next: bool,
    pub progress: f32,
    actions: Vec<Action>,
    tabs: Vec<Action>,
    rows: Vec<Entry>,
    metrics: Vec<Metric>,
    detail_actions: Vec<Action>,
    detail_rows: Vec<Entry>,
    filter_options: Vec<SharedString>,
}

impl Screen {
    pub fn to_slint(view: Screen, previous: crate::Screen) -> crate::Screen {
        crate::Screen {
            page: view.page,
            service_tone: view.service_tone,
            filter: view.filter,
            title: view.title,
            summary: view.summary,
            service: view.service,
            mode: view.mode,
            coverage: view.coverage,
            hero_title: view.hero_title,
            hero_body: view.hero_body,
            headline: view.headline,
            detail_title: view.detail_title,
            detail: view.detail,
            query: view.query,
            search_label: view.search_label,
            empty: view.empty,
            page_label: view.page_label,
            progress_label: view.progress_label,
            path: view.path,
            administrator: view.administrator,
            signed_in: view.signed_in,
            is_overview: view.is_overview,
            searchable: view.searchable,
            paging: view.paging,
            previous: view.previous,
            next: view.next,
            progress: view.progress,
            actions: update_model(previous.actions, view.actions),
            tabs: update_model(previous.tabs, view.tabs),
            rows: update_model(previous.rows, view.rows),
            metrics: update_model(previous.metrics, view.metrics),
            detail_actions: update_model(previous.detail_actions, view.detail_actions),
            detail_rows: update_model(previous.detail_rows, view.detail_rows),
            filter_options: update_model(previous.filter_options, view.filter_options),
        }
    }
}

#[derive(Default)]
pub struct Modal {
    pub kind: SharedString,
    pub title: SharedString,
    pub body: SharedString,
    pub field: SharedString,
    pub second: SharedString,
    pub submit: SharedString,
    pub cancel: SharedString,
    choices: Vec<SharedString>,
}

impl Modal {
    pub fn to_slint(view: Modal, previous: crate::Modal) -> crate::Modal {
        crate::Modal {
            kind: view.kind,
            title: view.title,
            body: view.body,
            field: view.field,
            second: view.second,
            submit: view.submit,
            cancel: view.cancel,
            choices: update_model(previous.choices, view.choices),
        }
    }
}

fn update_model<T: Clone + PartialEq + 'static>(
    previous: slint::ModelRc<T>,
    rows: Vec<T>,
) -> slint::ModelRc<T> {
    use slint::Model;
    if previous.iter().eq(rows.iter().cloned()) {
        return previous;
    }
    if previous.row_count() == rows.len()
        && let Some(model) = previous.as_any().downcast_ref::<slint::VecModel<T>>()
    {
        for (index, row) in rows.into_iter().enumerate() {
            if model.row_data(index).as_ref() != Some(&row) {
                model.set_row_data(index, row);
            }
        }
        return previous;
    }
    slint::ModelRc::new(slint::VecModel::from(rows))
}

pub struct App {
    pub prefs: Preferences,
    session: Session,
    management: Management,
    section: i32,
    catalog: Catalog,
    directory: Option<DirectoryId>,
    incident: Option<IncidentId>,
    journal: Option<Value>,
    snapshot: Option<SnapshotId>,
    file: Option<Value>,
    parent: String,
    checked: BTreeSet<String>,
    scoped: Option<DirectoryId>,
    query: String,
    filter: i32,
    severity: Option<String>,
    first_date: Option<i64>,
    last_date: Option<i64>,
    page: u32,
    next: Option<u32>,
    cursors: Vec<u32>,
    detail_versions: bool,
    rows: Vec<Value>,
    details: Vec<Value>,
    roots: Vec<Value>,
    pending: Option<Draft>,
    plan: Option<Value>,
    restore_job: Option<SnapshotId>,
    backup_job: Option<String>,
    backup_cursor: Option<String>,
    backup_history: Vec<Option<String>>,
    status: Value,
    caps: Value,
    storage: Value,
    jobs_seen: Vec<(String, String)>,
    recent_journal: Option<String>,
    storage_warning: bool,
    dialog: Option<Dialog>,
    setup: bool,
    notice: String,
    error: bool,
    field: Option<SharedString>,
    reset_fields: bool,
    reset_query: bool,
}

impl App {
    pub fn new() -> Self {
        let prefs = Preferences::load();
        Self {
            prefs,
            session: Session::new(),
            management: Management::default(),
            section: OVERVIEW,
            catalog: Catalog::Points,
            directory: None,
            incident: None,
            journal: None,
            snapshot: None,
            file: None,
            parent: String::new(),
            checked: BTreeSet::new(),
            scoped: None,
            query: String::new(),
            filter: 0,
            severity: None,
            first_date: None,
            last_date: None,
            page: 0,
            next: None,
            cursors: Vec::new(),
            detail_versions: false,
            rows: Vec::new(),
            details: Vec::new(),
            roots: Vec::new(),
            pending: None,
            plan: None,
            restore_job: None,
            backup_job: None,
            backup_cursor: None,
            backup_history: Vec::new(),
            status: Value::Null,
            caps: Value::Null,
            storage: Value::Null,
            jobs_seen: Vec::new(),
            recent_journal: None,
            storage_warning: false,
            dialog: (!prefs.setup_complete).then_some(Dialog::Setup),
            setup: !prefs.setup_complete,
            notice: String::new(),
            error: false,
            field: None,
            reset_fields: true,
            reset_query: true,
        }
    }

    pub fn handle(&mut self, event: Event, stopped: &AtomicBool) {
        let result = match event {
            Event::Action { code, key, index } => self.action(&code, &key, index, stopped),
            Event::Submit {
                first,
                second,
                index,
            } => self.submit(&first, &second, index),
        };
        if let Err(error) = result {
            self.fail(&error);
        }
    }

    pub fn close(&mut self) {
        self.session.logout();
    }

    fn fail(&mut self, error: &ReplyError) {
        self.notice = self.prefs.error(&error.code);
        self.error = true;
        if matches!(
            error.code.as_str(),
            "ADMIN_SESSION_REQUIRED" | "ADMIN_SESSION_INVALID"
        ) {
            self.open(Dialog::Login);
        }
    }

    fn info(&mut self, english: &str, russian: &str) {
        if self.prefs.notifications {
            self.notice = self.prefs.t(english, russian).into();
            self.error = false;
        }
    }

    fn open(&mut self, dialog: Dialog) {
        self.dialog = Some(dialog);
        self.reset_fields = true;
    }

    fn close_dialog(&mut self) {
        self.dialog = None;
        self.reset_fields = true;
    }

    fn leave_administration(&mut self) {
        self.management = Management::default();
        if matches!(self.dialog, Some(Dialog::Management(_))) {
            self.close_dialog();
        }
        if self.section == ADMINISTRATION {
            self.go(SETTINGS);
        }
    }

    fn clear_page(&mut self) {
        self.page = 0;
        self.next = None;
        self.cursors.clear();
        self.backup_cursor = None;
        self.backup_history.clear();
    }

    fn go(&mut self, section: i32) {
        self.section = section.clamp(OVERVIEW, ADMINISTRATION);
        self.scoped = None;
        self.incident = None;
        self.detail_versions = false;
        self.journal = None;
        self.query.clear();
        self.filter = 0;
        self.severity = None;
        self.first_date = None;
        self.last_date = None;
        self.reset_query = true;
        self.clear_page();
        self.rows.clear();
        self.details.clear();
        if section == BACKUPS {
            self.catalog = Catalog::Points;
        }
    }

    fn catalog(&mut self, catalog: Catalog) {
        self.catalog = catalog;
        self.filter = 0;
        self.query.clear();
        self.reset_query = true;
        self.clear_page();
    }

    fn browse(&mut self, id: SnapshotId) {
        self.snapshot = Some(id);
        self.parent.clear();
        self.checked.clear();
        self.file = None;
        self.catalog(Catalog::Tree);
    }

    fn begin_restore(&mut self, draft: Draft) {
        self.go(RECOVERY);
        self.pending = Some(draft);
        self.plan = None;
        self.restore_job = None;
        self.open(Dialog::Prepare);
    }

    fn action(
        &mut self,
        code: &str,
        key: &str,
        index: i32,
        stopped: &AtomicBool,
    ) -> Result<(), ReplyError> {
        match code {
            "page" => self.go(index),
            "about" => self.open(Dialog::About),
            "management" => {
                if self.session.active() {
                    self.go(ADMINISTRATION);
                } else {
                    self.management.enter_after_login = true;
                    self.action("admin", "", 0, stopped)?;
                }
            }
            "refresh" => {}
            "open-recovery" => self.go(BACKUPS),
            "open-incidents" => {
                self.go(INCIDENTS);
                self.filter = 1;
            }
            "dismiss" => self.notice.clear(),
            "admin" => {
                if self.session.active() {
                    self.session.logout();
                    self.leave_administration();
                    self.info(
                        "Administrator session ended.",
                        "Сеанс администратора завершён.",
                    );
                } else if self
                    .session
                    .data(Command::Admin(AdminCommand::Status))
                    .ok()
                    .and_then(|value| value["enrolled"].as_bool())
                    == Some(false)
                {
                    self.open(Dialog::Enroll);
                } else {
                    self.open(Dialog::Login);
                }
            }
            "add" => self.open(Dialog::Folder),
            "rename-directory" => self.open(Dialog::RenameDirectory),
            "pick" => match crate::picker::directory(stopped) {
                Ok(Some(path)) => self.field = Some(path.into()),
                Ok(None) => {}
                Err(_) => return Err(ReplyError::code("FOLDER_PICKER_UNAVAILABLE")),
            },
            "cancel-dialog" => {
                if self.dialog == Some(Dialog::Setup) {
                    self.setup = false;
                }
                self.management.enter_after_login = false;
                self.close_dialog();
            }
            "remove" => self.open(Dialog::Remove),
            "pause" | "resume" => {
                let id = self.directory.ok_or_else(invalid)?;
                self.session.request(if code == "pause" {
                    Command::Pause { id }
                } else {
                    Command::Resume { id }
                })?;
            }
            "backup" => {
                if self.directory.is_none() && self.roots.len() == 1 {
                    self.directory = text(&self.roots[0], "id").parse().ok();
                }
                if let Some(directory) = self.directory {
                    let job = self
                        .session
                        .data(Command::Backup(BackupCommand::Create { directory }))?;
                    self.backup_job = job["job"].as_str().map(str::to_owned);
                    if !self.setup {
                        self.go(BACKUPS);
                        self.catalog(Catalog::Jobs);
                    }
                    self.info("Backup queued.", "Резервирование поставлено в очередь.");
                } else {
                    self.go(DIRECTORIES);
                }
            }
            "linked-backups" | "linked-incidents" => {
                let directory = self.directory;
                self.go(if code == "linked-backups" {
                    BACKUPS
                } else {
                    INCIDENTS
                });
                self.scoped = directory;
            }
            "all-roots" => {
                self.scoped = None;
                self.clear_page();
            }
            "points" => self.catalog(Catalog::Points),
            "find-files" => self.catalog(Catalog::Search),
            "backup-jobs" => self.catalog(Catalog::Jobs),
            "recovery-jobs" => {
                self.restore_job = None;
                self.pending = None;
                self.plan = None;
                self.clear_page();
            }
            "up" => {
                self.parent = self
                    .parent
                    .rsplit_once('/')
                    .map_or("", |(parent, _)| parent)
                    .into();
                self.clear_page();
            }
            "versions" => self.catalog(Catalog::Versions),
            "references" => {
                if let Some(file) = &self.file {
                    self.details = list(&self.session.data(Command::Recovery(
                        RecoveryCommand::References {
                            id: text(file, "id").parse().map_err(|_| invalid())?,
                            page: Page {
                                offset: 0,
                                limit: Some(PAGE),
                            },
                        },
                    ))?)
                    .to_vec();
                }
            }
            "search" => {
                self.query = key.trim().chars().take(256).collect();
                self.clear_page();
            }
            "filter" if self.section == ADMINISTRATION => {
                self.management.select_group(index);
                self.clear_page();
            }
            "filter" => {
                self.filter = index;
                self.clear_page();
            }
            "dates" => {
                self.roots = self
                    .session
                    .data(Command::List)?
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                self.open(Dialog::Filters);
            }
            "severity" => self.open(Dialog::Severity),
            "next" => {
                if self.section == BACKUPS && self.catalog == Catalog::Jobs {
                    if let Some(cursor) = self.next_backup_cursor() {
                        self.backup_history.push(self.backup_cursor.replace(cursor));
                    }
                } else if let Some(next) = self.next {
                    self.cursors.push(self.page);
                    self.page = next;
                }
            }
            "previous" => {
                if self.section == BACKUPS && self.catalog == Catalog::Jobs {
                    if let Some(previous) = self.backup_history.pop() {
                        self.backup_cursor = previous;
                    }
                } else if let Some(previous) = self.cursors.pop() {
                    self.page = previous;
                }
            }
            "row" => self.activate(key)?,
            "detail-row" => self.detail(key)?,
            "toggle" => {
                if self.section == BACKUPS
                    && self.catalog == Catalog::Tree
                    && !self.checked.remove(key)
                {
                    if self.checked.len() >= 128 {
                        return Err(ReplyError::code("GUI_SELECTION_LIMIT"));
                    }
                    self.checked.insert(key.into());
                }
            }
            "restore-selected" | "restore-all" => {
                let snapshot = self.snapshot.ok_or_else(invalid)?;
                if code == "restore-selected" && self.checked.is_empty() {
                    return Err(invalid());
                }
                self.begin_restore(Draft::snapshot(
                    snapshot,
                    if code == "restore-all" {
                        BTreeSet::new()
                    } else {
                        self.checked.clone()
                    },
                ));
            }
            "restore-version" => {
                let id = self
                    .file
                    .as_ref()
                    .and_then(|row| row["id"].as_str().or(row["version_id"].as_str()))
                    .and_then(|value| value.parse().ok())
                    .ok_or_else(invalid)?;
                self.begin_restore(Draft::version(id));
            }
            "prepare" => self.open(Dialog::Prepare),
            "destination" => {
                self.roots = self
                    .session
                    .data(Command::List)?
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                self.open(Dialog::Destination);
            }
            "start" => self.open(Dialog::Confirm),
            "cancel-job" => self.open(Dialog::CancelJob),
            "incident-history" => self.detail_versions = false,
            "incident-versions" => self.detail_versions = true,
            "refuse" => self.open(Dialog::Refuse),
            "copy" => {
                let value = if self.section == JOURNAL {
                    self.journal.clone().unwrap_or_default()
                } else {
                    self.session.data(Command::Diagnostics)?
                };
                arboard::Clipboard::new()
                    .and_then(|mut clipboard| {
                        clipboard.set_text(serde_json::to_string_pretty(&value).unwrap_or_default())
                    })
                    .map_err(|_| ReplyError::code("CLIPBOARD_UNAVAILABLE"))?;
                self.info("Diagnostics copied.", "Диагностика скопирована.");
            }
            "preferences" => self.open(Dialog::Preferences),
            "language" => {
                self.prefs.russian = !self.prefs.russian;
                self.save()?;
            }
            "time" => {
                self.prefs.local_time = !self.prefs.local_time;
                self.save()?;
            }
            "notifications" => {
                self.prefs.notifications = !self.prefs.notifications;
                self.save()?;
            }
            "setup" => {
                self.setup = true;
                self.open(Dialog::Setup);
            }
            _ if code.starts_with("manage-") => self.management_action(code, key)?,
            _ => return Err(invalid()),
        }
        Ok(())
    }

    fn next_backup_cursor(&self) -> Option<String> {
        let full = self.rows.len() >= usize::from(PAGE);
        full.then(|| self.rows.last().map(|row| text(row, "id").to_owned()))
            .flatten()
    }

    fn activate(&mut self, key: &str) -> Result<(), ReplyError> {
        match self.section {
            OVERVIEW => {
                self.go(JOURNAL);
            }
            DIRECTORIES => self.directory = key.parse().ok(),
            BACKUPS => match self.catalog {
                Catalog::Points => self.browse(key.parse().map_err(|_| invalid())?),
                Catalog::Tree => {
                    let row = self
                        .rows
                        .iter()
                        .find(|row| text(row, "path") == key)
                        .cloned()
                        .ok_or_else(invalid)?;
                    if row["type"] == "directory" {
                        self.parent = key.into();
                        self.clear_page();
                    } else {
                        self.details.clear();
                        self.file = Some(row);
                    }
                }
                Catalog::Search | Catalog::Versions => {
                    self.details.clear();
                    self.file = self.rows.iter().find(|row| text(row, "id") == key).cloned();
                    if self.catalog == Catalog::Search && self.file.is_some() {
                        self.catalog(Catalog::Versions);
                    }
                }
                Catalog::Jobs => self.backup_job = Some(key.into()),
            },
            RECOVERY => {
                if self.restore_job.is_none() && self.pending.is_none() {
                    self.restore_job = key.parse().ok();
                    self.clear_page();
                }
            }
            INCIDENTS => {
                self.incident = key.parse().ok();
                self.detail_versions = false;
            }
            JOURNAL => {
                self.journal = key
                    .parse::<usize>()
                    .ok()
                    .and_then(|index| self.rows.get(index).cloned())
            }
            ADMINISTRATION => self.management.selected = key.to_owned(),
            SETTINGS if !key.is_empty() => {
                self.action(key, "", 0, &AtomicBool::new(false))?;
            }
            _ => {}
        }
        Ok(())
    }

    fn detail(&mut self, key: &str) -> Result<(), ReplyError> {
        if self.section == INCIDENTS && self.detail_versions {
            let row = key
                .parse::<usize>()
                .ok()
                .and_then(|index| self.details.get(index))
                .ok_or_else(invalid)?;
            if row["relation"] != "previous" || row["retention_protected"] != true {
                return Err(ReplyError::code("INCIDENT_PREVIOUS_VERSION_REQUIRED"));
            }
            let path = row["path"]
                .as_str()
                .filter(|path| !path.is_empty())
                .ok_or_else(invalid)?;
            let mut draft = Draft::snapshot(
                text(row, "snapshot").parse().map_err(|_| invalid())?,
                [path.to_owned()].into(),
            );
            draft.incident = self.incident;
            self.begin_restore(draft);
        } else if self.section == BACKUPS && self.catalog == Catalog::Tree {
            self.parent = key.into();
            self.clear_page();
            self.file = None;
        } else if self.section == BACKUPS && !key.is_empty() {
            self.browse(key.parse().map_err(|_| invalid())?);
        }
        Ok(())
    }

    fn submit(&mut self, first: &str, second: &str, index: i32) -> Result<(), ReplyError> {
        let Some(dialog) = self.dialog else {
            return Ok(());
        };
        match dialog {
            Dialog::Management(prompt) => {
                return self.management_submit(prompt, first, second, index);
            }
            Dialog::Login => self.session.login(Password::new(first.into()))?,
            Dialog::Enroll => {
                if first != second {
                    return Err(ReplyError::code("GUI_PASSWORDS_DIFFER"));
                }
                self.session
                    .request(Command::Admin(AdminCommand::Enroll(Password::new(
                        first.into(),
                    ))))?;
                self.session.login(Password::new(first.into()))?;
            }
            Dialog::Folder => {
                let path = Path::new(first);
                if !path.is_absolute() {
                    return Err(ReplyError::code("GUI_ABSOLUTE_DIRECTORY_REQUIRED"));
                }
                let name = if second.trim().is_empty() {
                    path.file_name()
                        .and_then(|value| value.to_str())
                        .unwrap_or("Fortress")
                        .to_owned()
                } else {
                    second.trim().to_owned()
                };
                let profile = ProtectionProfile::Observe;
                let data = self.session.data(Command::Add(DirectoryOptions {
                    path: first.into(),
                    name,
                    recursive: index != 1,
                    exclusions: Vec::new(),
                    profile,
                    debounce_ms: 200,
                }))?;
                self.directory = text(&data, "id").parse().ok();
                self.section = DIRECTORIES;
                self.info(
                    "Folder added. Check the initial backup.",
                    "Каталог добавлен. Проверьте первичную копию.",
                );
            }
            Dialog::RenameDirectory => {
                self.session.request(Command::RenameDirectory {
                    id: self.directory.ok_or_else(invalid)?,
                    name: first.trim().to_owned(),
                })?;
            }
            Dialog::Remove => {
                self.session.request(Command::Remove {
                    id: self.directory.ok_or_else(invalid)?,
                })?;
                self.directory = None;
            }
            Dialog::Destination => {
                let draft = self.pending.as_mut().ok_or_else(invalid)?;
                if draft.incident.is_some() {
                    return Err(invalid());
                }
                draft.target = usize::try_from(index)
                    .ok()
                    .and_then(|index| index.checked_sub(1))
                    .and_then(|index| self.roots.get(index))
                    .and_then(|row| text(row, "id").parse().ok());
                self.plan = None;
                self.open(Dialog::Prepare);
                return Ok(());
            }
            Dialog::Prepare => {
                let draft = self.pending.as_mut().ok_or_else(invalid)?;
                let rate = second.trim();
                draft.bytes_per_second = if rate.is_empty() {
                    None
                } else {
                    Some(
                        rate.parse()
                            .ok()
                            .filter(|&rate| rate == 0 || rate >= 16_384)
                            .ok_or_else(|| ReplyError::code("INVALID_RESTORE_RATE"))?,
                    )
                };
                draft.policy = conflict(index);
                draft.subdirectory = (!first.trim().is_empty()).then(|| first.trim().to_owned());
                self.plan = None;
                self.clear_page();
                let Some(draft) = &self.pending else {
                    return Err(invalid());
                };
                self.plan = Some(self.session.data(Command::Recovery(draft.plan()))?);
            }
            Dialog::Confirm => {
                let draft = self.pending.as_ref().ok_or_else(invalid)?;
                let id = self
                    .plan
                    .as_ref()
                    .and_then(|plan| plan["job"]["id"].as_str())
                    .and_then(|value| value.parse().ok())
                    .ok_or_else(invalid)?;
                self.session.request(Command::Recovery(draft.start(id)))?;
                self.restore_job = Some(id);
                self.clear_page();
                self.info("Recovery queued.", "Восстановление поставлено в очередь.");
            }
            Dialog::CancelJob => {
                let job = self
                    .restore_job
                    .or_else(|| {
                        self.plan
                            .as_ref()?
                            .get("job")?
                            .get("id")?
                            .as_str()?
                            .parse()
                            .ok()
                    })
                    .ok_or_else(invalid)?;
                self.session
                    .request(Command::Recovery(RecoveryCommand::Cancel { job }))?;
            }
            Dialog::Refuse => {
                self.session
                    .request(Command::Risk(RiskCommand::RefuseRecovery {
                        id: self.incident.ok_or_else(invalid)?,
                    }))?;
                self.info("The decision was recorded.", "Решение записано.");
            }
            Dialog::Filters => {
                let first_date = date_filter(first)?;
                let last_date = date_filter(second)?.map(|value| value + 86_399_999);
                if matches!((first_date, last_date), (Some(a), Some(b)) if a > b) {
                    return Err(invalid());
                }
                self.first_date = first_date;
                self.last_date = last_date;
                self.scoped = usize::try_from(index)
                    .ok()
                    .and_then(|index| index.checked_sub(1))
                    .and_then(|index| self.roots.get(index))
                    .and_then(|row| text(row, "id").parse().ok());
                self.clear_page();
            }
            Dialog::Severity => {
                self.severity = ["", "suspicious", "high", "critical"]
                    .get(index as usize)
                    .filter(|value| !value.is_empty())
                    .map(|value| (*value).into());
                self.clear_page();
            }
            Dialog::Preferences => {
                self.prefs.theme = index.clamp(0, 2);
                self.save()?;
            }
            Dialog::Setup => return self.setup_next(index),
            Dialog::About => self.close_dialog(),
        }
        self.close_dialog();
        if self.management.enter_after_login && self.session.active() {
            self.management.enter_after_login = false;
            self.go(ADMINISTRATION);
        }
        if self.setup && matches!(dialog, Dialog::Folder | Dialog::Login | Dialog::Enroll) {
            self.open(Dialog::Setup);
        }
        Ok(())
    }

    fn save(&self) -> Result<(), ReplyError> {
        self.prefs
            .save()
            .map_err(|error| ReplyError::io("GUI_SETTINGS_SAVE_FAILED", &error))
    }

    fn setup_next(&mut self, index: i32) -> Result<(), ReplyError> {
        match self.prefs.setup_step {
            0 => {}
            1 => self.prefs.russian = index == 1,
            2 => self.prefs.theme = index.clamp(0, 2),
            3 => {
                let admin = self.session.data(Command::Admin(AdminCommand::Status))?;
                if !self.session.active() {
                    self.prefs.setup_step = 4;
                    self.save()?;
                    self.open(if admin["enrolled"] == true {
                        Dialog::Login
                    } else {
                        Dialog::Enroll
                    });
                    return Ok(());
                }
            }
            4 => {
                let roots = self.session.data(Command::List)?;
                self.roots = roots.as_array().cloned().unwrap_or_default();
                if self.roots.is_empty() {
                    if !self.session.active() {
                        self.open(Dialog::Login);
                        return Ok(());
                    }
                    self.open(Dialog::Folder);
                    return Ok(());
                }
                self.directory = text(&self.roots[0], "id").parse().ok();
            }
            5 => {
                let Some(directory) = self.directory else {
                    self.prefs.setup_step = 4;
                    return Ok(());
                };
                if !self.session.active() {
                    self.open(Dialog::Login);
                    return Ok(());
                }
                let policy = self.session.data(Command::Backup(BackupCommand::Policy {
                    directory: Some(directory),
                }))?;
                let mut policy: BackupPolicy =
                    serde_json::from_value(policy["policy"].clone()).map_err(|_| invalid())?;
                policy.mode = match index {
                    1 => BackupMode::Manual,
                    2 => BackupMode::Event,
                    _ => BackupMode::Combined,
                };
                self.session
                    .request(Command::Backup(BackupCommand::SetPolicy {
                        directory: Some(directory),
                        policy,
                    }))?;
                let points = self
                    .session
                    .data(Command::Recovery(RecoveryCommand::Snapshots(
                        SnapshotFilter {
                            directory: Some(directory),
                            state: Some("completed".into()),
                            page: Page {
                                offset: 0,
                                limit: Some(1),
                            },
                            ..SnapshotFilter::default()
                        },
                    )))?;
                if list(&points).is_empty() {
                    let job = self
                        .session
                        .data(Command::Backup(BackupCommand::Create { directory }))?;
                    self.backup_job = job["job"].as_str().map(str::to_owned);
                }
            }
            _ => {
                self.prefs.setup_complete = true;
                self.setup = false;
                self.close_dialog();
                self.go(OVERVIEW);
                return self.save();
            }
        }
        self.prefs.setup_step += 1;
        self.save()?;
        self.open(Dialog::Setup);
        Ok(())
    }
}

fn date_filter(value: &str) -> Result<Option<i64>, ReplyError> {
    if value.trim().is_empty() {
        return Ok(None);
    }
    Preferences::date_filter(value.trim())
        .map(Some)
        .ok_or_else(|| ReplyError::code("GUI_DATE_FORMAT"))
}

fn invalid() -> ReplyError {
    ReplyError::code("GUI_INVALID_SELECTION")
}
pub fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field].as_str().unwrap_or("")
}
pub fn list(value: &Value) -> &[Value] {
    value["items"].as_array().map_or(&[], Vec::as_slice)
}
fn strings(values: &[&str]) -> Vec<SharedString> {
    values.iter().map(|text| (*text).into()).collect()
}
fn number(value: &Value, field: &str) -> String {
    value[field]
        .as_u64()
        .map_or("—".into(), |number| number.to_string())
}
fn action(id: &str, label: &str, emphasis: bool) -> Action {
    Action {
        id: id.into(),
        label: label.into(),
        emphasis,
        enabled: true,
    }
}
fn tone(state: &str) -> i32 {
    match state {
        "ERROR" | "critical" | "failed" | "damaged" | "unavailable" => 2,
        "WARN" | "high" | "suspicious" | "partial" | "paused" | "degraded"
        | "recovery_required" => 1,
        "INFO" | "ready" | "verified" | "completed" | "watching" | "normal" | "running" => 0,
        _ => 3,
    }
}

impl App {
    pub fn present(&mut self) -> Delivery {
        self.refresh_connection();
        let mut screen = self.base();
        if !self.status.is_null() || self.section == SETTINGS {
            let result = match self.section {
                OVERVIEW => self.overview(&mut screen),
                DIRECTORIES => self.directories(&mut screen),
                BACKUPS => self.backups(&mut screen),
                RECOVERY => self.recovery(&mut screen),
                INCIDENTS => self.incidents(&mut screen),
                JOURNAL => self.journal(&mut screen),
                ADMINISTRATION => self.administration(&mut screen),
                _ => self.settings(&mut screen),
            };
            if let Err(error) = result {
                let caution = self.prefs.error(&error.code);
                screen.empty = caution.into();
            }
        }
        if !self.status.is_null() && (self.section == OVERVIEW || self.setup) {
            self.check_backup_notice();
        }
        Delivery {
            screen,
            modal: self.modal(),
            prefs: self.prefs,
            notice: self.notice.as_str().into(),
            error: self.error,
            field: self.field.take(),
            reset_fields: std::mem::take(&mut self.reset_fields),
            reset_query: std::mem::take(&mut self.reset_query),
        }
    }

    fn refresh_connection(&mut self) {
        match self.session.data(Command::Status) {
            Ok(status) => self.status = status,
            Err(error) => {
                self.status = Value::Null;
                self.caps = Value::Null;
                self.session.clear();
                self.leave_administration();
                if matches!(error.code.as_str(), "PROTOCOL_VERSION_MISMATCH") {
                    self.fail(&error);
                }
                return;
            }
        }
        let was_active = self.session.active();
        self.session.check();
        if was_active && !self.session.active() {
            self.leave_administration();
            self.info(
                "Administrator session expired.",
                "Срок сеанса администратора истёк.",
            );
        }
        if matches!(self.section, OVERVIEW | SETTINGS) || self.setup {
            self.caps = self
                .session
                .data(Command::ProtectionCapabilities)
                .unwrap_or_default();
        }
    }

    fn base(&self) -> Screen {
        let p = self.prefs;
        let (title, summary) = match self.section {
            DIRECTORIES => (
                p.t("Directories", "Директории"),
                p.t(
                    "Manage the locations Fortress watches.",
                    "Управляйте каталогами, которые наблюдает Fortress.",
                ),
            ),
            BACKUPS => (
                p.t("Backups", "Резервные копии"),
                p.t(
                    "Browse recovery points and find saved files.",
                    "Просматривайте точки восстановления и сохранённые файлы.",
                ),
            ),
            RECOVERY => (
                p.t("Recovery", "Восстановление"),
                p.t(
                    "Preview a plan before applying changes.",
                    "Просмотрите план перед применением изменений.",
                ),
            ),
            INCIDENTS => (
                p.t("Incidents", "Инциденты"),
                p.t(
                    "Review risk signals and affected versions.",
                    "Просматривайте признаки риска и связанные версии.",
                ),
            ),
            JOURNAL => (
                p.t("Journal", "Журнал"),
                p.t(
                    "Read recorded service events and diagnostics.",
                    "Просматривайте события службы и диагностику.",
                ),
            ),
            SETTINGS => (
                p.t("Settings", "Настройки"),
                p.t(
                    "Set interface preferences and inspect capabilities.",
                    "Настройте интерфейс и проверьте возможности защиты.",
                ),
            ),
            ADMINISTRATION => (
                p.t("Administration", "Администрирование"),
                p.t(
                    "Manage service policies and independent backups.",
                    "Управляйте политиками службы и независимыми копиями.",
                ),
            ),
            _ => (
                p.t("Overview", "Обзор"),
                p.t(
                    "Monitoring, backups and recovery at a glance.",
                    "Мониторинг, резервирование и восстановление.",
                ),
            ),
        };
        let disconnected = self.status.is_null();
        let state = text(&self.status, "state");
        let service = if disconnected {
            p.t("Service unavailable", "Служба недоступна")
        } else if state == "running" {
            p.t("Service connected", "Служба подключена")
        } else {
            p.state(state)
        };
        Screen {
            page: self.section,
            title: title.into(),
            summary: summary.into(),
            service: service.into(),
            service_tone: if disconnected { 2 } else { tone(state) },
            mode: p.state(text(&self.caps, "response_mode")).into(),
            signed_in: self.session.active(),
            administrator: if self.section == ADMINISTRATION && self.session.active() {
                let remaining = self.session.remaining();
                format!(
                    "{} · {}:{:02}",
                    p.t("Administrator session", "Сеанс администратора"),
                    remaining / 60,
                    remaining % 60
                )
                .into()
            } else {
                SharedString::default()
            },
            is_overview: self.section == OVERVIEW,
            hero_title: if disconnected {
                p.t("Connect to Fortress", "Подключение к Fortress")
            } else {
                p.t("Your files are monitored", "Fortress наблюдает за файлами")
            }
            .into(),
            hero_body: if disconnected {
                p.t(
                    "Start the background service to load monitoring and backup information.",
                    "Запустите фоновую службу, чтобы загрузить сведения о мониторинге и копиях.",
                )
            } else if self.status["active_count"] == 0 {
                p.t(
                    "No protected directories are being watched.",
                    "Нет директорий с активным мониторингом.",
                )
            } else {
                p.t(
                    "Monitoring and audit are active. Recovery follows the policy for each protected directory.",
                    "Мониторинг и аудит активны. Восстановление выполняется по политике защищённого каталога.",
                )
            }
            .into(),
            empty: if disconnected {
                p.t("Waiting for the service.", "Ожидание службы.")
            } else {
                p.t("Nothing to show here yet.", "Здесь пока нет данных.")
            }
            .into(),
            actions: if disconnected {
                vec![action("refresh", p.t("Reconnect", "Подключить"), true)]
            } else {
                Vec::new()
            },
            query: self.query.as_str().into(),
            filter: self.filter,
            progress: -1.0,
            ..Screen::default()
        }
    }

    fn page(&self) -> Page {
        Page {
            offset: self.page,
            limit: Some(PAGE),
        }
    }

    fn capture_page(&mut self, data: &Value) {
        self.next = data["next_offset"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok());
        self.rows = list(data).to_vec();
    }

    fn paginated(&self, screen: &mut Screen) {
        screen.paging = true;
        screen.previous = !self.cursors.is_empty();
        screen.next = self.next.is_some();
        screen.page_label = (self.cursors.len() + 1).to_string().into();
    }

    fn overview(&mut self, screen: &mut Screen) -> Result<(), ReplyError> {
        let p = self.prefs;
        self.storage = self
            .session
            .data(Command::Backup(BackupCommand::Overview))
            .or_else(|error| {
                if error.code == "INVALID_REQUEST" {
                    self.session.data(Command::Backup(BackupCommand::Status))
                } else {
                    Err(error)
                }
            })
            .unwrap_or_default();
        let replica = self
            .session
            .data(Command::Remote(fortress_ipc::RemoteCommand::Status))
            .unwrap_or_default();
        let risk = self
            .session
            .data(Command::Risk(RiskCommand::Status))
            .unwrap_or_default();
        let points = self
            .session
            .data(Command::Recovery(RecoveryCommand::Snapshots(
                SnapshotFilter {
                    state: Some("completed".into()),
                    page: Page {
                        offset: 0,
                        limit: Some(1),
                    },
                    ..SnapshotFilter::default()
                },
            )))
            .unwrap_or_default();
        screen.hero_title = if self.status["active_count"] == 0 {
            p.t("Monitoring is ready", "Можно настроить мониторинг")
                .into()
        } else if risk["open_incidents"].as_u64().unwrap_or(0) > 0 {
            p.t("Activity needs review", "Активность требует проверки")
                .into()
        } else {
            p.t("Monitoring is active", "Мониторинг активен").into()
        };
        screen.metrics = vec![
            metric(
                p.t("Directories", "Директории"),
                number(&self.status, "directory_count"),
                format!(
                    "{} {}",
                    number(&self.status, "active_count"),
                    p.t("active", "активно")
                ),
            ),
            metric(
                p.t("Open incidents", "Открытые инциденты"),
                number(&risk, "open_incidents"),
                p.t("Awaiting review", "Ожидают проверки"),
            ),
            metric(
                p.t("Recovery points", "Точки восстановления"),
                number(&self.storage, "snapshots"),
                p.t("Complete or partial", "Полные и частичные"),
            ),
            metric(
                p.t("Backup storage", "Хранилище копий"),
                size(self.storage["physical_object_bytes"].as_u64()),
                format!(
                    "{} {}",
                    p.t("Free", "Свободно"),
                    size(self.storage["free_disk_bytes"].as_u64())
                ),
            ),
            metric(
                p.t("Last successful backup", "Последняя успешная копия"),
                p.date(
                    list(&points)
                        .first()
                        .and_then(|value| value["created_utc_ms"].as_i64()),
                ),
                p.t("Completed point", "Завершённая точка"),
            ),
        ];
        if !replica.is_null() {
            screen.metrics.push(metric(
                p.t("Remote copy", "Удалённая копия"),
                management::remote_state(p, text(&replica, "state")).to_owned(),
                p.date(replica["last_success"].as_i64()),
            ));
        }
        screen.actions = vec![
            action("add", p.t("Add directory", "Добавить каталог"), true),
            action("backup", p.t("Back up", "Создать копию"), false),
            action(
                "open-recovery",
                p.t("Recover files", "Восстановить файлы"),
                false,
            ),
            action(
                "open-incidents",
                p.t("Review incidents", "Открыть инциденты"),
                false,
            ),
        ];
        screen.headline = p
            .t(
                "Recent events and running jobs",
                "Последние события и текущие задания",
            )
            .into();
        let recent = self.session.data(Command::Journal(JournalFilter {
            page: Page {
                offset: 0,
                limit: Some(7),
            },
            ..JournalFilter::default()
        }));
        let jobs = self
            .session
            .data(Command::Backup(BackupCommand::Jobs {
                after: None,
                limit: 12,
            }))
            .unwrap_or_default();
        let recovery = self
            .session
            .data(Command::Recovery(RecoveryCommand::Jobs(Page {
                offset: 0,
                limit: Some(8),
            })))
            .unwrap_or_default();
        let mut rows = list(&jobs)
            .iter()
            .filter(|row| active_job(text(row, "state")))
            .map(|row| self.backup_row(row))
            .collect::<Vec<_>>();
        rows.extend(
            list(&recovery)
                .iter()
                .filter(|row| active_job(text(row, "state")))
                .map(|row| self.job_row(row)),
        );
        if let Some(current) = rows.first().filter(|row| !row.progress_label.is_empty()) {
            screen.progress = current.progress;
            screen.progress_label = format!("{} · {}", current.name, current.progress_label).into();
        }
        if let Ok(recent) = recent {
            self.notify_journal(list(&recent));
            rows.extend(
                list(&recent)
                    .iter()
                    .enumerate()
                    .map(|(index, row)| self.journal_row(index, row)),
            );
        }
        if self.storage["free_disk_bytes"]
            .as_u64()
            .is_some_and(|free| free < 512 * 1024 * 1024)
        {
            if !self.storage_warning {
                self.info(
                    "The backup disk is low on space.",
                    "На диске хранилища осталось мало места.",
                );
            }
            self.storage_warning = true;
        } else {
            self.storage_warning = false;
        }
        if self.caps["kernel_audit"]["state"] == "unavailable" {
            screen.hero_body = p
                .t(
                    "The requested kernel adapter is unavailable. Standard monitoring continues.",
                    "Запрошенный адаптер ядра недоступен. Обычный мониторинг продолжается.",
                )
                .into();
        } else if self.caps["kernel_audit"]["state"] == "sampled" {
            screen.hero_body = p
                .t(
                    "Windows kernel audit uses short samples. Standard monitoring continues.",
                    "Ядерный аудит Windows работает короткими выборками. Обычный мониторинг продолжается.",
                )
                .into();
        }
        screen.rows = rows;
        Ok(())
    }

    fn directories(&mut self, screen: &mut Screen) -> Result<(), ReplyError> {
        let p = self.prefs;
        screen.headline = p.t("Protected locations", "Защищаемые каталоги").into();
        screen.actions = vec![action(
            "add",
            p.t("Add directory", "Добавить каталог"),
            true,
        )];
        let directories = self.session.data(Command::DirectoryDashboard)?;
        self.roots = directories.as_array().cloned().unwrap_or_default();
        let risk = self
            .session
            .data(Command::Risk(RiskCommand::Status))
            .unwrap_or_default();
        let risk_rows = risk["directories"].as_array();
        screen.rows = self
            .roots
            .iter()
            .map(|row| {
                let id = text(&row["summary"], "id");
                let state = text(&row["summary"], "state");
                let risk =
                    risk_rows.and_then(|rows| rows.iter().find(|risk| risk["directory"] == id));
                let level = risk.map_or("", |value| text(value, "level"));
                let mut row_view = entry(
                    id,
                    text(&row["summary"], "name"),
                    &display_path(text(&row["options"], "path")),
                    p.state(level),
                    p.state(state),
                    tone(state),
                );
                row_view.selected =
                    self.directory.map(|value| value.to_string()).as_deref() == Some(id);
                row_view.folder = true;
                row_view
            })
            .collect();
        screen.empty = p
            .t(
                "Add a directory to start protecting your files.",
                "Добавьте каталог, чтобы начать наблюдение.",
            )
            .into();
        if let Some(id) = self.directory
            && let Some(selected) = self
                .roots
                .iter()
                .find(|row| row["summary"]["id"] == id.to_string())
        {
            let state = text(&selected["summary"], "state");
            let status = self
                .session
                .data(Command::Backup(BackupCommand::DirectorySummary {
                    directory: id,
                }))
                .unwrap_or_default();
            let last = status["last_complete_utc_ms"].as_i64();
            screen.detail_title = text(&selected["summary"], "name").into();
            screen.detail = format!(
                "{}\n\n{} · {}\n{} {}\n{} {}{}",
                display_path(text(&selected["options"], "path")),
                p.state(state),
                p.state(text(&selected["options"], "profile")),
                p.t("Last complete backup", "Последняя полная копия"),
                p.date(last),
                p.t("Recovery points", "Точки восстановления"),
                number(&status, "snapshots"),
                if last.is_none() {
                    p.t(
                        "\nInitial backup is not complete.",
                        "\nПервичная копия ещё не завершена.",
                    )
                } else {
                    ""
                },
            )
            .into();
            if let Some(code) = selected["last_error"]["code"].as_str() {
                screen.detail = format!("{}\n\n{}", screen.detail, p.error(code)).into();
            }
            if let Ok(risk) = self
                .session
                .data(Command::Risk(RiskCommand::Directory { id }))
            {
                let recommendation = text(&risk["decision"], "recommendation");
                if matches!(
                    recommendation,
                    "RISK_REVIEW_NAME_CHANGES"
                        | "RISK_RECONCILE_AND_REVIEW_GAP"
                        | "RISK_ANALYSIS_UNCERTAIN"
                ) {
                    screen.detail =
                        format!("{}\n\n{}", screen.detail, p.signal(recommendation)).into();
                }
                let analysis = &risk["analysis"];
                let pending = analysis["retry_pending"].as_u64().unwrap_or(0);
                let label = if analysis["incomplete"] == true {
                    p.t("File analysis is incomplete", "Анализ файлов неполон")
                } else if pending != 0 {
                    p.t("File analysis will retry", "Проверка файла будет повторена")
                } else {
                    match analysis["state"].as_str() {
                        Some("pending") => {
                            p.t("File analysis is pending", "Ожидается анализ файла")
                        }
                        _ => "",
                    }
                };
                if !label.is_empty() {
                    let reason = analysis["last_reason"]
                        .as_str()
                        .map(|code| p.signal(code))
                        .unwrap_or("");
                    screen.detail = format!("{}\n\n{}\n{}", screen.detail, label, reason).into();
                }
            }
            screen.detail_actions = vec![
                action("backup", p.t("Back up now", "Создать копию"), true),
                action(
                    "rename-directory",
                    p.t("Change display name", "Изменить имя"),
                    false,
                ),
                action(
                    if state == "paused" { "resume" } else { "pause" },
                    if state == "paused" {
                        p.t("Resume monitoring", "Возобновить мониторинг")
                    } else {
                        p.t("Pause monitoring", "Приостановить мониторинг")
                    },
                    false,
                ),
                action(
                    "linked-backups",
                    p.t("Backups for this directory", "Копии этого каталога"),
                    false,
                ),
                action(
                    "linked-incidents",
                    p.t("Incidents for this directory", "Инциденты этого каталога"),
                    false,
                ),
                action(
                    "remove",
                    p.t("Remove from monitoring", "Исключить из мониторинга"),
                    false,
                ),
            ];
        }
        Ok(())
    }

    fn backups(&mut self, screen: &mut Screen) -> Result<(), ReplyError> {
        let p = self.prefs;
        screen.tabs = vec![
            action(
                "points",
                p.t("Recovery points", "Точки восстановления"),
                matches!(self.catalog, Catalog::Points | Catalog::Tree),
            ),
            action(
                "find-files",
                p.t("Find files", "Поиск файлов"),
                matches!(self.catalog, Catalog::Search | Catalog::Versions),
            ),
            action(
                "backup-jobs",
                p.t("Backup jobs", "Задания резервирования"),
                self.catalog == Catalog::Jobs,
            ),
        ];
        let mut tools = Vec::new();
        if self.scoped.is_some() {
            tools.push(action(
                "all-roots",
                p.t("All directories", "Все каталоги"),
                false,
            ));
        }
        match self.catalog {
            Catalog::Points => {
                screen.searchable = true;
                screen.search_label = p.t("Snapshot UUID", "UUID точки восстановления").into();
                screen.filter_options = strings(&[
                    p.t("Newest first", "Сначала новые"),
                    p.t("Oldest first", "Сначала старые"),
                    p.t("Complete only", "Только полные"),
                    p.t("Partial only", "Только частичные"),
                ]);
                screen.headline = p.t("Restore points", "Точки восстановления").into();
                tools.push(action("dates", p.t("Filters", "Фильтры"), false));
                let id = if self.query.is_empty() {
                    None
                } else {
                    Some(self.query.parse().map_err(|_| invalid())?)
                };
                let data = self
                    .session
                    .data(Command::Recovery(RecoveryCommand::Snapshots(
                        SnapshotFilter {
                            id,
                            directory: self.scoped,
                            earliest: self.first_date,
                            latest: self.last_date,
                            ascending: self.filter == 1,
                            state: match self.filter {
                                2 => Some("completed".into()),
                                3 => Some("partial".into()),
                                _ => None,
                            },
                            page: self.page(),
                            ..SnapshotFilter::default()
                        },
                    )))?;
                self.capture_page(&data);
                screen.rows = self.rows.iter().map(|row| self.point_row(row)).collect();
                self.paginated(screen);
            }
            Catalog::Tree => {
                let id = self.snapshot.ok_or_else(invalid)?;
                screen.headline = p.t("Snapshot files", "Файлы точки восстановления").into();
                screen.path = format!("{}  /  {}", id, self.parent).into();
                if !self.parent.is_empty() {
                    tools.push(action("up", p.t("Parent folder", "На уровень выше"), false));
                }
                if self.checked.is_empty() {
                    tools.push(action(
                        "restore-all",
                        p.t("Restore entire snapshot", "Восстановить всю точку"),
                        false,
                    ));
                } else {
                    tools.push(action(
                        "restore-selected",
                        &format!(
                            "{} ({})",
                            p.t("Restore selected", "Восстановить выбранные"),
                            self.checked.len()
                        ),
                        true,
                    ));
                }
                let data = self
                    .session
                    .data(Command::Recovery(RecoveryCommand::Browse {
                        id,
                        parent: self.parent.clone(),
                        page: self.page(),
                    }))?;
                self.capture_page(&data);
                screen.rows = self
                    .rows
                    .iter()
                    .map(|row| {
                        let path = text(row, "path");
                        let available = row["available"] == true;
                        let state = if available {
                            text(row, "integrity")
                        } else {
                            "unavailable"
                        };
                        let mut value = entry(
                            path,
                            text(row, "name"),
                            &format!(
                                "{}  ·  {}  ·  {}",
                                p.state(text(row, "type")),
                                p.date(row["modified_utc_ns"].as_i64().map(|ns| ns / 1_000_000)),
                                p.date(row["backed_up_utc_ms"].as_i64())
                            ),
                            &size(row["size"].as_u64()),
                            if row["type"] == "directory" {
                                ""
                            } else {
                                p.state(state)
                            },
                            tone(state),
                        );
                        value.selected = self.checked.contains(path);
                        value.checkable = available;
                        value.folder = row["type"] == "directory";
                        value
                    })
                    .collect();
                self.paginated(screen);
                screen.detail_title = p.t("Folder tree", "Дерево папок").into();
                screen.detail_rows = self
                    .rows
                    .iter()
                    .filter(|row| row["type"] == "directory")
                    .map(|row| {
                        let mut folder = entry(text(row, "path"), text(row, "name"), "", "", "", 3);
                        folder.folder = true;
                        folder
                    })
                    .collect();
                if let Some(file) = self.file.clone() {
                    self.file_detail(screen, &file, false);
                }
            }
            Catalog::Search | Catalog::Versions => {
                let versions = self.catalog == Catalog::Versions;
                screen.headline = if versions {
                    p.t("File version history", "История версий файла")
                } else {
                    p.t("Saved file search", "Поиск сохранённых файлов")
                }
                .into();
                screen.searchable = !versions;
                screen.search_label = p
                    .t(
                        "File name, including deleted files",
                        "Имя файла, в том числе удалённого",
                    )
                    .into();
                if versions || !self.query.is_empty() {
                    let command = if versions {
                        RecoveryCommand::Versions {
                            id: self
                                .file
                                .as_ref()
                                .and_then(|row| text(row, "file_id").parse().ok())
                                .ok_or_else(invalid)?,
                            page: self.page(),
                        }
                    } else {
                        RecoveryCommand::Search(FileFilter {
                            contains: Some(self.query.clone()),
                            page: self.page(),
                            directory: self.scoped,
                            ..FileFilter::default()
                        })
                    };
                    let data = self.session.data(Command::Recovery(command))?;
                    self.capture_page(&data);
                    screen.rows = self.rows.iter().map(|row| self.version_row(row)).collect();
                    self.paginated(screen);
                } else {
                    screen.empty = p
                        .t(
                            "Enter part of a file name to search.",
                            "Введите часть имени файла.",
                        )
                        .into();
                }
                if versions && let Some(file) = self.file.clone() {
                    self.file_detail(screen, &file, true);
                }
            }
            Catalog::Jobs => {
                screen.headline = p.t("Backup activity", "Задания резервирования").into();
                tools.push(action("backup", p.t("Back up now", "Создать копию"), true));
                let data = self.session.data(Command::Backup(BackupCommand::Jobs {
                    after: self
                        .backup_cursor
                        .as_deref()
                        .and_then(|cursor| cursor.parse().ok()),
                    limit: PAGE,
                }))?;
                self.rows = list(&data).to_vec();
                screen.rows = self.rows.iter().map(|row| self.backup_row(row)).collect();
                screen.paging = true;
                screen.previous = !self.backup_history.is_empty();
                screen.next = data["next_before"].is_string();
                screen.page_label = (self.backup_history.len() + 1).to_string().into();
                if let Some(job) = self.backup_job.as_deref().and_then(|id| id.parse().ok()) {
                    let data = self
                        .session
                        .data(Command::Backup(BackupCommand::Job { id: job }))?;
                    screen.detail_title = p.t("Backup job", "Задание резервирования").into();
                    screen.detail = format!(
                        "{}\n{}\n{} · {}",
                        job,
                        p.state(text(&data, "state")),
                        number(&data, "processed"),
                        number(&data, "total")
                    )
                    .into();
                    progress(screen, &data, "processed", "total", p);
                    self.observe_job(&data, false);
                }
            }
        }
        screen.actions = tools;
        Ok(())
    }

    fn file_detail(&self, screen: &mut Screen, file: &Value, versions: bool) {
        let p = self.prefs;
        screen.detail_title = text(file, "name").into();
        screen.detail = format!(
            "{}\n\n{}\n{}\n{}",
            display_path(text(file, "path")),
            p.date(file["backed_up_utc_ms"].as_i64()),
            size(file["size"].as_u64()),
            p.state(text(file, "integrity"))
        )
        .into();
        if versions {
            screen.detail_actions = vec![
                action(
                    "restore-version",
                    p.t("Restore this version", "Восстановить эту версию"),
                    true,
                ),
                action(
                    "references",
                    p.t("Related restore points", "Связанные точки восстановления"),
                    false,
                ),
            ];
            screen.detail_rows = self
                .details
                .iter()
                .filter(|row| row["snapshot"].is_string())
                .map(|row| {
                    entry(
                        text(row, "snapshot"),
                        &p.date(row["created_utc_ms"].as_i64()),
                        text(row, "path"),
                        "",
                        "",
                        3,
                    )
                })
                .collect();
        } else {
            screen.detail_actions = vec![action(
                "versions",
                p.t("Version history", "История версий"),
                true,
            )];
        }
    }
}

fn entry(id: &str, name: &str, summary: &str, value: &str, state: &str, tone: i32) -> Entry {
    Entry {
        id: id.into(),
        name: name.into(),
        summary: summary.into(),
        value: value.into(),
        state: state.into(),
        tone,
        ..Entry::default()
    }
}

fn metric(label: &str, value: String, foot: impl Into<SharedString>) -> Metric {
    Metric {
        label: label.into(),
        value: value.into(),
        foot: foot.into(),
    }
}

fn active_job(state: &str) -> bool {
    matches!(
        state,
        "running"
            | "planning"
            | "preparing"
            | "pending"
            | "verifying"
            | "in_progress"
            | "publishing"
            | "queued"
    )
}

fn measured_progress(
    state: &str,
    done: Option<u64>,
    total: Option<u64>,
    unit: &str,
) -> (f32, SharedString) {
    match done.zip(total).filter(|(_, total)| *total > 0) {
        Some((done, total)) => {
            let percent = ((u128::from(done) * 100 / u128::from(total)).min(99)) as u8;
            (
                f32::from(percent) / 100.0,
                format!("{state} · {percent}% · {done} / {total} {unit}").into(),
            )
        }
        None => (-1.0, state.into()),
    }
}

fn progress(screen: &mut Screen, job: &Value, done: &str, total: &str, p: Preferences) {
    let state = text(job, "state");
    let unit = if done == "processed_bytes" {
        p.t("bytes", "байт")
    } else {
        p.t("files", "файлов")
    };
    if active_job(state) {
        (screen.progress, screen.progress_label) = measured_progress(
            p.state(state),
            job[done].as_u64(),
            job[total].as_u64(),
            unit,
        );
    } else if state == "completed" {
        (screen.progress, screen.progress_label) =
            (1.0, format!("{} · 100%", p.state(state)).into());
    }
    if !screen.progress_label.is_empty() && !screen.detail_title.is_empty() {
        screen.progress_label =
            format!("{} · {}", screen.detail_title, screen.progress_label).into();
    }
}

fn job_progress(entry: &mut Entry, row: &Value, done: &str, total: &str, unit: &str) {
    if active_job(text(row, "state")) {
        (entry.progress, entry.progress_label) = measured_progress(
            entry.state.as_str(),
            row[done].as_u64(),
            row[total].as_u64(),
            unit,
        );
    }
}

fn display_path(path: &str) -> std::borrow::Cow<'_, str> {
    let Some(tail) = path.strip_prefix(r"\\?\") else {
        return path.into();
    };
    if let Some(unc) = tail
        .get(..4)
        .filter(|prefix| prefix.eq_ignore_ascii_case("UNC\\"))
    {
        return format!(r"\\{}", &tail[unc.len()..]).into();
    }
    if matches!(
        tail.as_bytes(),
        [b'A'..=b'Z' | b'a'..=b'z', b':', b'\\', ..]
    ) {
        return tail.into();
    }
    path.into()
}

#[test]
fn ui_progress_does_not_finish_before_the_service() {
    let prefs = Preferences::default();
    let mut screen = Screen::default();
    progress(
        &mut screen,
        &serde_json::json!({"state":"verifying","processed":4,"total":4}),
        "processed",
        "total",
        prefs,
    );
    assert_eq!(screen.progress, 0.99);
    progress(
        &mut screen,
        &serde_json::json!({"state":"running","processed":0,"total":0}),
        "processed",
        "total",
        prefs,
    );
    assert!(screen.progress < 0.0);
    progress(
        &mut screen,
        &serde_json::json!({"state":"completed"}),
        "processed",
        "total",
        prefs,
    );
    assert_eq!(screen.progress, 1.0);
    let mut failed = Screen::default();
    progress(
        &mut failed,
        &serde_json::json!({"state":"failed","processed":4,"total":4}),
        "processed",
        "total",
        prefs,
    );
    assert!(failed.progress_label.is_empty());
}

#[test]
fn display_paths_keep_the_native_path_untouched() {
    assert_eq!(display_path(r"\\?\C:\Users\Fortress"), r"C:\Users\Fortress");
    assert_eq!(display_path(r"\\?\UNC\server\share"), r"\\server\share");
    assert_eq!(
        display_path(r"\\?\Volume{example}\"),
        r"\\?\Volume{example}\"
    );
}

impl App {
    fn recovery(&mut self, screen: &mut Screen) -> Result<(), ReplyError> {
        let p = self.prefs;
        let mut tools = vec![
            action(
                "recovery-jobs",
                p.t("Recovery jobs", "Задания восстановления"),
                false,
            ),
            action(
                "open-recovery",
                p.t("Choose saved files", "Выбрать сохранённые файлы"),
                false,
            ),
        ];
        let result = if let Some(job) = self.restore_job {
            Some(
                self.session
                    .data(Command::Recovery(RecoveryCommand::Status {
                        job,
                        page: self.page(),
                    }))?,
            )
        } else if let Some(plan) = &self.plan {
            let job = text(&plan["job"], "id").parse().map_err(|_| invalid())?;
            if text(&plan["job"], "state") == "planning" {
                let latest = self
                    .session
                    .data(Command::Recovery(RecoveryCommand::Status {
                        job,
                        page: self.page(),
                    }))?;
                self.plan = Some(latest.clone());
                Some(latest)
            } else if self.page == 0 {
                Some(plan.clone())
            } else {
                Some(
                    self.session
                        .data(Command::Recovery(RecoveryCommand::Status {
                            job,
                            page: self.page(),
                        }))?,
                )
            }
        } else {
            None
        };
        if let Some(data) = result {
            let job = &data["job"];
            let planned = self.restore_job.is_none();
            self.capture_page(&data["entries"]);
            self.paginated(screen);
            screen.headline = if planned {
                p.t("Preview of planned changes", "Предпросмотр изменений")
            } else {
                p.t("Recovery result by file", "Результат по файлам")
            }
            .into();
            screen.rows = self
                .rows
                .iter()
                .map(|row| {
                    let state = text(row, "state");
                    entry(
                        &number(row, "item"),
                        text(row, "source_path"),
                        text(row, "target_path"),
                        &size(row["size"].as_u64()),
                        p.state(state),
                        tone(state),
                    )
                })
                .collect();
            screen.detail_title = if planned {
                p.t("Review plan", "Проверка плана")
            } else if job["automatic"] == true {
                p.t("Automatic recovery", "Автоматическое восстановление")
            } else {
                p.t("File recovery", "Восстановление файлов")
            }
            .into();
            let destination = self.directory_name(text(job, "destination"));
            screen.detail = format!(
                "{}\n\n{} {}\n{} {}\n{} {}\n{} {}\n{} {}\n{} {}\n{} {}{}",
                text(job, "id"),
                p.t("Stage", "Стадия"),
                p.state(text(job, "state")),
                p.t("Destination", "Назначение"),
                destination,
                p.t("Files in plan", "Файлов в плане"),
                number(job, "planned_files"),
                p.t("Processed entries", "Обработано записей"),
                number(job, "processed_entries"),
                p.t("Total data", "Всего данных"),
                size(job["total_bytes"].as_u64()),
                p.t("Processed data", "Обработано данных"),
                size(job["processed_bytes"].as_u64()),
                p.t("Skipped / errors", "Пропущено / ошибок"),
                format_args!("{} / {}", number(job, "skipped"), number(job, "errors")),
                if planned && text(job, "policy") == "overwrite" {
                    p.t(
                        "\n\nExisting files may be replaced.",
                        "\n\nСуществующие файлы могут быть заменены.",
                    )
                } else {
                    ""
                }
            )
            .into();
            if planned && text(job, "state") == "planned" {
                tools.push(action(
                    "prepare",
                    p.t("Change plan", "Изменить план"),
                    false,
                ));
                let mut actions = vec![action(
                    "start",
                    p.t("Review and confirm", "Проверить и подтвердить"),
                    true,
                )];
                if self
                    .pending
                    .as_ref()
                    .is_some_and(|draft| draft.incident.is_none())
                {
                    actions.push(action(
                        "destination",
                        p.t("Change destination", "Изменить назначение"),
                        false,
                    ));
                }
                screen.detail_actions = actions;
            } else if planned {
                if text(job, "state") == "planning" {
                    let steps = &job["planning"];
                    let done = steps["processed_steps"].as_u64().unwrap_or_default();
                    let total = steps["total_steps"].as_u64().unwrap_or_default();
                    (screen.progress, screen.progress_label) = measured_progress(
                        p.state("planning"),
                        Some(done),
                        Some(total),
                        p.t("steps", "шагов"),
                    );
                    screen.progress_label =
                        format!("{} · {}", screen.detail_title, screen.progress_label).into();
                    screen.detail_actions = vec![action(
                        "cancel-job",
                        p.t("Cancel plan", "Отменить план"),
                        false,
                    )];
                } else {
                    if let Some(code) = job["message"].as_str() {
                        screen.detail = format!("{}\n\n{}", screen.detail, p.error(code)).into();
                    }
                    tools.push(action(
                        "prepare",
                        p.t("Change plan", "Изменить план"),
                        false,
                    ));
                }
            } else {
                progress(
                    screen,
                    job,
                    "processed_bytes",
                    "estimated_staging_input_bytes",
                    p,
                );
                if active_job(text(job, "state")) {
                    screen.detail_actions = vec![action(
                        "cancel-job",
                        p.t("Cancel job", "Отменить задание"),
                        false,
                    )];
                }
                self.observe_job(job, true);
            }
        } else if self.pending.is_some() {
            tools.push(action(
                "prepare",
                p.t("Preview recovery", "Получить план"),
                true,
            ));
            if self
                .pending
                .as_ref()
                .is_some_and(|draft| draft.incident.is_none())
            {
                tools.push(action(
                    "destination",
                    p.t("Choose destination", "Выбрать назначение"),
                    false,
                ));
            }
            screen.headline = p.t("New recovery", "Новое восстановление").into();
            screen.empty = p
                .t(
                    "Prepare and review a plan to continue.",
                    "Сформируйте и просмотрите план, чтобы продолжить.",
                )
                .into();
        } else {
            let data = self
                .session
                .data(Command::Recovery(RecoveryCommand::Jobs(self.page())))?;
            self.capture_page(&data);
            screen.rows = self.rows.iter().map(|row| self.job_row(row)).collect();
            self.paginated(screen);
            screen.headline = p
                .t("Recent recovery jobs", "Последние задания восстановления")
                .into();
        }
        screen.actions = tools;
        Ok(())
    }

    fn incidents(&mut self, screen: &mut Screen) -> Result<(), ReplyError> {
        let p = self.prefs;
        screen.headline = p.t("Incident register", "Список инцидентов").into();
        screen.searchable = true;
        screen.search_label = p
            .t(
                "Incident UUID on this page",
                "UUID инцидента на этой странице",
            )
            .into();
        screen.filter_options = strings(&[
            p.t("All states", "Все состояния"),
            p.t("Active", "Активные"),
            p.t("Resolved", "Закрытые"),
            p.t("Awaiting decision", "Ожидают решения"),
        ]);
        screen.actions = vec![
            action("dates", p.t("Filters", "Фильтры"), false),
            action("severity", p.t("Risk level", "Уровень риска"), false),
        ];
        let data = self
            .session
            .data(Command::Risk(RiskCommand::SearchIncidents(
                IncidentFilter {
                    state: match self.filter {
                        1 => Some("active".into()),
                        2 => Some("resolved".into()),
                        3 => Some("awaiting_decision".into()),
                        _ => None,
                    },
                    level: self.severity.clone(),
                    directory: self.scoped,
                    earliest: self.first_date,
                    latest: self.last_date,
                    page: self.page(),
                },
            )))?;
        self.capture_page(&data);
        self.paginated(screen);
        screen.rows = self
            .rows
            .iter()
            .filter(|row| text(row, "id").contains(&self.query))
            .map(|row| {
                let id = text(row, "id");
                let level = text(row, "level");
                let mut value = entry(
                    id,
                    p.state(level),
                    &p.date(row["first_utc"].as_i64()),
                    &number(row, "peak_score"),
                    p.state(text(row, "state")),
                    tone(level),
                );
                value.selected = self.incident.map(|id| id.to_string()).as_deref() == Some(id);
                value
            })
            .collect();
        if let Some(id) = self.incident {
            let info = self
                .session
                .data(Command::Risk(RiskCommand::Incident { id }))?;
            if self.roots.is_empty()
                && let Ok(directories) = self.session.data(Command::DirectoryDashboard)
            {
                self.roots = directories.as_array().cloned().unwrap_or_default();
            }
            let evidence = &info["evidence"]["assessment"];
            let mut explanation = format!(
                "{}\n{} · {}\n{} {} · {} {}%\n{} {}\n{} {}\n{} {}",
                id,
                p.date(info["first_utc"].as_i64()),
                p.state(text(&info, "state")),
                p.t("Risk score", "Оценка риска"),
                number(&info, "peak_score"),
                p.t("Scoring signal coverage", "Покрытие признаков оценки"),
                number(&info, "coverage"),
                p.t("Assessment confidence", "Достоверность оценки"),
                p.state(text(&info["decision"], "confidence")),
                p.t("Policy version", "Версия политики"),
                number(&info, "policy_version"),
                p.t("Recovery", "Восстановление"),
                p.state(text(&info["recovery_review"], "state"))
            );
            let decision = &info["decision"];
            if decision["verified_content_sample"] == true {
                explanation.push_str(p.t(
                    "\nContent damage was confirmed in a file sample.",
                    "\nПовреждение содержимого подтверждено в образце файла.",
                ));
            }
            if info["incomplete"] == true || decision["content_analysis_pending"] == true {
                explanation.push_str(p.t(
                    "\nThe incident evidence is incomplete. Automatic recovery is blocked.",
                    "\nДанные об инциденте неполны. Автоматическое восстановление заблокировано.",
                ));
            }
            if let Some(reason) = decision["content_analysis_reason"].as_str() {
                explanation.push_str(&format!("\n{}", p.signal(reason)));
            }
            if let Some(roots) = info["directories"].as_array() {
                for root in roots {
                    explanation.push_str(&format!(
                        "\n{} {}",
                        p.t("Directory", "Каталог"),
                        self.directory_name(text(root, "directory"))
                    ));
                }
            }
            if let Some(signals) = evidence["incident_signals"].as_array() {
                for code in signals.iter().filter_map(Value::as_str) {
                    explanation.push_str(&format!("\n• {}", p.signal(code)));
                }
            }
            if let Some(features) = evidence["evidence"].as_array() {
                for feature in features {
                    explanation.push_str(&format!(
                        "\n{}  +{:.1}",
                        p.signal(text(feature, "code")),
                        feature["contribution_bp"].as_u64().unwrap_or(0) as f64 / 100.0
                    ));
                }
            }
            if let Some(held) =
                info["recovery_review"]["automatic_preflight"]["held_candidate"].as_bool()
            {
                explanation.push_str(if held {
                    p.t(
                        "\nA previous recovery point is retained.",
                        "\nПредыдущая точка восстановления защищена.",
                    )
                } else {
                    p.t(
                        "\nNo retained previous recovery point.",
                        "\nЗащищённой предыдущей точки нет.",
                    )
                });
            }
            explanation.push_str(p.t("\n\nReview the evidence and select a previous version if recovery is needed. Containment is unconfirmed.",
                "\n\nПроверьте признаки и выберите предыдущую версию при необходимости. Ограничение активности не подтверждено."));
            let command = if self.detail_versions {
                RiskCommand::Versions {
                    id,
                    page: Page {
                        offset: 0,
                        limit: Some(PAGE),
                    },
                }
            } else {
                RiskCommand::History {
                    id,
                    page: Page {
                        offset: 0,
                        limit: Some(PAGE),
                    },
                }
            };
            let details = self.session.data(Command::Risk(command))?;
            self.details = list(&details).to_vec();
            screen.detail_title = p.t("Incident details", "Карточка инцидента").into();
            screen.detail = explanation.into();
            screen.detail_rows = self
                .details
                .iter()
                .enumerate()
                .map(|(index, row)| {
                    if self.detail_versions {
                        entry(
                            &index.to_string(),
                            row["path"]
                                .as_str()
                                .unwrap_or(p.t("Snapshot", "Точка восстановления")),
                            p.state(text(row, "relation")),
                            "",
                            p.state(text(row, "object_state")),
                            tone(text(row, "object_state")),
                        )
                    } else {
                        entry(
                            &index.to_string(),
                            p.signal(text(row, "code")),
                            &p.date(row["utc"].as_i64()),
                            "",
                            "",
                            3,
                        )
                    }
                })
                .collect();
            let mut actions = vec![
                action(
                    "incident-history",
                    p.t("History of actions", "История действий"),
                    !self.detail_versions,
                ),
                action(
                    "incident-versions",
                    p.t("Related versions", "Связанные версии"),
                    self.detail_versions,
                ),
            ];
            if !matches!(text(&info, "state"), "resolved")
                && !matches!(
                    text(&info["recovery_review"], "state"),
                    "manual_approved" | "refused"
                )
            {
                actions.push(action(
                    "refuse",
                    p.t("Refuse recovery", "Отклонить восстановление"),
                    false,
                ));
            }
            screen.detail_actions = actions;
        }
        Ok(())
    }

    fn journal(&mut self, screen: &mut Screen) -> Result<(), ReplyError> {
        let p = self.prefs;
        screen.searchable = true;
        screen.search_label = p
            .t(
                "Event code or directory UUID",
                "Код события или UUID каталога",
            )
            .into();
        screen.headline = p.t("Service events", "События службы").into();
        screen.filter_options = strings(&[
            p.t("All events", "Все события"),
            p.t("Errors", "Ошибки"),
            p.t("Warnings", "Предупреждения"),
            p.t("Backup", "Резервирование"),
            p.t("Access", "Доступ"),
            p.t("Protection", "Защита"),
            p.t("Recovery", "Восстановление"),
            p.t("Monitoring", "Мониторинг"),
        ]);
        screen.actions = vec![action("dates", p.t("Filters", "Фильтры"), false)];
        let data = self.session.data(Command::Journal(JournalFilter {
            page: self.page(),
            search: (!self.query.is_empty()).then(|| self.query.clone()),
            directory: self.scoped,
            level: match self.filter {
                1 => Some("ERROR".into()),
                2 => Some("WARN".into()),
                _ => None,
            },
            category: self
                .filter
                .checked_sub(3)
                .and_then(|index| {
                    ["backup", "access", "protection", "recovery", "monitoring"].get(index as usize)
                })
                .map(|value| (*value).into()),
            earliest: self.first_date.and_then(|value| value.try_into().ok()),
            latest: self.last_date.and_then(|value| value.try_into().ok()),
        }))?;
        self.capture_page(&data);
        self.paginated(screen);
        screen.rows = self
            .rows
            .iter()
            .enumerate()
            .map(|(index, row)| self.journal_row(index, row))
            .collect();
        if let Some(row) = &self.journal {
            screen.detail_title = p.signal(text(row, "code")).into();
            screen.detail = format!(
                "{}\n{}\n{}\n{}\n{} {}",
                p.date(row["utc_ms"].as_i64()),
                text(row, "code"),
                p.state(text(row, "category")),
                text(row, "directory"),
                p.t("System code", "Системный код"),
                row["os_error"]
                    .as_i64()
                    .map_or("—".to_owned(), |n| n.to_string())
            )
            .into();
            screen.detail_actions = vec![action(
                "copy",
                p.t("Copy diagnostic details", "Копировать диагностику"),
                true,
            )];
        }
        Ok(())
    }

    fn settings(&mut self, screen: &mut Screen) -> Result<(), ReplyError> {
        let p = self.prefs;
        screen.headline = p
            .t("Display and notifications", "Отображение и уведомления")
            .into();
        screen.rows = vec![
            entry(
                "language",
                p.t("Interface language", "Язык интерфейса"),
                p.t(
                    "Changes are applied immediately",
                    "Изменения применяются сразу",
                ),
                p.t("English", "Русский"),
                "",
                3,
            ),
            entry(
                "preferences",
                p.t("Theme", "Тема"),
                p.t(
                    "Follow the system or select a fixed theme",
                    "Системная или выбранная тема",
                ),
                self.theme_labels()[p.theme as usize],
                "",
                3,
            ),
            entry(
                "time",
                p.t("Date and time", "Дата и время"),
                p.t(
                    "Display timestamps in local time or UTC",
                    "Отображать местное время или UTC",
                ),
                if p.local_time {
                    p.t("Local time", "Местное")
                } else {
                    "UTC"
                },
                "",
                3,
            ),
            entry(
                "notifications",
                p.t("In-app notifications", "Уведомления приложения"),
                p.t(
                    "Backup, recovery and incident messages",
                    "Сообщения о копиях, восстановлении и инцидентах",
                ),
                if p.notifications {
                    p.t("On", "Вкл.")
                } else {
                    p.t("Off", "Выкл.")
                },
                "",
                3,
            ),
            entry(
                "",
                p.t("On close", "При закрытии"),
                p.t(
                    "Close the app. The service continues running.",
                    "Окно закрывается. Служба продолжает работу.",
                ),
                "",
                "",
                3,
            ),
        ];
        screen.detail_title = p.t("Service capabilities", "Возможности службы").into();
        let notification_source = match text(&self.caps, "audit_backend") {
            "read_directory_changes" => "Win32 (ReadDirectoryChangesExW)",
            "inotify" => "inotify",
            _ => "—",
        };
        let attribution = if self.caps["process_attribution"] == true {
            p.t("Available", "Доступна")
        } else {
            p.t("Unknown for file changes", "Инициатор изменения неизвестен")
        };
        let automatic_recovery = if self.caps["automatic_recovery"] == true {
            p.t("Policy active", "Политика действует")
        } else if text(&self.caps, "platform") == "windows"
            && self.caps["vault_available"] == true
            && self.caps["administrative_auth_available"] == true
        {
            p.t("No active policy", "Действующих политик нет")
        } else {
            p.t("Unavailable", "Недоступно")
        };
        screen.detail = format!(
            "Fortress {} · IPC {}\n\n{}\n{} {}\n{} {}\n{} {}\n{} {}\n{} {}\n{} {}",
            fortress_ipc::PRODUCT_VERSION,
            fortress_ipc::PROTOCOL_VERSION,
            screen.service,
            p.t("Protection mode", "Режим защиты"),
            p.state(text(&self.caps, "response_mode")),
            p.t("File notifications", "Уведомления о файлах"),
            notification_source,
            p.t("Preventive blocking", "Превентивная блокировка"),
            if self.caps["preventive_operations"]
                .as_array()
                .is_some_and(|ops| !ops.is_empty())
            {
                p.t("Available", "Доступна")
            } else {
                p.t("Unavailable", "Недоступна")
            },
            p.t("Automatic recovery", "Автоматическое восстановление"),
            automatic_recovery,
            p.t("Vault", "Хранилище"),
            enabled(&self.caps, "vault_available", p),
            p.t("Attribution", "Атрибуция"),
            attribution,
        )
        .into();
        screen.detail_actions = vec![
            action(
                "management",
                p.t("Administrator mode", "Режим администратора"),
                true,
            ),
            action(
                "copy",
                p.t("Copy diagnostics", "Копировать диагностику"),
                false,
            ),
            action("setup", p.t("Setup guide", "Мастер настройки"), false),
            action("about", p.t("About Fortress", "О программе"), false),
        ];
        Ok(())
    }

    fn directory_name(&self, id: &str) -> String {
        self.roots
            .iter()
            .find_map(|row| {
                let info = if row["summary"].is_object() {
                    &row["summary"]
                } else {
                    row
                };
                (info["id"] == id).then(|| text(info, "name").to_owned())
            })
            .unwrap_or_else(|| id.to_owned())
    }

    fn point_row(&self, row: &Value) -> Entry {
        let p = self.prefs;
        let state = if row["integrity"] == "damaged" {
            "damaged"
        } else {
            text(row, "state")
        };
        let flags = if row["risk_suspect"] == true {
            p.t(" · Review required", " · Нужна проверка")
        } else if row["pinned"] == true {
            p.t(" · Pinned", " · Закреплена")
        } else if row["protected"] == true {
            p.t(" · Retained", " · Удерживается")
        } else {
            ""
        };
        let date = p.date(row["created_utc_ms"].as_i64());
        let mut value = entry(
            text(row, "id"),
            if row["directory_name"]
                .as_str()
                .is_some_and(|name| !name.is_empty())
            {
                text(row, "directory_name")
            } else {
                &date
            },
            &format!(
                "{} · {} · {} {}{}",
                date,
                p.state(text(row, "kind")),
                number(row, "files"),
                p.t("files", "файлов"),
                flags
            ),
            &format!(
                "{} / +{}",
                size(row["logical_bytes"].as_u64()),
                size(row["added_bytes"].as_u64())
            ),
            p.state(state),
            if row["risk_suspect"] == true {
                1
            } else {
                tone(state)
            },
        );
        value.folder = true;
        value
    }

    fn version_row(&self, row: &Value) -> Entry {
        let p = self.prefs;
        let status = if row["available"] == true {
            text(row, "integrity")
        } else {
            "unavailable"
        };
        entry(
            text(row, "id"),
            text(row, "name"),
            &format!(
                "{} · {} · {} {}",
                display_path(text(row, "path")),
                p.date(row["backed_up_utc_ms"].as_i64()),
                number(row, "snapshot_count"),
                p.t("points", "точек")
            ),
            &size(row["size"].as_u64()),
            p.state(status),
            tone(status),
        )
    }

    fn job_row(&self, row: &Value) -> Entry {
        let p = self.prefs;
        let state = text(row, "state");
        let mut view = entry(
            text(row, "id"),
            if row["automatic"] == true {
                p.t("Automatic recovery", "Автоматическое восстановление")
            } else {
                p.t("File recovery", "Восстановление файлов")
            },
            &format!(
                "{} · {} / {} {}",
                p.date(row["created_utc_ms"].as_i64()),
                number(row, "processed_entries"),
                number(row, "planned_files"),
                p.t("files", "файлов")
            ),
            &size(row["total_bytes"].as_u64()),
            p.state(state),
            tone(state),
        );
        job_progress(
            &mut view,
            row,
            "processed_bytes",
            "estimated_staging_input_bytes",
            p.t("bytes", "байт"),
        );
        view
    }

    fn backup_row(&self, row: &Value) -> Entry {
        let p = self.prefs;
        let state = text(row, "state");
        let mut view = entry(
            text(row, "id"),
            p.state(text(row, "kind")),
            &p.date(row["created_utc_ms"].as_i64()),
            &format!("{} / {}", number(row, "processed"), number(row, "total")),
            p.state(state),
            tone(state),
        );
        job_progress(&mut view, row, "processed", "total", p.t("files", "файлов"));
        view
    }

    fn journal_row(&self, index: usize, row: &Value) -> Entry {
        let p = self.prefs;
        let level = text(row, "level");
        entry(
            &index.to_string(),
            p.signal(text(row, "code")),
            &format!("{} · {}", p.date(row["utc_ms"].as_i64()), text(row, "code")),
            p.state(text(row, "category")),
            p.state(level),
            tone(level),
        )
    }

    fn observe_job(&mut self, job: &Value, recovery: bool) {
        let id = text(job, "id").to_owned();
        let state = text(job, "state").to_owned();
        if id.is_empty() {
            return;
        }
        let existing = self
            .jobs_seen
            .iter()
            .position(|(existing, _)| *existing == id);
        let changed = existing.is_some_and(|index| self.jobs_seen[index].1 != state);
        if let Some(index) = existing {
            self.jobs_seen[index].1.clone_from(&state);
        } else {
            if self.jobs_seen.len() >= 48 {
                self.jobs_seen.remove(0);
            }
            self.jobs_seen.push((id, state.clone()));
        }
        if changed && matches!(state.as_str(), "completed" | "unchanged") {
            if recovery {
                self.info("Recovery completed.", "Восстановление завершено.");
            } else {
                self.info("Backup completed.", "Резервное копирование завершено.");
            }
        } else if changed && matches!(state.as_str(), "failed" | "partial" | "recovery_required") {
            self.info(
                "A job needs attention. Check its details.",
                "Задание требует внимания. Откройте его сведения.",
            );
            self.error = self.prefs.notifications;
        }
    }

    fn check_backup_notice(&mut self) {
        if let Some(id) = self
            .backup_job
            .as_deref()
            .and_then(|value| value.parse().ok())
            && let Ok(job) = self
                .session
                .data(Command::Backup(BackupCommand::Job { id }))
        {
            self.observe_job(&job, false);
        }
    }

    fn notify_journal(&mut self, rows: &[Value]) {
        let Some(row) = rows.iter().find(|row| {
            row["level"] == "WARN"
                || row["level"] == "ERROR"
                || row["code"] == "AUTO_RECOVERY_COPY_READY"
        }) else {
            self.recent_journal.get_or_insert_with(String::new);
            return;
        };
        let code = text(row, "code");
        let key = format!("{}:{code}", number(row, "utc_ms"));
        if self
            .recent_journal
            .as_ref()
            .is_some_and(|prior| prior != &key)
            && self.prefs.notifications
        {
            self.notice = format!("{} [{code}]", self.prefs.signal(code));
            self.error = row["level"] == "ERROR";
        }
        self.recent_journal = Some(key);
    }

    fn theme_labels(&self) -> [&str; 3] {
        let p = self.prefs;
        [
            p.t("System", "Системная"),
            p.t("Light", "Светлая"),
            p.t("Dark", "Тёмная"),
        ]
    }

    fn modal(&self) -> Modal {
        let Some(dialog) = self.dialog else {
            return Modal::default();
        };
        let p = self.prefs;
        let tr = |en, ru| SharedString::from(p.t(en, ru));
        let choices = |items: &[&str]| {
            items
                .iter()
                .map(|value| SharedString::from(*value))
                .collect()
        };
        let mut view = Modal {
            kind: "confirm".into(),
            cancel: tr("Cancel", "Отмена"),
            submit: tr("Continue", "Продолжить"),
            ..Modal::default()
        };
        match dialog {
            Dialog::Management(prompt) => return self.management_modal(prompt),
            Dialog::About => {
                view.kind = "about".into();
                view.title = tr("About Fortress", "О программе Fortress");
                view.body = format!("Fortress {}", fortress_ipc::PRODUCT_VERSION).into();
                view.cancel = tr("Close", "Закрыть");
                view.submit = "".into();
            }
            Dialog::Login | Dialog::Enroll => {
                let enroll = dialog == Dialog::Enroll;
                view.kind = if enroll { "enroll" } else { "password" }.into();
                view.title = if enroll {
                    tr("Set administrator passphrase", "Пароль администратора")
                } else {
                    tr("Administrator sign-in", "Вход администратора")
                };
                view.body = if enroll {
                    tr(
                        "Choose a passphrase of 16–1024 UTF-8 bytes. The service checks your operating system permissions.",
                        "Выберите пароль длиной 16–1024 байт UTF-8. Служба проверит полномочия вашей системной учётной записи.",
                    )
                } else {
                    tr(
                        "Enter the Fortress passphrase for this window. The session expires after inactivity.",
                        "Введите пароль Fortress для этого окна. Сеанс истекает при бездействии.",
                    )
                };
                view.field = tr("Passphrase", "Пароль");
                if enroll {
                    view.second = tr("Repeat passphrase", "Повторите пароль");
                }
                view.submit = if enroll {
                    tr("Set passphrase", "Задать пароль")
                } else {
                    tr("Sign in", "Войти")
                };
            }
            Dialog::Folder => {
                view.kind = "folder".into();
                view.title = tr("Add a directory", "Добавить каталог");
                view.body = tr(
                    "Select a local directory. Fortress will monitor it and queue an initial backup.",
                    "Выберите локальный каталог. Fortress включит мониторинг и поставит первую копию в очередь.",
                );
                view.field = tr("Absolute directory path", "Абсолютный путь к каталогу");
                view.second = tr(
                    "Display name (optional)",
                    "Имя в интерфейсе (необязательно)",
                );
                view.choices = choices(&[
                    p.t("Include subdirectories", "Включить подкаталоги"),
                    p.t("Top level only", "Только верхний уровень"),
                ]);
                view.submit = tr("Add directory", "Добавить каталог");
            }
            Dialog::RenameDirectory => {
                view.title = tr("Change directory display name", "Изменить имя каталога");
                view.field = tr("New display name", "Новое имя");
                view.submit = tr("Save name", "Сохранить имя");
            }
            Dialog::Remove => {
                view.title = tr("Remove from monitoring?", "Исключить из мониторинга?");
                view.body = tr(
                    "Fortress will stop monitoring this directory. The files and existing recovery points are kept.",
                    "Fortress прекратит мониторинг каталога. Исходные файлы и существующие точки восстановления сохраняются.",
                );
                view.submit = tr("Remove directory", "Исключить каталог");
            }
            Dialog::Destination => {
                view.title = tr("Recovery destination", "Место восстановления");
                view.body = tr(
                    "Choose the original directory or another directory registered with Fortress.",
                    "Выберите исходный каталог или другой каталог, зарегистрированный в Fortress.",
                );
                let mut options = vec![tr("Original directory", "Исходный каталог")];
                options.extend(
                    self.roots
                        .iter()
                        .map(|row| SharedString::from(text(row, "name"))),
                );
                view.choices = options;
            }
            Dialog::Prepare => {
                view.title = tr("Preview recovery", "Предварительный просмотр");
                view.body = tr(
                    "Existing files are skipped by default. Preview lists the files and shows the planned handling of conflicts.",
                    "По умолчанию существующие файлы пропускаются. В предварительном просмотре будут файлы и решения по конфликтам.",
                );
                view.field = tr(
                    "Relative destination subdirectory (optional)",
                    "Относительная папка назначения (необязательно)",
                );
                view.second = tr(
                    "Rate B/s (optional, 0 or ≥ 16384)",
                    "Скорость, байт/с (0 или ≥ 16384)",
                );
                view.choices = choices(&[
                    p.t("Skip existing files", "Пропустить существующие"),
                    p.t("Rename restored files", "Переименовать восстановленные"),
                    p.t("Preserve both versions", "Сохранить обе версии"),
                    p.t("Stop on conflict", "Остановиться при конфликте"),
                    p.t("Overwrite existing files", "Заменить существующие файлы"),
                ]);
                view.submit = tr("Preview plan", "Посмотреть план");
            }
            Dialog::Confirm => {
                let overwrites = self
                    .pending
                    .as_ref()
                    .is_some_and(|draft| draft.policy == ConflictPolicy::Overwrite);
                view.title = if overwrites {
                    tr("Confirm overwrite", "Подтвердите замену файлов")
                } else {
                    tr("Confirm recovery", "Подтвердите восстановление")
                };
                view.body = if overwrites {
                    tr(
                        "Existing destination files listed in the plan can be replaced. Confirm that you reviewed the paths and conflicts.",
                        "Существующие файлы в местах назначения могут быть заменены. Подтвердите, что проверили пути и конфликты.",
                    )
                } else {
                    tr(
                        "The service will apply the previewed plan. Check the destination and conflict policy before confirming.",
                        "Служба применит просмотренный план. Перед подтверждением проверьте назначение и правила обработки конфликтов.",
                    )
                };
                view.submit = if overwrites {
                    tr("Overwrite and recover", "Заменить и восстановить")
                } else {
                    tr("Start recovery", "Начать восстановление")
                };
            }
            Dialog::CancelJob => {
                view.title = tr("Cancel this recovery job?", "Отменить восстановление?");
                view.body = tr(
                    "The service will stop the job at a safe cancellation point.",
                    "Служба остановит задание в безопасной точке отмены.",
                );
                view.submit = tr("Cancel recovery", "Отменить восстановление");
            }
            Dialog::Refuse => {
                view.title = tr("Refuse this recovery?", "Отклонить восстановление?");
                view.body = tr(
                    "The service will record your decision in the incident history.",
                    "Служба запишет решение в историю инцидента.",
                );
                view.submit = tr("Refuse recovery", "Отклонить восстановление");
            }
            Dialog::Filters => {
                view.title = tr("Date and directory", "Дата и каталог");
                view.body = tr(
                    "Leave a date blank for an open range. Dates are interpreted in UTC.",
                    "Пустая дата оставляет границу открытой. Даты задаются в UTC.",
                );
                view.field = tr("From (YYYY-MM-DD)", "С (ГГГГ-ММ-ДД)");
                view.second = tr("Through (YYYY-MM-DD)", "По (ГГГГ-ММ-ДД)");
                let mut options = vec![tr("All directories", "Все каталоги")];
                options.extend(
                    self.roots
                        .iter()
                        .map(|row| SharedString::from(text(row, "name"))),
                );
                view.choices = options;
                view.submit = tr("Apply filters", "Применить фильтры");
            }
            Dialog::Severity => {
                view.title = tr("Incident severity", "Уровень инцидента");
                view.choices = choices(&[
                    p.t("All levels", "Все уровни"),
                    p.t("Suspicious", "Подозрительный"),
                    p.t("High", "Высокий"),
                    p.t("Critical", "Критический"),
                ]);
                view.submit = tr("Apply filter", "Применить фильтр");
            }
            Dialog::Preferences => {
                view.title = tr("Interface theme", "Тема интерфейса");
                view.choices = choices(&self.theme_labels());
                view.submit = tr("Apply theme", "Применить тему");
            }
            Dialog::Setup => {
                view.cancel = tr("Later", "Позже");
                let (title, body) = match p.setup_step {
                    0 => (
                        tr("Set up Fortress", "Настройка Fortress"),
                        tr(
                            "Choose your interface and configure monitoring and a first backup.",
                            "Выберите интерфейс, настройте мониторинг и первую копию.",
                        ),
                    ),
                    1 => {
                        view.choices = choices(&["English", "Русский"]);
                        (
                            tr("Choose a language", "Выберите язык"),
                            tr(
                                "You can change the interface language in Settings.",
                                "Язык интерфейса можно изменить в настройках.",
                            ),
                        )
                    }
                    2 => {
                        view.choices = choices(&self.theme_labels());
                        (
                            tr("Choose a theme", "Выберите тему"),
                            tr(
                                "System follows the operating system appearance.",
                                "Системная тема следует оформлению операционной системы.",
                            ),
                        )
                    }
                    3 => (
                        tr("Administrator access", "Доступ администратора"),
                        tr(
                            "Sign in or enroll a passphrase to manage directories and recovery.",
                            "Войдите или задайте пароль для управления каталогами и восстановлением.",
                        ),
                    ),
                    4 => (
                        tr(
                            "Choose a protected directory",
                            "Выберите защищаемый каталог",
                        ),
                        tr(
                            "The wizard uses an existing directory if available. Otherwise it opens the directory form.",
                            "Мастер использует существующий каталог или откроет форму добавления.",
                        ),
                    ),
                    5 => {
                        view.choices = choices(&[
                            p.t("Combined backup", "Комбинированное резервирование"),
                            p.t("Manual backup", "Ручное резервирование"),
                            p.t("Backup on changes", "Копии при изменениях"),
                        ]);
                        (
                            tr("Storage and first backup", "Хранилище и первая копия"),
                            tr(
                                "The service uses its configured storage. Choose a backup mode and check the first job in Backups.",
                                "Служба использует настроенное хранилище. Выберите режим и проверьте первое задание в разделе копий.",
                            ),
                        )
                    }
                    _ => {
                        view.submit = tr("Finish", "Завершить");
                        (
                            tr("Review protection availability", "Доступность защиты"),
                            tr(
                                "Monitoring, backups and manual recovery are available while the service is connected. Settings lists the protection capabilities reported by the service.",
                                "При подключённой службе доступны мониторинг, копии и ручное восстановление. Сведения о возможностях службы доступны в настройках.",
                            ),
                        )
                    }
                };
                view.title = title;
                view.body = body;
            }
        }
        view
    }
}

fn enabled(value: &Value, field: &str, p: Preferences) -> &'static str {
    if value[field] == true {
        p.t("Available", "Доступно")
    } else {
        p.t("Unavailable", "Недоступно")
    }
}

#[cfg(all(test, windows))]
mod windows_test {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::process::{Child, Command as Process, Stdio};
    use std::time::{Duration, Instant};

    struct Fixture {
        child: Child,
        root: std::path::PathBuf,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            drop(self.child.stdin.take());
            let _ = self.child.wait();
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn wait_for(mut condition: impl FnMut() -> bool) {
        let until = Instant::now() + Duration::from_secs(16);
        loop {
            if condition() {
                return;
            }
            assert!(Instant::now() < until, "service operation timed out");
            std::thread::sleep(Duration::from_millis(150));
        }
    }

    #[test]
    #[ignore = "requires a built local service supplied in FORTRESS_GUI_TEST_SERVICE"]
    fn gui_controller_restores_one_file_and_verifies_sha256() {
        gui_restore(0);
    }

    #[test]
    #[ignore = "requires a built local service to exercise GUI polling of a large plan"]
    fn stage92_gui_controller_prepares_large_plan() {
        gui_restore(5_000);
    }

    fn gui_restore(extra_files: usize) {
        let executable = std::env::var_os("FORTRESS_GUI_TEST_SERVICE").unwrap();
        let unique = DirectoryId::new();
        let endpoint = format!("gui-test-{unique}");
        let root = std::env::temp_dir().join(format!("fortress-gui-test-{unique}"));
        let source = root.join("sample");
        fs::create_dir_all(&source).unwrap();
        let child = Process::new(executable)
            .args([
                "run",
                "--endpoint",
                &endpoint,
                "--owner-control",
                "--stop-on-eof",
                "--state-dir",
            ])
            .arg(root.join("state"))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let fixture = Fixture { child, root };
        let original = b"Fortress 0.7 synthetic recovery acceptance fixture\n";
        let file = source.join("accepted.txt");
        fs::write(&file, original).unwrap();
        fs::write(source.join("other.txt"), b"outside the restore selection").unwrap();
        for index in 0..extra_files {
            fs::write(
                source.join(format!("fixture-{index:06}.txt")),
                b"deduplicated fixture",
            )
            .unwrap();
        }

        let mut app = App::new();
        app.session = Session::isolated(endpoint.clone());
        app.setup = false;
        app.close_dialog();
        wait_for(|| app.session.data(Command::Status).is_ok());
        let stopped = AtomicBool::new(false);
        let click = |app: &mut App, name: &str, key: &str, index: i32| {
            app.action(name, key, index, &stopped).unwrap();
        };
        click(&mut app, "admin", "", 0);
        assert_eq!(app.modal().kind.as_str(), "enroll");
        let passphrase = format!("Fortress isolated test {unique}");
        app.submit(&passphrase, &passphrase, 0).unwrap();
        click(&mut app, "add", "", 0);
        app.submit(source.to_str().unwrap(), "Sample workspace", 0)
            .unwrap();

        click(&mut app, "page", "", BACKUPS);
        wait_for(|| {
            app.present();
            app.rows.iter().any(|row| row["state"] == "completed")
        });
        let point = app
            .rows
            .iter()
            .find(|row| row["state"] == "completed")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        if extra_files == 0 {
            click(&mut app, "page", "", ADMINISTRATION);
            click(&mut app, "manage-scope", "", 0);
            app.submit("", "", 1).unwrap();
            app.management.select_group(4);
            click(&mut app, "manage-recovery-rule", "", 0);
            app.submit("accepted.txt", &point, 3).unwrap();
            for russian in [false, true] {
                app.prefs.russian = russian;
                let detail = app.present().screen.detail;
                assert!(detail.contains(app.prefs.signal("zero_fill")), "{detail}");
            }
            println!("STAGE951_GUI_DAMAGE_POLICY_RU_EN=passed");
            app.prefs.notifications = true;
            app.recent_journal = None;
            app.notify_journal(&[]);
            app.notify_journal(&[
                serde_json::json!({"utc_ms":1,"level":"INFO","code":"AUTO_RECOVERY_COPY_READY"}),
            ]);
            assert!(
                app.notice
                    .contains(app.prefs.signal("AUTO_RECOVERY_COPY_READY"))
            );
            assert!(!app.error);
            println!("STAGE951_GUI_COPY_NOTIFICATION=passed");
            click(&mut app, "manage-recovery-rule", "", 0);
            app.submit("accepted.txt", &point, 2).unwrap();
            for russian in [false, true] {
                app.prefs.russian = russian;
                let detail = app.present().screen.detail;
                assert!(
                    detail.contains(app.prefs.signal("AUTO_RECOVERY_ARMED")),
                    "{detail}"
                );
                assert!(detail.contains("accepted.txt") && detail.contains(&point));
            }
            click(&mut app, "manage-recovery-rule", "", 0);
            app.submit("", "", 1).unwrap();
            assert!(
                app.present()
                    .screen
                    .detail
                    .contains(app.prefs.signal("AUTO_RECOVERY_MANUAL_CONFIRMATION"))
            );
            println!("STAGE95_GUI_POLICY_RU_EN=passed");
            click(&mut app, "page", "", BACKUPS);
            app.present();
        }
        click(&mut app, "row", &point, 0);
        app.present();
        assert!(app.rows.iter().any(|row| row["path"] == "accepted.txt"));
        click(&mut app, "toggle", "accepted.txt", 0);
        click(&mut app, "restore-selected", "", 0);
        assert!(app.restore_job.is_none());
        app.submit("verified", "", 0).unwrap();
        if extra_files != 0 {
            assert_eq!(app.plan.as_ref().unwrap()["job"]["state"], "planning");
            assert!(!source.join("verified").exists());
            wait_for(|| {
                app.present();
                app.plan.as_ref().unwrap()["job"]["state"] == "planned"
            });
            assert!(!source.join("verified").exists());
        }
        assert_eq!(app.plan.as_ref().unwrap()["job"]["planned_files"], 1);
        click(&mut app, "start", "", 0);
        assert!(app.restore_job.is_none());
        app.submit("", "", 0).unwrap();

        let job = app.restore_job.unwrap();
        wait_for(|| {
            let reply = app
                .session
                .data(Command::Recovery(RecoveryCommand::Status {
                    job,
                    page: Page::default(),
                }))
                .unwrap();
            reply["job"]["state"] == "completed"
        });
        let recovered = fs::read(source.join("verified/accepted.txt")).unwrap();
        let expected = Sha256::digest(fs::read(&file).unwrap());
        let actual = Sha256::digest(recovered);
        assert_eq!(actual, expected);
        assert!(!source.join("verified/other.txt").exists());
        let hex: String = actual.iter().map(|byte| format!("{byte:02x}")).collect();
        println!("GUI controller recovery independently verified SHA-256 {hex}");
        if extra_files == 0 {
            fs::write(&file, vec![0; original.len()]).unwrap();
            click(&mut app, "page", "", INCIDENTS);
            wait_for(|| {
                app.present();
                app.rows.iter().any(|row| row["id"].is_string())
            });
            let id = app.rows[0]["id"].as_str().unwrap().to_owned();
            click(&mut app, "row", &id, 0);
            for russian in [false, true] {
                app.prefs.russian = russian;
                let evidence = app.present().screen;
                assert!(
                    evidence
                        .detail
                        .contains(app.prefs.signal("RISK_VERIFIED_PREFIX_REGRESSION")),
                    "{}",
                    evidence.detail
                );
                assert!(evidence.detail.contains(app.prefs.t(
                    "Content damage was confirmed in a file sample.",
                    "Повреждение содержимого подтверждено в образце файла.",
                )));
                let incomplete = evidence.detail.contains(app.prefs.t(
                    "The incident evidence is incomplete. Automatic recovery is blocked.",
                    "Данные об инциденте неполны. Автоматическое восстановление заблокировано.",
                ));
                let confidence = if incomplete {
                    "insufficient"
                } else {
                    "corroborated"
                };
                assert!(
                    evidence.detail.contains(app.prefs.state(confidence)),
                    "{}",
                    evidence.detail
                );
                assert!(evidence.detail.contains("Sample workspace"));
            }
        }
        app.close();
        assert!(
            fortress_ipc::Client::new(endpoint)
                .request(Command::Status)
                .is_ok()
        );
        drop(fixture);
    }
}
