use super::*;
use fortress_ipc::{
    Configuration, ConfigurationCommand as Config, RemoteCommand as Remote, SftpProfile,
    TrustedOperation, VerifyTarget,
};
use serde::de::DeserializeOwned;
use serde_json::json;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};

const RETRIEVE_COMMAND: &str =
    "fortress-service remote retrieve PROFILE.json POINT_UUID KEY.fortress-key NEW_VAULT STATE_DIR";

fn trusted_operation(index: i32) -> TrustedOperation {
    match index {
        1 => TrustedOperation::Modify,
        2 => TrustedOperation::Rename,
        3 => TrustedOperation::Remove,
        _ => TrustedOperation::Create,
    }
}

fn operations(p: Preferences) -> Vec<SharedString> {
    strings(&[
        p.t("Create", "Создание"),
        p.t("Modify", "Изменение"),
        p.t("Rename", "Переименование"),
        p.t("Remove", "Удаление"),
    ])
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Group {
    #[default]
    General,
    Monitoring,
    Detection,
    Protection,
    Response,
    Backup,
    Storage,
    Trust,
    Resource,
    Security,
    Audit,
    Configuration,
    Diagnostics,
    Remote,
}
const GROUPS: [(Group, &str, &str); 14] = [
    (Group::General, "General", "Общие настройки"),
    (Group::Monitoring, "Monitoring", "Мониторинг"),
    (Group::Detection, "Detection", "Алгоритмы обнаружения"),
    (Group::Protection, "Protection policies", "Политики защиты"),
    (Group::Response, "Incident response", "Реагирование"),
    (
        Group::Backup,
        "Backup schedule",
        "Расписание резервирования",
    ),
    (Group::Storage, "Local storage", "Локальное хранилище"),
    (
        Group::Trust,
        "Trusted applications",
        "Доверенные приложения",
    ),
    (Group::Resource, "Resource settings", "Производительность"),
    (
        Group::Security,
        "Cryptography and security",
        "Криптография и безопасность",
    ),
    (Group::Audit, "Audit", "Аудит"),
    (Group::Configuration, "Configuration", "Конфигурация"),
    (
        Group::Diagnostics,
        "Diagnostics and service",
        "Диагностика и служба",
    ),
    (Group::Remote, "Remote SFTP", "Удалённое SFTP"),
];
struct Field {
    group: Group,
    path: &'static str,
    title: (&'static str, &'static str),
    range: &'static str,
    description: (&'static str, &'static str),
}

impl App {
    pub(super) fn management_action(&mut self, code: &str, _key: &str) -> Result<(), ReplyError> {
        if !self.session.active() {
            return Err(ReplyError::code("ADMIN_SESSION_REQUIRED"));
        }
        let prompt = match code {
            "manage-scope" => {
                self.roots = self
                    .session
                    .data(Command::List)?
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                Prompt::Scope
            }
            "manage-edit" => {
                let value = self
                    .management
                    .document
                    .pointer(&self.management.selected)
                    .ok_or_else(invalid)?;
                self.field = Some(pretty(value).into());
                Prompt::Edit
            }
            "manage-confirm" => Prompt::Apply,
            "manage-recovery-rule" => {
                let directory = self
                    .management
                    .scope
                    .ok_or_else(|| ReplyError::code("GUI_DIRECTORY_SCOPE_REQUIRED"))?;
                let rule = self
                    .session
                    .data(Command::Recovery(RecoveryCommand::Policy { directory }))?;
                self.management.automatic_revision =
                    rule["revision"].as_i64().ok_or_else(invalid)?;
                Prompt::AutomaticRecovery
            }
            "manage-review-recovery" => {
                let directory = self.management.scope.ok_or_else(invalid)?;
                let rule = self
                    .session
                    .data(Command::Recovery(RecoveryCommand::Policy { directory }))?;
                if rule["result"] != "AUTO_RECOVERY_COPY_READY" {
                    return Err(invalid());
                }
                let mode = &rule["policy"];
                let file = mode["file"].as_str().ok_or_else(invalid)?;
                let point = text(mode, "snapshot").parse().map_err(|_| invalid())?;
                let mut draft = Draft::snapshot(point, [file.to_owned()].into());
                draft.target = Some(directory);
                self.begin_restore(draft);
                return Ok(());
            }
            "manage-import" => Prompt::Import,
            "manage-export" => Prompt::Export,
            "manage-idle" => Prompt::Idle,
            "manage-password" => Prompt::ChangePassword,
            "manage-maintenance" => Prompt::Maintenance,
            "manage-trust-add" => Prompt::Trust,
            "manage-remote-config" => Prompt::RemoteProfile,
            "manage-remote-remove" => Prompt::RemoteRemove,
            "manage-remote-retrieve" => Prompt::RemoteRetrieve,
            "manage-pin" => Prompt::Pin,
            "manage-prune-confirm" => Prompt::Prune,
            "manage-prune-cancel" => {
                self.management.prune = None;
                return Ok(());
            }
            "manage-prune" => {
                self.management.prune = Some(
                    self.session
                        .data(Command::Backup(BackupCommand::Prune { dry_run: true }))?,
                );
                return Ok(());
            }
            "manage-verify-vault" => {
                self.session
                    .request(Command::Backup(BackupCommand::Verify {
                        target: VerifyTarget::Store,
                    }))?;
                self.info(
                    "Integrity check queued.",
                    "Проверка целостности поставлена в очередь.",
                );
                return Ok(());
            }
            "manage-directories" => {
                self.go(DIRECTORIES);
                return Ok(());
            }
            "manage-audit" => {
                self.go(JOURNAL);
                self.filter = 4;
                return Ok(());
            }
            "manage-diagnostics" => return self.action("copy", "", 0, &AtomicBool::new(false)),
            "manage-defaults" => {
                let config = serde_json::from_value(self.management.defaults.clone())
                    .map_err(|_| invalid())?;
                return self.preview_configuration(config);
            }
            "manage-rollback" | "manage-rollback-original" => {
                let revision = if code.ends_with("original") {
                    0
                } else {
                    self.management.selected.parse().map_err(|_| invalid())?
                };
                let result =
                    self.session
                        .data(Command::Configuration(Config::PreviewRollback {
                            directory: self.management.scope,
                            revision,
                        }))?;
                let stamp = text(&result, "expected").to_owned();
                self.management.proposal = Some(Proposal::Rollback(revision, stamp, result));
                return Ok(());
            }
            "manage-discard" => {
                self.management.proposal = None;
                return Ok(());
            }
            "manage-maintenance-stop" => {
                let directory = self.management.scope.ok_or_else(invalid)?;
                self.session
                    .request(Command::Admin(AdminCommand::EndMaintenance { directory }))?;
                return Ok(());
            }
            "manage-trust-verify" | "manage-trust-remove" => {
                let id = self.management.selected.parse().map_err(|_| invalid())?;
                if code == "manage-trust-verify" {
                    let data = self
                        .session
                        .data(Command::Admin(AdminCommand::VerifyTrust { id }))?;
                    if data["identity_verified"] != true {
                        return Err(ReplyError::code("TRUST_RULE_IDENTITY_CHANGED"));
                    }
                    self.info("Identity verified.", "Идентичность подтверждена.");
                } else {
                    self.session
                        .request(Command::Admin(AdminCommand::RevokeTrust { id }))?;
                }
                return Ok(());
            }
            "manage-remote-test"
            | "manage-remote-sync"
            | "manage-remote-pause"
            | "manage-remote-resume"
            | "manage-remote-points" => {
                let remote = match code {
                    "manage-remote-test" => Remote::Test,
                    "manage-remote-sync" => Remote::Sync,
                    "manage-remote-pause" => Remote::Pause,
                    "manage-remote-resume" => Remote::Resume,
                    _ => {
                        self.management.records = "";
                        Remote::ListRemote(Page {
                            offset: 0,
                            limit: Some(24),
                        })
                    }
                };
                self.session.request(Command::Remote(remote))?;
                return Ok(());
            }
            "manage-remote-history" => {
                self.management.records = "history";
                self.clear_page();
                return Ok(());
            }
            _ => return Err(invalid()),
        };
        if matches!(prompt, Prompt::Trust | Prompt::Maintenance) && self.management.scope.is_none()
        {
            return Err(ReplyError::code("GUI_DIRECTORY_SCOPE_REQUIRED"));
        }
        self.open(Dialog::Management(prompt));
        Ok(())
    }

    fn preview_configuration(&mut self, config: Configuration) -> Result<(), ReplyError> {
        let config = Box::new(config);
        let result = self.session.data(Command::Configuration(Config::Preview {
            directory: self.management.scope,
            configuration: config.clone(),
        }))?;
        self.management.proposal = Some(Proposal::Apply(
            config,
            text(&result, "expected").to_owned(),
            result,
        ));
        Ok(())
    }

    pub(super) fn management_submit(
        &mut self,
        prompt: Prompt,
        first: &str,
        second: &str,
        index: i32,
    ) -> Result<(), ReplyError> {
        let scope = self.management.scope;
        match prompt {
            Prompt::AutomaticRecovery => {
                let directory =
                    scope.ok_or_else(|| ReplyError::code("GUI_DIRECTORY_SCOPE_REQUIRED"))?;
                let mode = match index {
                    0 => fortress_ipc::RecoveryMode::Observe,
                    1 => fortress_ipc::RecoveryMode::Confirm,
                    2 => fortress_ipc::RecoveryMode::RestoreMissing {
                        file: first.trim().to_owned(),
                        snapshot: second.trim().parse().map_err(|_| invalid())?,
                    },
                    3..=5 => fortress_ipc::RecoveryMode::RecoverDamagedCopy {
                        file: first.trim().to_owned(),
                        snapshot: second.trim().parse().map_err(|_| invalid())?,
                        condition: [
                            fortress_ipc::DamageCondition::ZeroFill,
                            fortress_ipc::DamageCondition::SevereTruncation,
                            fortress_ipc::DamageCondition::StructureMismatch,
                        ][(index - 3) as usize],
                    },
                    _ => return Err(invalid()),
                };
                self.session
                    .request(Command::Recovery(RecoveryCommand::SetPolicy {
                        directory,
                        expected_revision: self.management.automatic_revision,
                        mode,
                    }))?;
            }
            Prompt::Scope => {
                self.management.scope = usize::try_from(index)
                    .ok()
                    .and_then(|n| n.checked_sub(1))
                    .and_then(|i| self.roots.get(i))
                    .and_then(|row| text(row, "id").parse().ok());
                self.management.selected.clear();
                self.management.proposal = None;
                self.clear_page();
            }
            Prompt::Edit => {
                let mut value = self.management.document.clone();
                let field = value
                    .pointer_mut(&self.management.selected)
                    .ok_or_else(invalid)?;
                let input = first.trim();
                *field = match serde_json::from_str(input) {
                    Ok(value) => value,
                    Err(_)
                        if field.is_string()
                            || self.management.selected == "/settings/detection/mode" =>
                    {
                        json!(input)
                    }
                    Err(_) => return Err(ReplyError::code("INVALID_CONFIGURATION")),
                };
                self.preview_configuration(
                    serde_json::from_value(value)
                        .map_err(|_| ReplyError::code("INVALID_CONFIGURATION"))?,
                )?;
            }
            Prompt::Import => self.preview_configuration(read_json(first)?)?,
            Prompt::Export => {
                let path = Path::new(first.trim());
                if !path.is_absolute() {
                    return Err(ReplyError::code("GUI_ABSOLUTE_FILE_REQUIRED"));
                }
                let config: Configuration =
                    serde_json::from_value(self.management.document.clone())
                        .map_err(|_| invalid())?;
                let mut file = OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(path)
                    .map_err(|e| ReplyError::io("GUI_EXPORT_FAILED", &e))?;
                writeln!(
                    file,
                    "{}",
                    serde_json::to_string_pretty(&config).map_err(|_| invalid())?
                )
                .and_then(|()| file.sync_all())
                .map_err(|e| ReplyError::io("GUI_EXPORT_FAILED", &e))?;
                self.info("Settings exported.", "Настройки экспортированы.");
            }
            Prompt::Apply => {
                let command = match self.management.proposal.as_ref().ok_or_else(invalid)? {
                    Proposal::Apply(config, expected, _) => Config::Apply {
                        directory: scope,
                        expected: expected.clone(),
                        configuration: config.clone(),
                    },
                    Proposal::Rollback(revision, expected, _) => Config::Rollback {
                        directory: scope,
                        expected: expected.clone(),
                        revision: *revision,
                    },
                };
                self.session.request(Command::Configuration(command))?;
                self.management.proposal = None;
                self.info(
                    "A new configuration revision was saved.",
                    "Сохранена новая ревизия конфигурации.",
                );
            }
            Prompt::Idle => {
                self.session.request(Command::Admin(AdminCommand::SetIdle {
                    seconds: first.trim().parse().map_err(|_| invalid())?,
                }))?;
                self.session.clear();
                self.leave_administration();
            }
            Prompt::ChangePassword => {
                self.session
                    .request(Command::Admin(AdminCommand::ChangeVerified {
                        current: Password::new(first.into()),
                        replacement: Password::new(second.into()),
                    }))?;
                self.session.clear();
                self.leave_administration();
            }
            Prompt::Maintenance => {
                self.session
                    .request(Command::Admin(AdminCommand::MaintenanceScoped {
                        directory: scope.ok_or_else(invalid)?,
                        seconds: first.trim().parse().map_err(|_| invalid())?,
                        operation: trusted_operation(index),
                        reason: second.trim().to_owned(),
                    }))?;
            }
            Prompt::Trust => {
                self.session.request(Command::Admin(AdminCommand::Trust {
                    directory: scope.ok_or_else(invalid)?,
                    executable: first.trim().to_owned(),
                    seconds: second.trim().parse().map_err(|_| invalid())?,
                    operation: trusted_operation(index),
                }))?;
            }
            Prompt::Prune => {
                if self.management.prune.take().is_none() {
                    return Err(invalid());
                }
                self.session
                    .request(Command::Backup(BackupCommand::Prune { dry_run: false }))?;
                self.info("Cleanup queued.", "Очистка поставлена в очередь.");
            }
            Prompt::Pin => {
                self.session.request(Command::Backup(BackupCommand::Pin {
                    id: first.trim().parse().map_err(|_| invalid())?,
                    pinned: index != 1,
                }))?;
            }
            Prompt::RemoteProfile => {
                let profile: SftpProfile = read_json(first)?;
                let expected = self.management.remote["revision"]
                    .as_i64()
                    .ok_or_else(invalid)?;
                let password = (!second.is_empty()).then(|| Password::new(second.into()));
                self.session.request(Command::Remote(Remote::Configure {
                    expected,
                    profile: Box::new(profile),
                    password,
                }))?;
            }
            Prompt::RemoteRemove => {
                let expected = self.management.remote["revision"]
                    .as_i64()
                    .ok_or_else(invalid)?;
                self.session
                    .request(Command::Remote(Remote::Remove { expected }))?;
            }
            Prompt::RemoteRetrieve => {
                arboard::Clipboard::new()
                    .and_then(|mut clipboard| clipboard.set_text(RETRIEVE_COMMAND))
                    .map_err(|_| ReplyError::code("CLIPBOARD_UNAVAILABLE"))?;
                self.info("Command copied.", "Команда скопирована.");
            }
        }
        self.close_dialog();
        Ok(())
    }

    pub(super) fn management_modal(&self, prompt: Prompt) -> Modal {
        let p = self.prefs;
        let t = |en, ru| SharedString::from(p.t(en, ru));
        let mut modal = Modal {
            kind: "form".into(),
            cancel: t("Cancel", "Отмена"),
            submit: t("Continue", "Продолжить"),
            ..Modal::default()
        };
        match prompt {
            Prompt::AutomaticRecovery => {
                modal.title = t(
                    "Recovery policy for this directory",
                    "Политика восстановления каталога",
                );
                modal.body = t(
                    "Select a file and snapshot for one automatic action. After damage, Fortress creates a separate copy for review.",
                    "Выберите файл и точку для одного автоматического действия. При повреждении Fortress создаёт отдельную копию для рассмотрения.",
                );
                modal.choices = vec![
                    t("Observe", "Наблюдение"),
                    t("Administrator confirmation", "Подтверждение администратора"),
                    t(
                        "Restore missing file once",
                        "Однократно вернуть отсутствующий файл",
                    ),
                    t(
                        "Copy after complete zero fill",
                        "Копия при полном обнулении",
                    ),
                    t("Copy after severe truncation", "Копия при сильном усечении"),
                    t(
                        "Copy after verified structural damage",
                        "Копия при подтверждённом повреждении структуры",
                    ),
                ];
                modal.field = t(
                    "Exact file name in this directory",
                    "Точное имя файла в этом каталоге",
                );
                modal.second = t("Verified snapshot ID", "ID проверенной точки");
                modal.submit = t("Apply policy", "Применить политику");
            }
            Prompt::Scope => {
                modal.title = t("Policy scope", "Область политики");
                modal.choices = vec![t("Global", "Глобальная")];
                modal.choices.extend(
                    self.roots
                        .iter()
                        .map(|row| SharedString::from(text(row, "name"))),
                );
            }
            Prompt::Edit => {
                modal.title = t("Edit policy setting", "Изменить параметр политики");
                modal.body = t(
                    "Enter a value or JSON array from the field details. Review the change before applying.",
                    "Введите значение или массив JSON из описания параметра. Перед применением проверьте изменения.",
                );
                modal.field = t("New value", "Новое значение");
                modal.submit = t("Preview change", "Просмотреть изменение");
            }
            Prompt::Import | Prompt::Export | Prompt::RemoteProfile => {
                modal.title = match prompt {
                    Prompt::Import => t("Preview configuration import", "Предпросмотр импорта"),
                    Prompt::Export => t("Export settings", "Экспорт настроек"),
                    _ => t("Configure SFTP profile", "Настроить профиль SFTP"),
                };
                modal.field = t("Absolute JSON file path", "Абсолютный путь к файлу JSON");
                if prompt == Prompt::RemoteProfile {
                    modal.kind = "remote-secret".into();
                    modal.second = t(
                        "SFTP password (blank keeps stored password)",
                        "Пароль SFTP (пустое поле сохраняет прежний)",
                    );
                    modal.body = t(
                        "Verify the server host key SHA-256 with its administrator before saving.",
                        "Перед сохранением сверьте SHA-256 ключа SSH с администратором сервера.",
                    );
                }
            }
            Prompt::Apply => {
                modal.title = t(
                    "Apply the reviewed changes?",
                    "Применить просмотренные изменения?",
                );
                modal.body = t(
                    "The service validates the current revision and records the new configuration.",
                    "Служба проверит текущую ревизию и сохранит новую конфигурацию.",
                );
                modal.submit = t("Apply revision", "Применить ревизию");
            }
            Prompt::Idle => {
                modal.title = t("Set idle timeout", "Настройка тайм-аута");
                modal.field = t("Seconds (30–900)", "Секунды (30–900)");
                modal.body = t(
                    "Existing administrator sessions will end.",
                    "Текущие сеансы администратора завершатся.",
                );
            }
            Prompt::ChangePassword => {
                modal.kind = "change-password".into();
                modal.title = t("Change Fortress passphrase", "Изменить пароль Fortress");
                modal.field = t("Current passphrase", "Текущий пароль");
                modal.second = t(
                    "New passphrase (16–1024 UTF-8 bytes)",
                    "Новый пароль (16–1024 байт UTF-8)",
                );
                modal.body = t(
                    "Fortress checks the current passphrase and ends existing sessions.",
                    "Fortress проверит текущий пароль и завершит действующие сеансы.",
                );
            }
            Prompt::Maintenance => {
                modal.title = t("Start scoped maintenance", "Включить обслуживание каталога");
                modal.field = t("Seconds (30–3600)", "Секунды (30–3600)");
                modal.second = t("Reason", "Причина");
                modal.body = format!("{}\n{}", self.scope_title(), p.t(
                    "Fortress records the scope. Enforcement depends on platform attribution.",
                    "FORTRESS регистрирует область. Применение зависит от платформенной атрибуции."
                ))
                .into();
                modal.choices = operations(p);
            }
            Prompt::Trust => {
                modal.title = t(
                    "Register a trusted application",
                    "Зарегистрировать доверенное приложение",
                );
                modal.body = SharedString::from(self.scope_title());
                modal.field = t("Absolute executable path", "Абсолютный путь к программе");
                modal.second = t("Seconds (30–3600)", "Секунды (30–3600)");
                modal.choices = operations(p);
            }
            Prompt::Prune => {
                modal.title = t(
                    "Apply the previewed retention policy?",
                    "Применить просмотренную очистку?",
                );
                modal.body = t(
                    "The worker rechecks eligible points and protects active leases.",
                    "Служба повторно проверит доступные для очистки точки и сохранит активные удержания.",
                );
                modal.submit = t("Queue cleanup", "Запустить очистку");
            }
            Prompt::Pin => {
                modal.title = t("Manage snapshot retention", "Управление закреплением точки");
                modal.field = t("Snapshot UUID", "UUID точки");
                modal.choices = strings(&[
                    p.t("Pin point", "Закрепить точку"),
                    p.t("Unpin point", "Открепить точку"),
                ]);
            }
            Prompt::RemoteRemove => {
                modal.title = t(
                    "Remove local SFTP credentials?",
                    "Удалить локальные учётные данные SFTP?",
                );
                modal.body = t(
                    "Copies on the server remain available with independent credentials.",
                    "Копии на сервере остаются доступны с независимыми учётными данными.",
                );
                modal.submit = t("Remove credentials", "Удалить учётные данные");
            }
            Prompt::RemoteRetrieve => {
                modal.title = t(
                    "Retrieve an independent vault",
                    "Получить независимое хранилище",
                );
                modal.body = format!("{}\n\n{RETRIEVE_COMMAND}", p.t(
                    "On the recovery machine, use a verified SFTP profile, an authenticated point, and a previously exported key envelope. Choose a new absolute vault path. Enter passwords at the terminal prompts.",
                    "На машине восстановления используйте проверенный профиль SFTP, подтверждённую точку и ранее экспортированный контейнер ключа. Укажите новый абсолютный путь. Пароли вводятся по запросу терминала."
                )).into();
                modal.submit = t("Copy command", "Копировать команду");
            }
        }
        modal
    }
}

pub(super) fn remote_state(p: Preferences, state: &str) -> &str {
    match state {
        "not_configured" => p.t("Not configured", "Не настроено"),
        "not_synced" => p.t("Awaiting first copy", "Ожидает первой копии"),
        "queued" => p.t("Queued", "В очереди"),
        "test_queued" => p.t("Connection test queued", "Проверка соединения в очереди"),
        "list_queued" => p.t("Point listing queued", "Запрос точек в очереди"),
        "testing" => p.t("Testing connection", "Проверяется соединение"),
        "listing" => p.t("Reading server points", "Получение точек с сервера"),
        "transferring" => p.t("Transferring", "Передаётся"),
        "retry_wait" => p.t("Waiting to retry", "Ожидает повтора"),
        "unavailable" => p.t("Unavailable", "Недоступно"),
        "completed" => p.t("Completed", "Завершено"),
        "authenticated_commitment" => p.t("Verified manifest", "Манифест подтверждён"),
        "unverified" => p.t("Unverified", "Не проверено"),
        "paused" => p.t("Paused", "Приостановлено"),
        _ => "—",
    }
}
fn pretty(value: &Value) -> String {
    value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned)
}

fn configuration_diff(p: Preferences, before: &Value, after: &Value) -> String {
    let mut lines = Vec::new();
    for field in FIELDS {
        let a = before.pointer(field.path).unwrap_or(&Value::Null);
        let b = after.pointer(field.path).unwrap_or(&Value::Null);
        if a != b {
            lines.push(format!(
                "{}\n{} → {}",
                p.t(field.title.0, field.title.1),
                pretty(a),
                pretty(b)
            ));
        }
    }
    if lines.is_empty() {
        p.t(
            "The settings match the active policy.",
            "Настройки совпадают с действующей политикой.",
        )
        .to_owned()
    } else {
        lines.join("\n\n")
    }
}

fn read_json<T: DeserializeOwned>(filename: &str) -> Result<T, ReplyError> {
    let path = Path::new(filename.trim());
    if !path.is_absolute() {
        return Err(ReplyError::code("GUI_ABSOLUTE_FILE_REQUIRED"));
    }
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(16385).read_to_end(&mut bytes))
        .map_err(|e| ReplyError::io("GUI_IMPORT_FAILED", &e))?;
    if bytes.len() > 16384 {
        return Err(ReplyError::code("INVALID_CONFIGURATION"));
    }
    serde_json::from_slice(&bytes).map_err(|_| ReplyError::code("INVALID_CONFIGURATION"))
}
const FIELDS: &[Field] = &[
    Field {
        group: Group::Backup,
        path: "/settings/backup/mode",
        title: ("Backup mode", "Режим резервирования"),
        range: "manual, event, interval, scheduled, combined",
        description: (
            "Select when the service schedules captures.",
            "Определяет, когда служба создаёт копии.",
        ),
    },
    Field {
        group: Group::Backup,
        path: "/settings/backup/debounce_seconds",
        title: ("Event delay, seconds", "Задержка событий, с"),
        range: "1–3600",
        description: (
            "Collect changes before a backup.",
            "Накапливает изменения перед записью копии.",
        ),
    },
    Field {
        group: Group::Backup,
        path: "/settings/backup/max_delay_seconds",
        title: ("Maximum event delay, seconds", "Максимальная задержка, с"),
        range: "≥ debounce; ≤ 86400",
        description: (
            "Limits how long a busy sequence can defer a capture.",
            "Ограничивает отложенный запуск при непрерывных изменениях.",
        ),
    },
    Field {
        group: Group::Backup,
        path: "/settings/backup/interval_seconds",
        title: ("Interval, seconds", "Интервал, с"),
        range: "1–31536000",
        description: (
            "Period for interval and combined modes.",
            "Период в интервальном и комбинированном режимах.",
        ),
    },
    Field {
        group: Group::Backup,
        path: "/settings/backup/utc_minute",
        title: ("Scheduled minute in UTC", "Минута суток UTC"),
        range: "0–1439",
        description: (
            "Daily time measured from 00:00 UTC.",
            "Ежедневное время отсчитывается от 00:00 UTC.",
        ),
    },
    Field {
        group: Group::Storage,
        path: "/settings/backup/keep_days",
        title: ("Retention, days", "Хранение, дни"),
        range: "0–36500",
        description: (
            "Age limit used by retention.",
            "Максимальный возраст по политике хранения.",
        ),
    },
    Field {
        group: Group::Storage,
        path: "/settings/backup/keep_minimum",
        title: ("Minimum recovery points", "Минимум точек"),
        range: "1–10000",
        description: (
            "Retention keeps at least this many points.",
            "Очистка удерживает не меньше указанного числа точек.",
        ),
    },
    Field {
        group: Group::Storage,
        path: "/settings/backup/keep_maximum",
        title: ("Maximum recovery points", "Максимум точек"),
        range: "≥ minimum; ≤ 10000",
        description: (
            "Retention manages unpinned eligible points within this limit.",
            "Ограничивает количество точек, допущенных к очистке.",
        ),
    },
    Field {
        group: Group::Storage,
        path: "/settings/backup/quota_bytes",
        title: ("Storage quota, bytes", "Квота хранилища, байт"),
        range: "0 or 1–9223372036854775807",
        description: (
            "Zero leaves the quota unlimited.",
            "Ноль задаёт отсутствие квоты.",
        ),
    },
    Field {
        group: Group::Storage,
        path: "/settings/backup/auto_prune",
        title: ("Automatic retention cleanup", "Автоматическая очистка"),
        range: "true / false",
        description: (
            "Applies retention after the scheduler admits cleanup.",
            "Разрешает планировщику запускать очистку по политике.",
        ),
    },
    Field {
        group: Group::Resource,
        path: "/settings/backup/compression_level",
        title: ("Compression level", "Степень сжатия"),
        range: "0–10",
        description: (
            "Higher levels can use more CPU.",
            "Более высокий уровень может увеличить нагрузку CPU.",
        ),
    },
    Field {
        group: Group::Resource,
        path: "/settings/backup/bytes_per_second",
        title: ("Backup rate, bytes/s", "Скорость копирования, байт/с"),
        range: "0 or ≥ 16384",
        description: (
            "Paces backup reads. Zero enables full speed.",
            "Ограничивает чтение при резервировании. Ноль снимает ограничение.",
        ),
    },
    Field {
        group: Group::Resource,
        path: "/settings/backup/verify_interval_seconds",
        title: ("Integrity check interval, seconds", "Интервал проверки, с"),
        range: "0–31536000",
        description: (
            "Zero disables scheduled verification. Restore still verifies every object.",
            "Ноль отключает проверки по расписанию. Восстановление всегда проверяет объекты.",
        ),
    },
    Field {
        group: Group::Detection,
        path: "/settings/detection/model",
        title: ("Risk model", "Модель риска"),
        range: "legacy, calibrated, sequential",
        description: (
            "Sequential is the current Risk Engine v3 policy.",
            "Sequential соответствует актуальной модели Risk Engine v3.",
        ),
    },
    Field {
        group: Group::Detection,
        path: "/settings/detection/weights",
        title: ("Signal weights", "Веса признаков"),
        range: "7 × 0–100; Σ 100",
        description: (
            "Weights cover intensity, breadth, impact, content, context, duration and cross-root activity.",
            "Вес интенсивности, охвата, воздействия, содержимого, контекста, длительности и активности в нескольких корнях.",
        ),
    },
    Field {
        group: Group::Detection,
        path: "/settings/detection/thresholds",
        title: ("Risk thresholds", "Пороги риска"),
        range: "3 × 1–100 ↑",
        description: (
            "Increasing thresholds for suspicious, high and critical.",
            "Возрастающие пороги подозрительного, высокого и критического риска.",
        ),
    },
    Field {
        group: Group::Detection,
        path: "/settings/detection/windows_seconds",
        title: ("Analysis windows, seconds", "Окна анализа, с"),
        range: "5 × 1–86400 ↑",
        description: (
            "Increasing windows from short bursts to sustained activity.",
            "Возрастающие окна для всплесков и длительной активности.",
        ),
    },
    Field {
        group: Group::Detection,
        path: "/settings/detection/hysteresis_points",
        title: ("Hysteresis", "Гистерезис"),
        range: "0–20; < first threshold",
        description: (
            "Prevents flicker between adjacent risk levels.",
            "Сглаживает частые переходы между уровнями риска.",
        ),
    },
    Field {
        group: Group::Detection,
        path: "/settings/detection/pressure_units",
        title: ("Activity threshold", "Порог интенсивности"),
        range: "4–10000",
        description: (
            "Minimum activity used for pressure estimates.",
            "Минимальная интенсивность для оценки давления.",
        ),
    },
    Field {
        group: Group::Detection,
        path: "/settings/detection/minimum_files",
        title: ("Minimum files", "Минимальное число файлов"),
        range: "2–1024",
        description: ("Threshold for breadth analysis.", "Порог оценки охвата."),
    },
    Field {
        group: Group::Detection,
        path: "/settings/detection/breadth_percent",
        title: ("Breadth percentage", "Доля затронутых файлов"),
        range: "1–100",
        description: (
            "Affected share used by the risk model.",
            "Доля затронутых файлов для модели риска.",
        ),
    },
    Field {
        group: Group::Detection,
        path: "/settings/detection/sustain_seconds",
        title: ("Sustained activity, seconds", "Длительная активность, с"),
        range: "1–600",
        description: (
            "Time used to assess a continuing sequence.",
            "Длительность для оценки устойчивой последовательности.",
        ),
    },
    Field {
        group: Group::Resource,
        path: "/settings/detection/analysis",
        title: ("Analysis depth", "Глубина анализа"),
        range: "fast, context, full",
        description: (
            "Enables contextual and content stages according to the model.",
            "Определяет включение контекстного анализа и проверки содержимого.",
        ),
    },
    Field {
        group: Group::Resource,
        path: "/settings/detection/content_score",
        title: ("Content trigger score", "Порог анализа содержимого"),
        range: "1–100",
        description: (
            "Minimum score for the content stage.",
            "Минимальная оценка для анализа содержимого.",
        ),
    },
    Field {
        group: Group::Resource,
        path: "/settings/detection/content_files",
        title: ("Content files per sample", "Файлов на выборку"),
        range: "1–8",
        description: (
            "Limits file inspections per sample.",
            "Ограничивает число файлов на выборку.",
        ),
    },
    Field {
        group: Group::Resource,
        path: "/settings/detection/content_bytes",
        title: ("Content bytes per file", "Байт на файл"),
        range: "256–8192",
        description: (
            "Limits bytes inspected per file.",
            "Ограничивает читаемые байты каждого файла.",
        ),
    },
    Field {
        group: Group::Resource,
        path: "/settings/detection/content_budget_ms",
        title: ("Content time budget, ms", "Бюджет анализа, мс"),
        range: "1–200",
        description: (
            "Sets the time budget for deeper inspection.",
            "Задаёт бюджет времени углублённой проверки.",
        ),
    },
    Field {
        group: Group::Protection,
        path: "/settings/detection/mode",
        title: ("Directory protection profile", "Профиль защиты"),
        range: "null, observe, standard, active, strict",
        description: (
            "Null follows the directory profile. Platform capabilities govern enforcement.",
            "Null наследует профиль каталога. Полномочия определяет платформа.",
        ),
    },
    Field {
        group: Group::Protection,
        path: "/settings/detection/history_days",
        title: ("Incident history, days", "История инцидентов, дни"),
        range: "1–3650",
        description: (
            "Retention for resolved incident history.",
            "Срок хранения истории закрытых инцидентов.",
        ),
    },
    Field {
        group: Group::Response,
        path: "/settings/detection/decision_thresholds/incident",
        title: ("Incident threshold", "Порог создания инцидента"),
        range: "1–100",
        description: (
            "Minimum score for creating an incident.",
            "Минимальная оценка для регистрации инцидента.",
        ),
    },
    Field {
        group: Group::Response,
        path: "/settings/detection/decision_thresholds/notify",
        title: ("Notification threshold", "Порог уведомления"),
        range: "≥ incident; ≤ 100",
        description: (
            "Minimum score for requesting notification.",
            "Минимальная оценка для уведомления.",
        ),
    },
    Field {
        group: Group::Response,
        path: "/settings/detection/decision_thresholds/preserve",
        title: ("Version retention threshold", "Порог удержания версий"),
        range: "≥ incident; ≤ 100",
        description: (
            "Minimum score for retaining an earlier recovery point.",
            "Минимальная оценка для удержания предыдущей версии.",
        ),
    },
    Field {
        group: Group::Response,
        path: "/settings/detection/decision_thresholds/contain",
        title: ("Containment recommendation", "Порог рекомендации изоляции"),
        range: "≥ incident; ≤ 100",
        description: (
            "Controls the recommendation. Execution depends on platform capability.",
            "Задаёт рекомендацию. Выполнение зависит от возможностей платформы.",
        ),
    },
    Field {
        group: Group::Response,
        path: "/settings/detection/response/wait_seconds",
        title: ("Review timeout, seconds", "Ожидание решения, с"),
        range: "5–86400",
        description: (
            "Tracks decision time while manual confirmation remains required.",
            "Учитывает время на решение с обязательным ручным подтверждением.",
        ),
    },
    Field {
        group: Group::Response,
        path: "/settings/detection/response/minimum_score",
        title: ("Recovery advice score", "Порог рекомендации восстановления"),
        range: "60–100",
        description: (
            "Minimum review score. File writes require explicit approval.",
            "Порог рекомендации. Запись файлов требует подтверждения.",
        ),
    },
];

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Prompt {
    AutomaticRecovery,
    Scope,
    Edit,
    Apply,
    Import,
    Export,
    Idle,
    ChangePassword,
    Maintenance,
    Trust,
    Prune,
    RemoteProfile,
    RemoteRemove,
    RemoteRetrieve,
    Pin,
}
#[derive(Default)]
pub(super) struct Management {
    pub enter_after_login: bool,
    group: Group,
    scope: Option<DirectoryId>,
    automatic_revision: i64,
    pub selected: String,
    document: Value,
    defaults: Value,
    proposal: Option<Proposal>,
    remote: Value,
    records: &'static str,
    prune: Option<Value>,
}
enum Proposal {
    Apply(Box<Configuration>, String, Value),
    Rollback(i64, String, Value),
}
impl Management {
    pub fn select_group(&mut self, index: i32) {
        if let Some((group, _, _)) = GROUPS.get(index as usize) {
            self.group = *group;
            self.selected.clear();
            self.proposal = None;
            self.records = "";
            self.prune = None;
        }
    }
}

impl App {
    pub(super) fn administration(&mut self, view: &mut Screen) -> Result<(), ReplyError> {
        let p = self.prefs;
        let group = self.management.group;
        view.filter = GROUPS
            .iter()
            .position(|row| row.0 == group)
            .unwrap_or_default() as i32;
        view.filter_options = GROUPS
            .iter()
            .map(|(_, en, ru)| SharedString::from(p.t(en, ru)))
            .collect();
        view.headline = p
            .t(
                GROUPS[view.filter as usize].1,
                GROUPS[view.filter as usize].2,
            )
            .into();
        let fields: Vec<_> = FIELDS.iter().filter(|field| field.group == group).collect();
        if !fields.is_empty() || group == Group::Configuration {
            let doc = self.session.data(Command::Configuration(Config::Read {
                directory: self.management.scope,
            }))?;
            self.management.document = doc["configuration"].clone();
            self.management.defaults = doc["defaults"].clone();
            view.path = self.scope_title().into();
            view.actions.push(action(
                "manage-scope",
                p.t("Policy scope", "Область политики"),
                false,
            ));
        }
        for field in fields {
            let value = self
                .management
                .document
                .pointer(field.path)
                .cloned()
                .unwrap_or_default();
            let mut row = entry(
                field.path,
                p.t(field.title.0, field.title.1),
                field.range,
                &pretty(&value),
                "",
                3,
            );
            row.selected = self.management.selected == field.path;
            view.rows.push(row);
            if self.management.selected == field.path {
                let default = self
                    .management
                    .defaults
                    .pointer(field.path)
                    .map(pretty)
                    .unwrap_or_default();
                view.detail_title = p.t(field.title.0, field.title.1).into();
                view.detail = format!(
                    "{}\n\n{} {}\n{} {}\n{} {}\n{}",
                    p.t(field.description.0, field.description.1),
                    p.t("Current", "Текущее"),
                    pretty(&value),
                    p.t("Default", "По умолчанию"),
                    default,
                    p.t("Range", "Диапазон"),
                    field.range,
                    p.t(
                        "Takes effect without restarting the service.",
                        "Применяется без перезапуска службы."
                    )
                )
                .into();
                view.detail_actions.push(action(
                    "manage-edit",
                    p.t("Edit value", "Изменить значение"),
                    true,
                ));
            }
        }
        match group {
            Group::General | Group::Security => {
                let data = self.session.data(Command::Admin(AdminCommand::Status))?;
                view.rows.push(entry(
                    "",
                    p.t("Idle session timeout", "Тайм-аут сеанса"),
                    p.t(
                        "Default 300 s. 30–900 s. Changing it revokes sessions.",
                        "По умолчанию 300 с. 30–900 с. Изменение завершает сеансы.",
                    ),
                    &number(&data, "idle_seconds"),
                    p.t("s", "с"),
                    3,
                ));
                view.rows.push(entry(
                    "",
                    p.t("Object format", "Формат объектов"),
                    "FRTSOBJ1 · AES-256-GCM · SHA-256",
                    "",
                    "",
                    3,
                ));
                view.detail_title = p
                    .t("Administrative access", "Административный доступ")
                    .into();
                view.detail = p.t("Fortress stores password verifiers with Argon2id. Use the offline keys command to export or import an encrypted recovery key.",
                    "Fortress хранит проверочное значение пароля на Argon2id. Зашифрованный ключ восстановления экспортируется и импортируется автономной командой keys.").into();
                view.detail_actions = vec![
                    action(
                        "manage-idle",
                        p.t("Change timeout", "Изменить тайм-аут"),
                        false,
                    ),
                    action(
                        "manage-password",
                        p.t("Change passphrase", "Изменить пароль"),
                        true,
                    ),
                ];
            }
            Group::Monitoring => {
                let dirs = self.session.data(Command::DirectoryDashboard)?;
                view.rows = dirs
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|row| {
                        entry(
                            text(&row["summary"], "id"),
                            text(&row["summary"], "name"),
                            text(&row["options"], "path"),
                            "",
                            p.state(text(&row["summary"], "state")),
                            0,
                        )
                    })
                    .collect();
                view.actions.push(action(
                    "manage-directories",
                    p.t("Manage directories", "Управление каталогами"),
                    true,
                ));
            }
            Group::Response if self.management.selected.is_empty() && cfg!(windows) => {
                view.detail_title = p.t("Recovery policy", "Политика восстановления").into();
                if let Some(directory) = self.management.scope {
                    let rule = self
                        .session
                        .data(Command::Recovery(RecoveryCommand::Policy { directory }))?;
                    let mode = &rule["policy"];
                    let label = match text(mode, "mode") {
                        "confirm" => {
                            p.t("Administrator confirmation", "Подтверждение администратора")
                        }
                        "restore_missing" => p.t(
                            "Restore missing file once",
                            "Однократно вернуть отсутствующий файл",
                        ),
                        "recover_damaged_copy" => p.signal(text(mode, "condition")),
                        _ => p.t("Observe", "Наблюдение"),
                    };
                    view.detail = format!(
                        "{}\n{}\n{}\n{} {}",
                        label,
                        text(mode, "file"),
                        text(mode, "snapshot"),
                        p.t("Last outcome", "Последний результат"),
                        p.signal(text(&rule, "result"))
                    )
                    .into();
                    view.actions.push(action(
                        "manage-recovery-rule",
                        p.t("Edit recovery policy", "Изменить политику восстановления"),
                        true,
                    ));
                    if rule["result"] == "AUTO_RECOVERY_COPY_READY" {
                        if let Some(copy) =
                            rule["job"]["entries"]["items"][0]["target_path"].as_str()
                        {
                            view.detail = format!(
                                "{}\n{} {}\n{}",
                                view.detail,
                                p.t("Verified copy", "Проверенная копия"),
                                copy,
                                p.t(
                                    "The current file remains available at its original path.",
                                    "Текущий файл сохранён по исходному пути."
                                )
                            )
                            .into();
                        }
                        view.actions.push(action(
                            "manage-review-recovery",
                            p.t("Review replacement", "Рассмотреть замену"),
                            false,
                        ));
                    }
                } else {
                    view.detail = p
                        .t(
                            "Select a protected directory to configure recovery.",
                            "Выберите защищённый каталог, чтобы настроить восстановление.",
                        )
                        .into();
                }
            }
            Group::Protection | Group::Response if self.management.selected.is_empty() => {
                view.detail_title = p.t("Platform capabilities", "Возможности платформы").into();
                let caps = self.session.data(Command::ProtectionCapabilities)?;
                let recovery = if cfg!(windows) {
                    p.t(
                        "Configure directory recovery under Incident response.",
                        "Настройте восстановление каталога в разделе «Реагирование».",
                    )
                } else {
                    p.t(
                        "Recovery requires administrator approval.",
                        "Для восстановления требуется подтверждение администратора.",
                    )
                };
                view.detail =
                    format!("{}\n\n{}", p.state(text(&caps, "response_mode")), recovery).into();
            }
            Group::Storage => self.management_storage(view)?,
            Group::Trust => self.management_trust(view)?,
            Group::Audit | Group::Diagnostics => {
                let diag = self.session.data(Command::Diagnostics)?;
                let caps = self.session.data(Command::ProtectionCapabilities)?;
                view.detail_title = p.t("Service and platform", "Служба и платформа").into();
                view.detail = format!(
                    "Fortress {} · IPC {}\n\n{} {} s\n{} {} / {}\n{} {} / {}\n{} {}\n{} {}",
                    fortress_ipc::PRODUCT_VERSION,
                    fortress_ipc::PROTOCOL_VERSION,
                    p.t("Service uptime", "Время работы службы"),
                    number(&diag, "uptime_seconds"),
                    p.t("Active directories", "Активные каталоги"),
                    number(&diag["service"], "active_count"),
                    number(&diag["service"], "directory_count"),
                    p.t("Event queue", "Очередь событий"),
                    number(&diag, "queue_depth"),
                    number(&diag, "queue_capacity"),
                    p.t("Kernel audit", "Ядерный аудит"),
                    p.state(text(&caps["kernel_audit"], "state")),
                    p.t("Last error", "Последняя ошибка"),
                    diag["service"]["last_error"]["code"]
                        .as_str()
                        .unwrap_or("—"),
                )
                .into();
                let sample = &caps["kernel_audit"]["minifilter_sample"];
                if !sample.is_null() {
                    view.detail = format!(
                        "{}\n{} {}\n{} {} / {} / {}",
                        view.detail,
                        p.t("Records in the sample", "Записей в выборке"),
                        number(sample, "observed_records"),
                        p.t(
                            "Capture drops / ring evictions / reader misses",
                            "Потери при захвате / вытеснено из очереди / пропущено при чтении"
                        ),
                        number(sample, "dropped"),
                        number(sample, "evicted"),
                        number(sample, "reader_missed"),
                    )
                    .into();
                    if let Some(identified) = sample["records_with_file_id"].as_u64() {
                        view.detail = format!(
                            "{}\n{} {}",
                            view.detail,
                            p.t("Records with a File ID", "Записей с идентификатором файла"),
                            identified,
                        )
                        .into();
                    }
                }
                view.actions = vec![
                    action(
                        "manage-audit",
                        p.t("Open access journal", "Открыть журнал доступа"),
                        true,
                    ),
                    action(
                        "manage-diagnostics",
                        p.t("Copy diagnostics", "Копировать диагностику"),
                        false,
                    ),
                ];
            }
            Group::Configuration => self.management_configuration(view)?,
            Group::Remote => self.management_remote(view)?,
            _ => {}
        }
        if let Some(proposal) = &self.management.proposal {
            let comparison = match proposal {
                Proposal::Apply(_, _, change) | Proposal::Rollback(_, _, change) => change,
            };
            view.detail_title = p.t("Review changes", "Проверьте изменения").into();
            let mut detail = configuration_diff(p, &comparison["before"], &comparison["after"]);
            for (key, label) in [
                ("backup", p.t("Backup policy", "Политика резервирования")),
                ("detection", p.t("Detection policy", "Политика обнаружения")),
            ] {
                if comparison["before_overrides"][key] != comparison["after_overrides"][key] {
                    detail.push_str(&format!(
                        "\n{label} · {}",
                        if comparison["after_overrides"][key] == true {
                            p.t("Directory override", "Индивидуальная настройка каталога")
                        } else {
                            p.t("Inherits global policy", "Наследует глобальную политику")
                        }
                    ));
                }
            }
            view.detail = detail.into();
            view.detail_rows.clear();
            view.detail_actions = vec![
                Action {
                    enabled: comparison["changed"] == true,
                    ..action(
                        "manage-confirm",
                        p.t("Confirm and apply", "Подтвердить и применить"),
                        true,
                    )
                },
                action(
                    "manage-discard",
                    p.t("Discard proposal", "Отменить правки"),
                    false,
                ),
            ];
        }
        Ok(())
    }

    fn scope_title(&self) -> String {
        self.management
            .scope
            .map(|id| self.directory_name(&id.to_string()))
            .unwrap_or_else(|| {
                self.prefs
                    .t("Global policy", "Глобальная политика")
                    .to_owned()
            })
    }

    fn management_storage(&mut self, view: &mut Screen) -> Result<(), ReplyError> {
        let p = self.prefs;
        let info = self.session.data(Command::Configuration(Config::Storage))?;
        view.actions.push(action(
            "manage-prune",
            p.t("Preview cleanup", "Предпросмотр очистки"),
            false,
        ));
        view.actions.push(action(
            "manage-verify-vault",
            p.t("Check integrity", "Проверить целостность"),
            false,
        ));
        if view.detail_title.is_empty() {
            view.detail_title = p.t("Local vault", "Локальное хранилище").into();
            view.detail = format!(
                "{}\n\n{} {}\n{} {}\n{} {}\n{} {}\n{} {}\n{} {}\n{} {}\n{} {}\n{} {}\n{} {}\nSQLite {}",
                text(&info, "path"),
                p.t("Disk capacity", "Объём тома"),
                size(info["disk_capacity_bytes"].as_u64()),
                p.t("Free space", "Свободное место"),
                size(info["free_disk_bytes"].as_u64()),
                p.t("Physical bytes", "Физический объём"),
                size(info["physical_object_bytes"].as_u64()),
                p.t("Logical snapshot bytes", "Логический объём точек"),
                size(info["logical_snapshot_bytes"].as_u64()),
                p.t(
                    "Unique bytes before compression",
                    "Уникальные данные до сжатия"
                ),
                size(info["unique_referenced_bytes"].as_u64()),
                p.t("Payload after compression", "Данные после сжатия"),
                size(info["referenced_payload_bytes"].as_u64()),
                p.t("Objects", "Объекты"),
                number(&info, "objects"),
                p.t("Metadata", "Метаданные"),
                size(info["metadata_bytes"].as_u64()),
                p.t("Active backups", "Активные копии"),
                number(&info, "active_backup_jobs"),
                p.t("Pending operations", "Незавершённые операции"),
                number(&info, "pending_operations"),
                text(&info, "sqlite")
            )
            .into();
        }
        view.detail_actions.push(action(
            "manage-pin",
            p.t("Pin or unpin a point", "Закрепить или открепить точку"),
            false,
        ));
        if let Some(preview) = &self.management.prune {
            view.detail_title = p.t("Cleanup preview", "Предпросмотр очистки").into();
            view.detail = serde_json::to_string_pretty(preview)
                .unwrap_or_default()
                .into();
            view.detail_actions = vec![
                action(
                    "manage-prune-confirm",
                    p.t("Apply retention", "Применить очистку"),
                    true,
                ),
                action(
                    "manage-prune-cancel",
                    p.t("Close preview", "Закрыть предпросмотр"),
                    false,
                ),
            ];
        }
        Ok(())
    }

    fn management_configuration(&mut self, view: &mut Screen) -> Result<(), ReplyError> {
        let p = self.prefs;
        let data = self.session.data(Command::Configuration(Config::History {
            directory: self.management.scope,
            page: self.page(),
        }))?;
        self.capture_page(&data);
        self.paginated(view);
        view.rows = self
            .rows
            .iter()
            .map(|row| {
                entry(
                    &number(row, "revision"),
                    &format!("{} {}", p.t("Revision", "Ревизия"), number(row, "revision")),
                    &p.date(row["utc_ms"].as_i64()),
                    text(row, "operation"),
                    "",
                    3,
                )
            })
            .collect();
        view.actions.push(action(
            "manage-import",
            p.t("Preview import", "Предпросмотр импорта"),
            false,
        ));
        view.actions.push(action(
            "manage-export",
            p.t("Export settings", "Экспорт настроек"),
            false,
        ));
        view.detail_title = p.t("Configuration revisions", "Ревизии настроек").into();
        view.detail=p.t("Export includes the selected policy. Applying changes creates a revision with an audit record.",
            "Экспорт включает выбранную политику. Применение изменений создаёт ревизию и запись аудита.").into();
        view.detail_actions.push(action(
            "manage-defaults",
            p.t(
                "Preview default values",
                "Просмотреть значения по умолчанию",
            ),
            false,
        ));
        if self.management.selected.parse::<i64>().is_ok() {
            view.detail_actions.push(action(
                "manage-rollback",
                p.t("Preview selected revision", "Просмотреть выбранную ревизию"),
                true,
            ));
            view.detail_actions.push(action(
                "manage-rollback-original",
                p.t("Preview original settings", "Настройки до первой правки"),
                false,
            ));
        }
        Ok(())
    }

    fn management_trust(&mut self, view: &mut Screen) -> Result<(), ReplyError> {
        let p = self.prefs;
        let (indexed, trust_available) = match self
            .session
            .data(Command::Admin(AdminCommand::TrustedRules))
        {
            Ok(data) => (data, true),
            Err(error) if error.code == "TRUST_REQUIRES_SERVICE_ACCOUNT" => (Value::Null, false),
            Err(error) => return Err(error),
        };
        let rules = list(&indexed);
        view.rows = rules
            .iter()
            .map(|row| {
                entry(
                    text(row, "id"),
                    text(row, "path"),
                    text(row, "directory"),
                    text(row, "operation"),
                    p.t("Recorded", "Зарегистрировано"),
                    3,
                )
            })
            .collect();
        view.actions = vec![
            action(
                "manage-scope",
                p.t("Choose directory", "Выбрать каталог"),
                false,
            ),
            action(
                "manage-maintenance",
                p.t("Maintenance", "Обслуживание"),
                false,
            ),
        ];
        if trust_available {
            view.actions.push(action(
                "manage-trust-add",
                p.t("Add trust rule", "Добавить правило"),
                false,
            ));
        }
        view.path = self.scope_title().into();
        let status = self
            .session
            .data(Command::Admin(AdminCommand::MaintenanceRules))?;
        view.detail_title = p.t("Scoped permissions", "Ограниченные разрешения").into();
        let mut details = p
            .t(
                "Automatic exemptions require platform attribution.",
                "Автоматические исключения требуют платформенной атрибуции.",
            )
            .to_owned();
        if !trust_available {
            details.push('\n');
            details.push_str(p.t(
                "Trust rules require the service account.",
                "Для доверенных правил требуется учётная запись службы.",
            ));
        }
        for item in list(&status) {
            details.push_str(&format!(
                "\n{} {} · {} · {} s\n{}",
                p.t("Maintenance", "Обслуживание"),
                self.directory_name(text(item, "directory")),
                text(item, "operation"),
                number(item, "remaining_seconds"),
                text(item, "reason"),
            ));
        }
        if let Some(rule) = rules
            .iter()
            .find(|row| row["id"] == self.management.selected)
        {
            details.push_str(&format!(
                "\n\n{}\nSHA-256 {}\n{} {}\n{} {}\n{}\n{} {} s",
                text(rule, "path"),
                text(rule, "sha256"),
                p.t("Operation", "Операция"),
                text(rule, "operation"),
                p.t("Account", "Учётная запись"),
                rule["principal"],
                p.t(
                    "Signature verification unavailable",
                    "Проверка подписи недоступна"
                ),
                p.t("Remaining", "Осталось"),
                number(rule, "remaining_seconds")
            ));
            view.detail_actions.push(action(
                "manage-trust-verify",
                p.t("Recheck identity", "Проверить идентичность"),
                false,
            ));
            view.detail_actions.push(action(
                "manage-trust-remove",
                p.t("Revoke rule", "Отозвать правило"),
                false,
            ));
        }
        if self.management.scope.is_some() {
            view.detail_actions.push(action(
                "manage-maintenance-stop",
                p.t("End maintenance", "Завершить обслуживание"),
                false,
            ));
        }
        view.detail = details.into();
        Ok(())
    }

    fn management_remote(&mut self, view: &mut Screen) -> Result<(), ReplyError> {
        let p = self.prefs;
        let remote = self.session.data(Command::Remote(Remote::Details))?;
        self.management.remote = remote.clone();
        let configured = remote["profile"].is_object();
        view.actions = vec![action(
            "manage-remote-config",
            p.t("Configure SFTP", "Настроить SFTP"),
            true,
        )];
        if configured {
            view.actions.extend([
                action("manage-remote-test", p.t("Test", "Проверить"), false),
                action(
                    "manage-remote-sync",
                    p.t("Synchronize", "Синхронизировать"),
                    false,
                ),
                if remote["state"] == "paused" {
                    action("manage-remote-resume", p.t("Resume", "Продолжить"), false)
                } else {
                    action("manage-remote-pause", p.t("Pause", "Приостановить"), false)
                },
            ]);
        }
        view.detail_title = if configured {
            text(&remote["profile"], "label")
        } else {
            p.t("SFTP destination", "Назначение SFTP")
        }
        .into();
        view.detail = format!(
            "{}\n\n{} {}\n{} {}\n{} {}\n{} {}\n{} {}\n{} {}\n{} {}\n{}",
            remote_state(p, text(&remote, "state")),
            p.t("Last completed copy", "Последняя готовая копия"),
            p.date(remote["last_success"].as_i64()),
            p.t("Pending objects", "Ожидают передачи"),
            number(&remote, "remaining_objects"),
            p.t("Sent in last sync", "Передано за синхронизацию"),
            size(remote["bytes"].as_u64()),
            p.t("Current bytes per second", "Текущие байт/с"),
            number(&remote, "active_bytes_per_second"),
            p.t("Consecutive failures", "Ошибок подряд"),
            number(&remote, "errors"),
            p.t("Last result", "Последний результат"),
            text(&remote, "last_result"),
            p.t("Last published point", "Последняя опубликованная точка"),
            remote["last_point"]["point"].as_str().unwrap_or("—"),
            p.t(
                "Retrieve an independent vault with the offline recovery command.",
                "Независимая копия загружается автономной командой восстановления."
            )
        )
        .into();
        if configured {
            view.detail_actions = vec![
                action(
                    "manage-remote-history",
                    p.t("Transfer history", "История передачи"),
                    false,
                ),
                action(
                    "manage-remote-points",
                    p.t("List server points", "Точки на сервере"),
                    false,
                ),
                action(
                    "manage-remote-retrieve",
                    p.t("Retrieve a remote vault", "Получить удалённую копию"),
                    false,
                ),
                action(
                    "manage-remote-remove",
                    p.t("Remove credentials", "Удалить учётные данные"),
                    false,
                ),
            ];
        }
        if self.management.records == "history" {
            let value = self
                .session
                .data(Command::Remote(Remote::History(self.page())))?;
            self.capture_page(&value);
            self.paginated(view);
            view.rows = self
                .rows
                .iter()
                .map(|row| {
                    entry(
                        "",
                        text(row, "result"),
                        &p.date(row["utc_ms"].as_i64()),
                        &size(row["bytes"].as_u64()),
                        text(row, "kind"),
                        3,
                    )
                })
                .collect();
        } else {
            view.rows = list(&remote["remote_points"])
                .iter()
                .map(|row| {
                    entry(
                        "",
                        text(&row["point"], "point"),
                        &p.date(row["point"]["utc_ms"].as_i64()),
                        &number(&row["point"], "objects"),
                        remote_state(p, text(row, "state")),
                        3,
                    )
                })
                .collect();
        }
        if remote["state"] == "transferring" {
            let total = remote["total_objects"].as_u64().unwrap_or(0);
            let done = remote["remaining_objects"]
                .as_u64()
                .map(|waiting| total.saturating_sub(waiting));
            (view.progress, view.progress_label) = super::measured_progress(
                p.t("SFTP transfer", "Передача SFTP"),
                done,
                Some(total),
                p.t("objects", "объектов"),
            );
        }
        Ok(())
    }
}
