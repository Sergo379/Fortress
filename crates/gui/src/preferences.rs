use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
pub struct Preferences {
    pub russian: bool,
    pub theme: i32,
    pub local_time: bool,
    pub notifications: bool,
    pub setup_complete: bool,
    pub setup_step: u8,
}

impl Preferences {
    pub fn initial() -> Self {
        Self {
            local_time: true,
            notifications: true,
            ..Self::default()
        }
    }

    pub fn path() -> Option<PathBuf> {
        if let Some(path) = std::env::var_os("FORTRESS_GUI_SETTINGS").map(PathBuf::from)
            && path.is_absolute()
        {
            return Some(path);
        }
        #[cfg(windows)]
        let root = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        #[cfg(not(windows))]
        let root = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|path| PathBuf::from(path).join(".config")));
        root.map(|root| root.join("Fortress UI").join("settings.json"))
    }

    pub fn load() -> Self {
        Self::path()
            .and_then(|path| {
                let file = fs::OpenOptions::new().read(true).open(path).ok()?;
                use std::io::Read;
                let mut bytes = Vec::new();
                file.take(8193).read_to_end(&mut bytes).ok()?;
                (bytes.len() <= 8192)
                    .then(|| serde_json::from_slice::<Self>(&bytes).ok())
                    .flatten()
            })
            .map_or_else(Self::initial, |mut prefs| {
                prefs.theme = prefs.theme.clamp(0, 2);
                prefs.setup_step = prefs.setup_step.min(6);
                prefs
            })
    }

    pub fn save(self) -> io::Result<()> {
        let path = Self::path().ok_or(io::ErrorKind::NotFound)?;
        fs::create_dir_all(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
        let pending = path.with_extension("pending");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&pending)?;
        serde_json::to_writer(&mut file, &self)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        drop(file);
        fs::rename(pending, path)
    }

    pub fn t<'a>(self, english: &'a str, russian: &'a str) -> &'a str {
        if self.russian { russian } else { english }
    }

    pub fn date(self, value: Option<i64>) -> String {
        let Some(utc) = value.and_then(chrono::DateTime::<chrono::Utc>::from_timestamp_millis)
        else {
            return "—".into();
        };
        let format = self.t("%Y-%m-%d %H:%M", "%d.%m.%Y %H:%M");
        if self.local_time {
            utc.with_timezone(&chrono::Local).format(format).to_string()
        } else {
            format!("{} UTC", utc.format(format))
        }
    }

    pub fn date_filter(value: &str) -> Option<i64> {
        chrono::NaiveDate::parse_from_str(value, "%Y-%m-%d")
            .ok()?
            .and_hms_opt(0, 0, 0)
            .map(|date| date.and_utc().timestamp_millis())
    }

    pub fn state(self, value: &str) -> &str {
        let (en, ru) = match value {
            "running" | "watching" | "ready" => ("Active", "Активно"),
            "starting" | "pending" | "queued" => ("Starting", "Запуск"),
            "in_progress" => ("In progress", "Выполняется"),
            "planning" => ("Preparing recovery plan", "Подготовка плана восстановления"),
            "preparing" | "prepared" => ("Preparing", "Подготовка"),
            "verifying" => ("Verifying", "Проверка"),
            "publishing" => ("Publishing", "Публикация"),
            "stopping" => ("Stopping", "Остановка"),
            "stopped" | "inactive" => ("Stopped", "Остановлено"),
            "paused" => ("Paused", "Приостановлено"),
            "degraded" => ("Limited", "Ограничено"),
            "rescan_required" => ("Reconciliation needed", "Нужна сверка"),
            "completed" | "ok" | "verified" => ("Complete", "Завершено"),
            "unchanged" => ("Unchanged", "Без изменений"),
            "failed" | "ERROR" => ("Error", "Ошибка"),
            "WARN" => ("Warning", "Предупреждение"),
            "INFO" => ("Information", "Информация"),
            "partial" => ("Partial", "Частично"),
            "damaged" => ("Damaged", "Повреждено"),
            "missing" => ("Missing", "Отсутствует"),
            "cancelled" => ("Cancelled", "Отменено"),
            "interrupted" => ("Interrupted", "Прервано"),
            "expired" => ("Expired", "Истекло"),
            "unavailable" => ("Unavailable", "Недоступно"),
            "open" => ("Open", "Открыт"),
            "investigating" => ("Investigating", "Расследование"),
            "awaiting_decision" => ("Awaiting decision", "Ожидает решения"),
            "not_requested" => (
                "No manual decision requested",
                "Ручное решение пока не требуется",
            ),
            "resolved" | "closed" => ("Resolved", "Закрыт"),
            "refused" => ("Refused", "Отклонено"),
            "manual_approved" => ("Approved", "Одобрено"),
            "expired_waiting_for_manual_decision" => {
                ("Manual decision required", "Нужно ручное решение")
            }
            "normal" => ("Normal", "Нормальный"),
            "suspicious" => ("Suspicious", "Подозрительный"),
            "corroborated" => ("Corroborated", "Подтверждена свидетельствами"),
            "limited" => ("Limited", "Ограничена"),
            "insufficient" => ("Insufficient", "Недостаточна"),
            "high" => ("High", "Высокий"),
            "critical" => ("Critical", "Критический"),
            "observe" => ("Observation", "Наблюдение"),
            "standard" => ("Standard", "Стандартный"),
            "active" => ("Active", "Активный"),
            "strict" => ("Strict", "Строгий"),
            "audit" => ("Audit mode", "Режим аудита"),
            "scheduled" => ("Scheduled", "По расписанию"),
            "event_driven" | "event" => ("On change", "По изменению"),
            "interval" => ("Periodic", "Периодическое"),
            "combined" => ("Combined", "Комбинированное"),
            "manual" => ("Manual", "Ручное"),
            "initial" => ("Initial", "Первичное"),
            "verify" => ("Integrity check", "Проверка целостности"),
            "prune" => ("Retention", "Очистка"),
            "planned" => ("Planned", "Запланировано"),
            "skipped" => ("Skipped", "Пропущено"),
            "conflict" => ("Conflict", "Конфликт"),
            "recovery_required" => ("Needs attention", "Требует внимания"),
            "unprovisioned" => ("Not configured", "Не настроено"),
            "previous" => ("Previous copy", "Предыдущая копия"),
            "later" => ("Later copy", "Поздняя копия"),
            "file" => ("File", "Файл"),
            "directory" => ("Folder", "Папка"),
            "access" => ("Access", "Доступ"),
            "service" => ("Service", "Служба"),
            "monitoring" => ("Monitoring", "Мониторинг"),
            "protection" => ("Protection", "Защита"),
            "backup" => ("Backup", "Резервирование"),
            "recovery" => ("Recovery", "Восстановление"),
            "disabled" => ("Off", "Выключено"),
            "observing" => ("Observing", "Наблюдает"),
            "sampled" => ("Periodic kernel sample", "Периодическая выборка ядра"),
            _ => ("—", "—"),
        };
        self.t(en, ru)
    }

    pub fn error(self, code: &str) -> String {
        let (en, ru) = match code {
            "TRANSPORT_UNAVAILABLE" => (
                "Fortress service is unavailable. Start it and reconnect.",
                "Служба Fortress недоступна. Запустите её и подключитесь снова.",
            ),
            "PROTOCOL_VERSION_MISMATCH" => (
                "Update the service and app together to use the same IPC version.",
                "Обновите службу и приложение до одной версии IPC.",
            ),
            #[cfg(windows)]
            "ACCESS_DENIED" => (
                "Open Fortress with Run as administrator to use management actions.",
                "Для управления откройте Fortress через «Запуск от имени администратора».",
            ),
            #[cfg(not(windows))]
            "ACCESS_DENIED" => (
                "This action requires an authorized system account.",
                "Для этого действия нужна уполномоченная учётная запись ОС.",
            ),
            "ADMIN_PEER_UNVERIFIED" => (
                "This action requires an authorized system account.",
                "Для этого действия нужна уполномоченная учётная запись ОС.",
            ),
            "RECOVERY_ACCESS_DENIED" => (
                "Check access to the selected location for the service and the signed-in user.",
                "Проверьте доступ службы и вошедшего пользователя к выбранному каталогу.",
            ),
            "ADMIN_SESSION_INVALID" | "ADMIN_SESSION_REQUIRED" => (
                "Sign in as an administrator to continue.",
                "Войдите как администратор, чтобы продолжить.",
            ),
            "ADMIN_LOGIN_DENIED" => ("The passphrase is incorrect.", "Неверная парольная фраза."),
            "INVALID_MAINTENANCE_REASON" => (
                "Enter a reason of 1–256 UTF-8 bytes without line breaks.",
                "Введите причину длиной 1–256 байт UTF-8 без перевода строки.",
            ),
            "INVALID_RESTORE_RATE" => (
                "Enter 0 or at least 16384 bytes per second, or leave the field empty.",
                "Введите 0, число от 16384 байт/с или оставьте поле пустым.",
            ),
            "TRUST_REQUIRES_SERVICE_ACCOUNT" => (
                "Trust rules require the service account.",
                "Для доверенных правил требуется учётная запись службы.",
            ),
            "ADMIN_RATE_LIMITED" => (
                "Too many attempts. Wait one minute and try again.",
                "Слишком много попыток. Подождите минуту и повторите.",
            ),
            "ADMIN_NOT_ENROLLED" => (
                "Set up the Fortress administrator passphrase first.",
                "Сначала настройте пароль администратора Fortress.",
            ),
            "ADMIN_ALREADY_ENROLLED" => (
                "A Fortress passphrase already exists.",
                "Пароль Fortress уже задан.",
            ),
            "INVALID_ADMIN_PASSWORD_LENGTH" => (
                "Use a passphrase of 16–1,024 bytes.",
                "Парольная фраза должна занимать 16–1024 байта.",
            ),
            "BACKUP_UNAVAILABLE" | "RISK_DATABASE_UNAVAILABLE" => (
                "The service cannot access the backup vault.",
                "Служба не может открыть резервное хранилище.",
            ),
            "BACKUP_INVENTORY_LIMIT" => (
                "The directory exceeds the backup inventory limit.",
                "Каталог превышает лимит инвентаризации резервной копии.",
            ),
            "MONITOR_KERNEL_OVERFLOW" => (
                "The operating system dropped filesystem notifications. A reconciliation is required.",
                "Операционная система потеряла уведомления файловой системы. Требуется сверка.",
            ),
            "MONITOR_AUDIT_TELEMETRY_LOST" => (
                "Minifilter telemetry has a gap. Fortress will reconcile the monitored folder.",
                "В телеметрии Minifilter есть пропуск. Fortress сверит наблюдаемый каталог.",
            ),
            "MONITOR_MALFORMED_BATCH" | "MONITOR_UNPAIRED_RENAME" => (
                "Some filesystem notifications could not be interpreted. A reconciliation is required.",
                "Часть уведомлений файловой системы не удалось обработать. Требуется сверка.",
            ),
            "MONITOR_WATCH_TREE_CHANGED" | "MONITOR_DRAIN_LIMIT" | "QUEUE_OVERFLOW" => (
                "Monitoring is incomplete. The service will retry the reconciliation.",
                "Данные мониторинга неполны. Служба повторит сверку.",
            ),
            "MONITOR_INDEX_LIMIT" | "MONITOR_RESCAN_FAILED" | "MONITOR_COMPARISON_FAILED" => (
                "The service could not reconcile the monitored folder.",
                "Служба не смогла сверить наблюдаемый каталог.",
            ),
            "CONFIG_OVERLAPPING_ROOTS" | "BACKUP_STORAGE_OVERLAP" => (
                "The folder overlaps another protected location.",
                "Каталог пересекается с другой защищаемой областью.",
            ),
            "RECOVERY_VALIDATION_FAILED" => (
                "The service could not verify the recovery files.",
                "Служба не смогла проверить данные для восстановления.",
            ),
            "RECOVERY_RECORD_NOT_FOUND" => (
                "The plan or saved version is no longer available.",
                "План или сохранённая версия больше недоступны.",
            ),
            "RECOVERY_STORAGE_FULL" => (
                "There is insufficient storage for this recovery.",
                "Для восстановления недостаточно места.",
            ),
            "JOURNAL_READ_FAILED" => (
                "The journal could not be read. Check the filters and try again.",
                "Не удалось прочитать журнал. Проверьте фильтры и попробуйте снова.",
            ),
            _ => (
                "Fortress could not complete the action.",
                "Fortress не смог выполнить действие.",
            ),
        };
        format!("{} [{}]", self.t(en, ru), code)
    }

    pub fn signal(self, code: &str) -> &str {
        let (en, ru) = match code {
            "RISK_ANALYSIS_RESTART_GAP" => (
                "Some analysis may be missing after the service restart",
                "После перезапуска часть проверок могла быть потеряна",
            ),
            "CONTENT_QUEUE_SATURATED" => (
                "Some file checks could not be queued",
                "Для части файлов не хватило места в очереди проверок",
            ),
            "CONTENT_RETRIES_EXHAUSTED" | "CONTENT_ANALYSIS_EXPIRED" => (
                "Additional file analysis could not be completed in time",
                "Дополнительный анализ файла не удалось завершить вовремя",
            ),
            "CONTENT_READ_BUSY" | "CONTENT_REFERENCE_BUSY" => (
                "The file or its reference is temporarily busy",
                "Файл или его резервная версия временно заняты",
            ),
            "CONTENT_BUDGET_OR_CANCELLED" => {
                ("The reading budget was exhausted", "Истёк бюджет чтения")
            }
            "CONTENT_OBSERVED_VERSION_UNAVAILABLE"
            | "CONTENT_EVENT_SUPERSEDED"
            | "CONTENT_CHANGED_DURING_READ" => (
                "The file version from the event could not be confirmed",
                "Не удалось подтвердить версию файла из события",
            ),
            "CONTENT_UNAVAILABLE"
            | "CONTENT_READ_DENIED"
            | "CONTENT_REFERENCE_UNAVAILABLE"
            | "CONTENT_OBSERVED_PATH_UNAVAILABLE" => (
                "Part of the evidence could not be read",
                "Часть свидетельств недоступна для чтения",
            ),
            "CONTENT_OBSERVATION_GAP" => (
                "A notification gap interrupted additional analysis",
                "Из-за пропуска событий дополнительный анализ прерван",
            ),
            "CONTENT_FORMAT_UNDETERMINED" => (
                "The sample did not provide enough evidence to assess its contents",
                "Образец не дал достаточно сведений для оценки содержимого",
            ),
            "CONTENT_REFERENCE_OBJECT_CHANGED" => (
                "The previous copy belongs to a different file at the same path",
                "Предыдущая копия относится к другому файлу по тому же пути",
            ),
            "RISK_REVIEW_NAME_CHANGES" => (
                "Multiple extensions changed. Review the directory for possible damage.",
                "Изменились расширения нескольких файлов. Проверьте, есть ли повреждения.",
            ),
            "RISK_RECONCILE_AND_REVIEW_GAP" => (
                "Part of the activity is unknown. Review the directory after reconciliation.",
                "Часть изменений неизвестна. Проверьте каталог после сверки.",
            ),
            "RISK_ANALYSIS_UNCERTAIN" => (
                "File analysis has incomplete or pending results. Review the available evidence.",
                "Анализ файлов неполон или ещё выполняется. Проверьте доступные свидетельства.",
            ),
            "AUTO_RECOVERY_OBSERVE" => ("Observation", "Наблюдение"),
            "AUTO_RECOVERY_MANUAL_CONFIRMATION" => (
                "Administrator confirmation required",
                "Требуется подтверждение администратора",
            ),
            "AUTO_RECOVERY_ARMED" => (
                "Waiting for the selected file to disappear",
                "Ожидается исчезновение выбранного файла",
            ),
            "AUTO_RECOVERY_SESSION_EXPIRED" => (
                "Review the policy after the service restart",
                "Проверьте политику после перезапуска службы",
            ),
            "AUTO_RECOVERY_INTERRUPTED" => (
                "Recovery was interrupted. Administrator review is required.",
                "Восстановление прервано. Требуется рассмотрение администратором.",
            ),
            "AUTO_RECOVERY_PENDING" => (
                "Checking the recovery conditions",
                "Проверяются условия восстановления",
            ),
            "AUTO_RECOVERY_RUNNING" => (
                "Restoring the selected file",
                "Восстанавливается выбранный файл",
            ),
            "AUTO_RECOVERY_COMPLETED" => {
                ("File restored and verified", "Файл восстановлен и проверен")
            }
            "zero_fill" => (
                "Copy after complete zero fill",
                "Копия при полном обнулении",
            ),
            "severe_truncation" => ("Copy after severe truncation", "Копия при сильном усечении"),
            "structure_mismatch" => (
                "Copy after verified structural damage",
                "Копия при подтверждённом повреждении структуры",
            ),
            "AUTO_RECOVERY_COPY_READY" => (
                "Verified copy is ready. Review replacement",
                "Проверенная копия готова. Рассмотрите замену",
            ),
            "AUTO_RECOVERY_NO_DAMAGE" => (
                "The selected damage condition was not confirmed",
                "Условие повреждения не подтвердилось",
            ),
            "AUTO_RECOVERY_SOURCE_BUSY" => (
                "Another process holds the file. Review recovery after it is closed.",
                "Файл занят другим процессом. Рассмотрите восстановление после его закрытия.",
            ),
            "AUTO_RECOVERY_REFERENCE_UNSUITABLE" => (
                "The selected version is unsuitable for this condition",
                "Выбранная версия не подходит для этого условия",
            ),
            "RECOVERY_CONFLICT_CHANGED" => (
                "The destination changed. Review it before restoring.",
                "Назначение изменилось. Проверьте его перед восстановлением.",
            ),
            "RECOVERY_DATA_OR_PATH_MISSING" => (
                "The backup object or its path is unavailable",
                "Объект резервной копии или его путь недоступен",
            ),
            "RECOVERY_INTEGRITY_FAILED" => (
                "The backup object failed verification",
                "Объект резервной копии не прошёл проверку",
            ),
            "AUTO_RECOVERY_INCOMPLETE" | "AUTO_RECOVERY_OBSERVATION_CHANGED" => (
                "Observation became incomplete or changed. Administrator review is required.",
                "Наблюдение неполно или изменилось. Требуется рассмотрение администратором.",
            ),
            "AUTO_RECOVERY_OBJECT_UNVERIFIED" => (
                "File identity could not be verified",
                "Не удалось подтвердить идентичность файла",
            ),
            "AUTO_RECOVERY_POLICY_CHANGED" => (
                "The recovery policy changed",
                "Политика восстановления изменилась",
            ),
            "AUTO_RECOVERY_WRONG_SCOPE" => (
                "The path falls outside the authorized recovery scope",
                "Путь не входит в разрешённую область восстановления",
            ),
            "AUTO_RECOVERY_BUSY" => (
                "Recovery is busy. Review this case manually.",
                "Восстановление занято. Рассмотрите этот случай вручную.",
            ),
            "RISK_VERIFIED_PREFIX_REGRESSION" => (
                "Previously valid file format changed",
                "Ранее корректный формат изменился",
            ),
            "RISK_VERIFIED_ZERO_FILL" => (
                "File contents became all zeroes compared with a verified backup",
                "Содержимое файла заменилось нулями по сравнению с проверенной копией",
            ),
            "RISK_LOSS_AND_TRUNCATION_SHARE" => (
                "Deletions and truncation affected a substantial share of the directory",
                "Удаления и усечение затронули значительную долю файлов папки",
            ),
            "RISK_MULTIPLE_TRUNCATIONS" => {
                ("Several files were truncated", "Несколько файлов усечены")
            }
            "RISK_UNREPLACED_PATH_LOSS" => (
                "Files disappeared without quick replacement",
                "Файлы исчезли без быстрой замены",
            ),
            "RISK_DELETIONS_WITH_RESIZING" => (
                "Deletions and file size changes occurred together",
                "Удаления совпали с изменениями размера",
            ),
            "RISK_INCIDENT_UPDATED" => ("Incident updated", "Инцидент обновлён"),
            "INCIDENT_DETECTED" => (
                "Suspicious activity detected",
                "Обнаружена подозрительная активность",
            ),
            "INCIDENT_PREVIOUS_POINT_PROTECTED" => {
                ("Previous snapshot retained", "Предыдущая копия защищена")
            }
            "INCIDENT_RECOVERY_APPROVED" => ("Recovery approved", "Восстановление одобрено"),
            "INCIDENT_RECOVERY_REFUSED" => ("Recovery refused", "Восстановление отклонено"),
            "SERVICE_RUNNING" => ("Service started", "Служба запущена"),
            "SERVICE_STOPPED" => ("Service stopped", "Служба остановлена"),
            "DIRECTORY_ADDED" => ("Directory added", "Каталог добавлен"),
            "DIRECTORY_REMOVED" => (
                "Directory removed from monitoring",
                "Каталог исключён из мониторинга",
            ),
            "BACKUP_JOB_FINISHED" => ("Backup finished", "Резервирование завершено"),
            "RECOVERY_JOB_FINISHED" => ("Recovery finished", "Восстановление завершено"),
            "KERNEL_AUDIT_UNAVAILABLE" => ("Kernel adapter unavailable", "Адаптер ядра недоступен"),
            "KERNEL_AUDIT_SAMPLE_GAP" => (
                "Kernel sample lost records",
                "В выборке ядра потеряны записи",
            ),
            "RISK_INTENSITY" => ("Activity intensity", "Интенсивность активности"),
            "RISK_AFFECTED_SHARE" => ("Share of files affected", "Доля затронутых файлов"),
            "RISK_OPERATION_IMPACT" => ("Operation impact", "Влияние операций"),
            "RISK_CONTENT_STRUCTURE" => ("File structure", "Структура файлов"),
            "RISK_PROCESS_CONTEXT" => ("Process context", "Контекст процесса"),
            "RISK_SUSTAINED" => ("Duration", "Продолжительность"),
            "RISK_MULTI_ROOT" => ("Activity across roots", "Активность в нескольких каталогах"),
            _ => ("Service event", "Событие службы"),
        };
        self.t(en, ru)
    }
}

pub fn size(bytes: Option<u64>) -> String {
    let Some(bytes) = bytes else {
        return "—".into();
    };
    for (unit, value) in [("GiB", 1 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)] {
        if bytes >= value {
            return format!("{:.1} {unit}", bytes as f64 / value as f64);
        }
    }
    format!("{bytes} B")
}
