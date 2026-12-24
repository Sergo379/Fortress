# Этап 9.6. Стабилизация Windows

Исходный коммит `c37141ff00d32502bc16cffa5c4f6bad2e5b5c18`. Сборка Windows x64 v0.9.0 работает на Win32 ReadDirectoryChangesExW и дисковой сверке. Серия испытаний на SERJ использует изолированные данные, отдельные каналы IPC и SFTP на loopback. FORTRESS-WIN, драйвер, WDK и загрузочные параметры не использовались. [Матрица приёмки](windows-final-acceptance.md)

Этот отчёт сохраняет результаты первого пакета, включая обнаруженные ограничения LocalService. Проверка исправления и SHA-256 нового установщика приведены в отдельном протоколе. [Корректировка доступа Windows](stage-9.6-access.md)

## Изменения

- Добавлены упаковка Inno Setup и сценарий приёмки SCM. Исполняемые файлы отбираются по записи Cargo. Установочный и исходный манифесты фиксируют версии и SHA-256. [Сборка](../../scripts/build-windows-installer.ps1) · [Решение](../decisions/0015-windows-installer.md)
- В видимом приложении на русском была обрезана подпись входа администратора. Подпись сокращена. При отсутствии действующей автоматической политики GUI теперь показывает её состояние отдельно от фактической недоступности функции. В Windows при отказе управляющего канала интерфейс подсказывает открыть GUI с административным токеном, а при отказе восстановления предлагает проверить доступ к выбранной папке. [Строки](../../crates/gui/src/preferences.rs) · [Возможности службы](../../crates/gui/src/app.rs)
- В разделе «Настройки» добавлено окно «О программе» с виджетом Slint и версией Fortress. [Условие атрибуции Slint](https://github.com/slint-ui/slint/blob/master/LICENSES/LicenseRef-Slint-Royalty-free-2.0.md)

## Целевой прогон Windows

Проверка Win32 без драйвера, восстановление одной позиции и дерева, штатный перезапуск консольной службы, три сценария допуска авто-восстановления, контроль плана и перезапуск передачи SFTP завершились успешно на замороженных бинарниках исходного коммита. Изменения этапа в Rust сосредоточены в GUI. Полные хеши зафиксированы до прогона. [Первичный манифест](../../.fortress-test/stage96/Windows-Native-Acceptance-01/manifest.json) · [Наблюдатель и восстановление](../../.fortress-test/stage96/Windows-Native-Acceptance-01/profile-diploma_windows_driverless.log)

Win32 и три сценария автоматического восстановления дополнительно прошли с точным `fortress-service.exe` из пакета, поскольку его SHA-256 отличается от исходного экземпляра. В тестах с `Fixture::start` используется путь Cargo, встроенный в тестовый бинарник. Манифест начального прогона сохранил копию соответствующего артефакта. Сценарии, выбирающие бинарник из `FORTRESS_TEST_SERVICE_BINARY`, проверены с неизменяемым кандидатом отдельно. [Манифест пакетного прогона](../../.fortress-test/stage96/Windows-Package-Acceptance-01/manifest.json) · [Win32](../../.fortress-test/stage96/Windows-Package-Acceptance-01/profile-diploma_windows_driverless.log) · [Удаление](../../.fortress-test/stage96/Windows-Package-Acceptance-01/stage95_native_missing_file_policy_is_one_shot.log) · [Повреждение](../../.fortress-test/stage96/Windows-Package-Acceptance-01/stage95_native_damaged_copy_preserves_the_original.log) · [Отказы](../../.fortress-test/stage96/Windows-Package-Acceptance-01/stage95_native_refusals_keep_current_data.log)

Сценарий принудительного переполнения `stage92_native_rescan` завершился тайм-аутом. Диск и индекс сошлись к двум файлам, Windows доставила 57 935 событий без зарегистрированных потерь. В этом прогоне предусловие испытания сверки после потери не возникло. Исторический нативный Release-прогон зафиксировал `native_gaps=1`, `rescans=1` и прошёл сверку двух итоговых записей с восстановлением по SHA-256. Два вызова с неполными именами тестов этапа 9.6 выполнили ноль тестов и исключены из результатов. [Тайм-аут 9.6](../../.fortress-test/stage96/Windows-Native-Acceptance-01/profile-stage92_native_rescan.stderr.log) · [Нативный Release 9.3](../../.fortress-test/stage93/rescan-release-final.log)

Целевой тест Risk Engine дошёл до 38 переполнений аналитической очереди, зафиксировал неполноту анализа и отсутствие допуска рассмотрения. Другой тест подтвердил сохранение ограничений политики после перезапуска. Первый вызов теста полноты остановился на проверке пути стенда. Успешный запуск использовал отдельный подкаталог требуемого `.fortress-test/stage912`. [Нативный журнал Risk Engine](../../.fortress-test/stage96/Windows-Risk-Acceptance-01/profile-risk_windows-stage912_content_completeness_native.log) · [Перезапуск](../../.fortress-test/stage96/Windows-Risk-Acceptance-01/profile-risk_windows-stage912_policy_review_survives_service_restart.log)

| Проверка | Проверенные данные |
| --- | --- |
| Ручное восстановление файла, выборки и дерева | 9 совпадений SHA-256, 2 корня, 2 версии контрольного файла. [Win32](../../.fortress-test/stage96/Windows-Native-Acceptance-01/profile-diploma_windows_driverless.log) |
| Восстановление удалённого файла | `c359f9fc35d8e56c33d767a698e13074616e47b8ff24b6bf681b3b96276688b3`. [Журнал](../../.fortress-test/stage96/Windows-Native-Acceptance-01/stage95_native_missing_file_policy_is_one_shot.log) |
| Восстановленные копии после обнуления, порчи структуры и усечения | Для каждой копии `ad7c543bb52a2a02acffa64c25e2d49f23fd5ba88d42448b53dae7f32aa52409`. Исходник сохранился. Отдельно проверена подтверждённая замена с сохранением текущих байтов. [Журнал](../../.fortress-test/stage96/Windows-Native-Acceptance-01/stage95_native_damaged_copy_preserves_the_original.log) |
| Планировщик и восстановление запланированной копии | 64 синтетических файла, период 5 с, новая точка `scheduled`. SHA-256 изменённого файла `40e7020b74f0ab4ce844f19c722d15ceaf879982fe493589b3e6691db6deca57`. [Журнал](../../.fortress-test/stage96/Windows-Scheduled-Backup-03/schedule.log) |
| Независимое восстановление из SFTP | `f39840e43eb391db75a144d55ed36006982fd66344893bd2f76842a7aa9e2186`. Проверены передача первой точки, дозагрузка изменённого объекта, заполнение и обрыв соединения. [Восстановление](../../.fortress-test/stage96/Windows-SFTP-Acceptance-01/remote_sftp_incremental_then_independent_recovery.log) · [Повтор](../../.fortress-test/stage96/Windows-SFTP-Acceptance-01/remote_queue_persists_and_retries_after_disk_full_and_disconnect.log) |
| Восстановление через контроллер GUI | `9d9cc2b4ab46645d156397d5e7d973055d4dd8a5dfff2f37737e87ff303a7e42`. Политики и уведомление проверены на RU/EN. [Журнал](../../.fortress-test/stage96/Windows-GUI-Control-01/gui-test-exact.log) |

## Пакет Windows

Окончательный `Fortress-0.9.0-windows-x64-setup.exe` собран из `92635f20b94cc5ca9a4c633aacdba74cad9db310` в PowerShell 7 с Inno Setup 7.1.1 и VC Runtime 14.53.36930.0. Размер — 10 137 375 байт. SHA-256 `E9E30C7FE17E801CB0E32DC1458529F88F330F6B0449CF051B030A7C7F9B505B`. Итоговый EXE не имеет доверенной подписи. SHA-256 CLI и службы совпадают с ранее испытанными бинарниками. GUI совпадает с бинарником нативного повторного прогона DPI. [Установщик](../../.fortress-test/stage96/Windows-Installer-Build-04/Fortress-0.9.0-windows-x64-setup.exe) · [Манифест](../../.fortress-test/stage96/Windows-Installer-Build-04/manifest.json) · [SHA-256](../../.fortress-test/stage96/Windows-Installer-Build-04/installer.sha256.json)

Манифест приёмки закрепляет SHA-256 обоих EXE установщика и всех файлов состава. Итоговая сборка Cargo подтвердила совпадение трёх Release EXE с составом пакета. У EXE подтверждён импорт `VCRUNTIME140.dll`. DLL доставляется в комплекте. Windows PowerShell 5.1 разобрал синтаксис 23 сценариев репозитория и двух локальных сценариев запуска. Сборка пакета выполнена в PowerShell 7. [Манифест приёмки](../../.fortress-test/stage96/scm-final.json) · [Сверка итогового Release](../../.fortress-test/stage96/release-payload-verification.json) · [Импорты службы](../../.fortress-test/stage96/Windows-Installer-Build-06/fortress-service.imports.txt)

## Установленная служба

Перед первым прогоном на SERJ подтверждено отсутствие службы, каталогов и ярлыков Fortress. Первый запрос UAC был отменён. Последующие повышенные запуски состоялись. [Первый запрос UAC](../../.fortress-test/stage96/scm-uac-attempt.json)

При подтверждённом UAC установщик сначала остановился до регистрации службы. Проверка ACL учитывает владельца, защиту DACL и двоичный состав записей независимо от их порядка. После этого ACL на диске совпадали с ожидаемыми. Windows PowerShell 5.1 всё ещё возвращал 1 после допустимого поиска ещё отсутствующего каталога пакета. Явный `exit 0` выполняется после успешной проверки, искусственная ошибка проверки по-прежнему завершает процесс с 1. Возобновление подготовки разрешено для пустых каталогов. [Первый запуск](../../.fortress-test/stage96/Windows-SCM-Test-07/install.log) · [ACL](../../.fortress-test/stage96/Windows-Elevation-Check-05/transcript.txt) · [Воспроизведение](../../.fortress-test/stage96/setup-probe-exit.json)

После регистрации источника оснастка ждёт завершённую первичную точку до 15 секунд. Затем она повторяет изменение политики до 10 секунд при `BACKUP_BUSY`. Остальные ошибки останавливают проверку. Это устранило конфликт теста с первоначальным резервированием. [Исходный сбой](../../.fortress-test/stage96/Windows-SCM-Test-03/vault-seed.stderr.log) · [Успешное создание точки](../../.fortress-test/stage96/Windows-SCM-Test-04/vault-seed.log) · [Оснастка](../../crates/service/tests/lifecycle/profile.rs)

Сценарий запускает GUI по ярлыку, проверяет автоматический режим службы и оба пути ярлыков, инициирует контролируемый сбой процесса и сверяет файлы обоих пакетов. Для обновления использованы разные идентификаторы пакета и одинаковые продуктовые Release-бинарники. Windows SCM переключил `ImagePath`, а проверка прежней точки в установленной службе прошла. Пароль синтетического администратора подаётся только по stdin. [Сценарий](../../scripts/check-windows-installation.ps1) · [Обновление](../../.fortress-test/stage96/Windows-SCM-Test-04/upgrade.log) · [Перезапуск SCM](../../.fortress-test/stage96/Windows-SCM-Test-04/crash-restart-ms)

Даже за пределами `ProgramData` план ручного восстановления от интерактивного администратора получил `RECOVERY_ACCESS_DENIED`. Служба сопоставляет контекст входа Windows клиента с `LocalService` до допуска планирования, включая запрос из повышенного процесса. Это ограничение установленного режима. Для нативной проверки записи из сохранённой точки сценарий использует существующее однократное восстановление одного синтетического файла с явной авторизацией. [Первый отказ](../../.fortress-test/stage96/Windows-SCM-Test-04/vault-upgrade.stderr.log) · [Отказ вне ProgramData](../../.fortress-test/stage96/Windows-SCM-Test-01/vault-upgrade.stderr.log) · [Проверка клиента](../../crates/platform-windows/src/pipe.rs) · [Допуск восстановления](../../crates/service/src/backup/recovery.rs)

Inno Setup убирает собственные файлы в конце удаления. При немедленном старте следующего прогона предохранитель оснастки обнаружил ещё непустой `Program Files\Fortress`; последующая проверка подтвердила завершение очистки. Сценарий ожидает исчезновения программных файлов до 15 секунд перед переустановкой. Синтетические состояния прерванных прогонов сохранены в отдельных каталогах, со сверкой SHA-256 до и после удаления. [Защитный отказ](../../.fortress-test/stage96/Windows-Elevation-Check-07/error.txt) · [Удаление](../../.fortress-test/stage96/Windows-SCM-Test-01/uninstall-before-vault-retry.log) · [Архив состояния](../../.fortress-test/stage96/Windows-SCM-Test-01/preserved-state.txt)

Два прогона сразу после переустановки получили отказ `AUTO_RECOVERY_INCOMPLETE`. Второй записал полную диагностику. Перед удалением оценка была полной, очередь наблюдения не теряла событий. После удаления незавершённый анализ предыдущего изменения этого файла получил `CONTENT_EVENT_SUPERSEDED`. Тест теперь ждёт подтверждения полноты наблюдения и истечения окна активных наблюдений после установки политики. [Первый безопасный отказ](../../.fortress-test/stage96/Windows-SCM-Test-06/vault-reinstall.log) · [Диагностика второго отказа](../../.fortress-test/stage96/Windows-SCM-Test-05/vault-reinstall.log)

### Итоговый прогон на SERJ, 23 декабря 2026

| Проверка | Фактический результат |
| --- | --- |
| Установка и обновление | SCM запустил службу под LocalService, IPC подключился. При обновлении SCM перешёл на другой пакет. SHA-256 пяти установленных файлов совпали с манифестом после установки, обновления и переустановки. [Установка](../../.fortress-test/stage96/Windows-SCM-Test-02/installed.json) · [Обновление](../../.fortress-test/stage96/Windows-SCM-Test-02/upgraded.json) · [Переустановка](../../.fortress-test/stage96/Windows-SCM-Test-02/reopened.json) |
| Сбой SCM и настройки запуска | После остановки процесса средствами теста SCM поднял новый PID за 6 310 мс. Подтверждены автоматический режим, путь общего ярлыка автозагрузки, запуск GUI из меню «Пуск» и работа службы после закрытия окна. Фактический старт при загрузке ОС и входе требует отдельно согласованной перезагрузки. [Сбой](../../.fortress-test/stage96/Windows-SCM-Test-02/crash-restart-ms) · [Настройки SCM](../../.fortress-test/stage96/Windows-SCM-Test-02/scm-recovery.txt) · [GUI](../../.fortress-test/stage96/Windows-SCM-Test-02/installed-gui.json) |
| Удаление и сохранность | При промежуточном и финальном удалении совпали SHA-256 12 файлов состояния, включая БД, объекты и ключ. Настройки синтетического экземпляра GUI сохранились. Финальное удаление убрало службу, процессы, ярлыки и программные файлы. Синтетическое состояние сохранено в `C:\ProgramData\Fortress\state`. [До удаления](../../.fortress-test/stage96/Windows-SCM-Test-02/uninstall-before.sha256) · [После удаления](../../.fortress-test/stage96/Windows-SCM-Test-02/uninstall-after.sha256) · [Финальное удаление](../../.fortress-test/stage96/Windows-SCM-Test-02/final-uninstall.log) |
| Восстановление после переустановки | Прежняя точка `01a2a40a-6c5f-7363-8a02-08598cd00743` прошла проверку. Однократная политика вернула удалённый `sample.txt`, SHA-256 `0ac366f8d3e18b2ab328631cd07c899c1604d959a7df6e5015304964bfece187`. Соседний файл сохранился. После проверки возвращён режим наблюдения. [Создание точки](../../.fortress-test/stage96/Windows-SCM-Test-02/vault-seed.log) · [Восстановление](../../.fortress-test/stage96/Windows-SCM-Test-02/vault-reinstall.log) |
| Доступ оператора | Повышенный тестовый клиент сверил байты, интерактивный ручной план получил `RECOVERY_ACCESS_DENIED`. Дополнительное чтение восстановленного файла обычным токеном Windows вне песочницы получило отказ, при этом соседний файл был доступен. Публикация использует временный файл с защищённой DACL. Проверка сохранения пользовательских прав в установленном режиме остаётся открытой. [Ручной план](../../.fortress-test/stage96/Windows-SCM-Test-02/vault-reinstall.log) · [Проверка чтения](../../.fortress-test/stage96/Windows-SCM-Test-02/standard-user-read-native.json) · [Адаптер Windows](../../crates/platform-windows/src/recovery.rs) |

Пакет проверен на установку, обслуживание и восстановление байтов по однократной политике. Полную эксплуатационную приёмку с ручным восстановлением и обычным доступом к восстановленному файлу блокируют обнаруженные ограничения. [Манифест прогона](../../.fortress-test/stage96/Windows-SCM-Test-02/manifest.json) · [Сводка](../../.fortress-test/stage96/Windows-SCM-Test-02/acceptance-summary.json)

## Нативное масштабирование

При 175% первоначальная сборка могла оставить правую и нижнюю границы уже открытого окна за экраном. После события смены DPI окно теперь повторно сверяет границы и укладывается в дисплей. На исправленном Release GUI проверены обзор и настройки, компактная навигация, переключение RU/EN и модальное окно при системных 100%, 125%, 150% и 175%. Встроенный дисплей SERJ при 1920×1080 предлагает эти четыре значения. 200% в штатном селекторе отсутствует. Установлен исходный масштаб 125%. [Первичный проход](../../.fortress-test/stage96/Windows-DPI-Native-01/observations.json) · [Повтор после исправления](../../.fortress-test/stage96/Windows-DPI-Final-01/observations.json)

## Ресурсы

Windows x64 25H2, сборка ОС 26200.8875, испытания на SERJ. Рабочий набор измерен в МиБ. CPU в таблице выражен накопленным процессным временем за указанный интервал. Проверка расписания использовала 64 файла по 16 КиБ до изменения одного из них.

| Фаза | Рабочий набор | Длительность и CPU |
| --- | ---: | --- |
| Служба Release в простое, GUI подключён, корней нет | 12,44 МиБ | 12,02 с, 0 измеримых мс CPU |
| GUI Release в простое | 29,39 МиБ | 12,02 с, 15,63 мс CPU. До появления окна 714 мс в отдельном прогоне |
| Плановое копирование | 14,34 МиБ | 53 мс по отметкам задания. В окне наблюдения 3,65 с с ожиданием — 62,50 мс CPU |
| Ручное восстановление одного файла | 14,66 МиБ | 61 мс по внешнему таймеру IPC, 15,63 мс CPU |

[Простой](../../.fortress-test/stage96/Windows-Resource-Profile-01/resources.json) · [Запуск GUI](../../.fortress-test/stage96/Windows-Candidate-GUI-01/window-ms) · [Копирование и восстановление](../../.fortress-test/stage96/Windows-Scheduled-Backup-03/schedule.log)

За 1 800,82 с выполнено 30 циклов изменения, резервирования и восстановления с побайтовой проверкой и финальной проверкой хранилища. Рабочий набор 7,80–14,69 МиБ, приватная память 5,16–6,15 МиБ, 11–14 потоков, 165–169 дескрипторов. Глубина очереди на точках замера равна 0, максимум за прогон 2. Потери равны 0. Стабилизация подтверждена для этого сценария. Данные получены с исходной Release-службой, вариант которой закреплён отдельным манифестом. [Журнал](../../.fortress-test/stage96/Windows-Stability-01/soak.log) · [Сводка](../../.fortress-test/stage96/Windows-Stability-01/summary.json) · [Манифест](../../.fortress-test/stage96/Windows-Stability-01/manifest.json)

## Регрессия

Проверены форматирование, workspace check, Clippy всех целей с `-D warnings`, Debug и Release. Штатный workspace-прогон даёт 119 пройденных, 0 упавших и 46 ignored. Отдельно запущены 16 тестов из числа ignored, включая один сценарий оснастки SCM в трёх фазах. Из них 15 прошли, 1 не достиг предусловия нативной потери событий. Оставшиеся 30 пропусков сгруппированы ниже. [Форматирование](../../.fortress-test/stage96/verified-fmt.log) · [Check](../../.fortress-test/stage96/verified-check.log) · [Тесты](../../.fortress-test/stage96/verified-test.log) · [Clippy](../../.fortress-test/stage96/verified-clippy.log) · [Debug](../../.fortress-test/stage96/verified-debug.log) · [Release](../../.fortress-test/stage96/verified-release.log)

| Пропущено | Причина |
| ---: | --- |
| 12 | 4 исторических раздела Windows Risk Engine и 8 тестов старых корпусов и каталога инцидентов. Модель не изменялась. Испытаны отдельно полнота и граница актуальной политики. |
| 3 | Экспериментальный Minifilter и испытания на выделенной VM. Драйвер и VM исключены приёмкой. |
| 7 | Крупные профили, прерывание большой записи, массовый SFTP, GUI-план на 5 000 файлов. Приёмка ограничена умеренной нагрузкой и пройденным 30-минутным сценарием. |
| 8 | Парные исторические профили, предыдущий бинарник, архивные и компиляторные сценарии, повтор под нагрузкой и профиль экспорта ключей. Использованы текущий профиль, сценарий перезапуска незавершённого анализа и доказательства прошлых этапов. |

## Безопасность

- Локальный управляющий канал проверяет системный контекст, а административные операции дополнительно проверяют действующую сессию Fortress. Проверка пути восстановления учитывает служебный контекст и токен оператора. [IPC и полномочия](../administrative-auth.md)
- Приватное состояние и хранилище используют отдельные ACL. DPAPI-материалы остаются с состоянием. Проверка хранилища и публикация восстановления используют существующие проверки целостности. [Ключи](../key-recovery.md) · [Хранилище](../storage.md)
- Политика автоматического действия привязана к выбранному файлу, ревизии, сеансу, проверенной точке и подтверждённой версии. Публикация копии повреждённого файла оставляет исходник на месте. Гарантия именованных потоков и внешних жёстких ссылок ограничена. [Границы](stage-9.5.1.md)
- SFTP проверяет заранее закреплённый отпечаток и содержит независимый путь получения опубликованной точки. [SFTP](../remote-storage.md) · [Восстановление](../remote-recovery.md)
- RustSec `068bac9e95e91bee1954a626d600301380d8cbe2`. Аудит не сообщил уязвимостей, выдал семь предупреждений о сопровождении и три о снятых с автоматического выбора пакетах serde 1.0.229. Изменение MSRV в выпуске 1.0.230 объясняет область замечания. Пакеты остались закреплены Cargo.lock. [Журнал RustSec](../../.fortress-test/stage96/audit.log) · [Serde](https://github.com/serde-rs/serde/issues/3088)

## Переход к Debian 13

1. Проверить связку ядра, Linux-адаптера, полного runtime и GUI на нативном Debian. Зафиксировать дистрибутив, glibc, окно Wayland/X11 и системные библиотеки.
2. Испытать unit systemd под отдельным UID, разрешения Unix Domain Socket, SIGTERM, перезапуск, первый старт после загрузки и сохранение состояния.
3. Проверить inotify и потерю событий на локальной ФС. Сопоставить возможности Linux с Win32 для версий файла. Явно сохранять режим ручного решения там, где нет нужной телеметрии.
4. Проверить перенос копий и ключа между Windows и Debian через переносимый контейнер. DPAPI зависит от Windows, идентификаторы объектов и ACL нуждаются в нативной проверке. Данные SFTP проверять независимым восстановлением на Debian.
5. Проверить RU/EN, CLI, восстановление SHA-256 и обновление пакета с сохранением vault. Зафиксировать сравнительные ресурсы.

До отдельного разрешения выполнены только доступные кросс-проверки. [Linux check](../../.fortress-test/stage96/linux-check.log) · [Linux Clippy](../../.fortress-test/stage96/linux-clippy.log)

## Изменённые файлы

- Пакет Windows. `installers/windows/fortress.iss`, `installers/windows/README.md`, `scripts/build-windows-installer.ps1`, `scripts/check-windows-installation.ps1`.
- GUI. `crates/gui/src/app.rs`, `crates/gui/src/main.rs`, `crates/gui/src/preferences.rs`, `crates/gui/ui/window.slint`.
- Нативные сценарии расписания и установленной службы. `crates/service/tests/lifecycle/profile.rs`.
- Документация. `README.md`, `CHANGELOG.md`, `docs/distribution.md`, `docs/progress.md`, `docs/roadmap.md`, `docs/technical-debt.md`, `docs/user-guide.md`, `docs/decisions/0015-windows-installer.md`, `docs/test-results/stage-9.6.md`, `docs/test-results/windows-final-acceptance.md`.
