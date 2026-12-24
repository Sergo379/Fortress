# Аудит Git и GitHub · этап 9.6.1

В базовой истории 57 уникальных коммитов. Проверены заголовки всех 57. Ни один не использовал формат Conventional Commits. Ниже приведены предложения для всех сообщений. Переписывание меняет хеш каждого переименованного коммита и его потомков, нарушает соответствие сохранённым SHA манифестов и отчётов и требует отдельного согласования. Рекомендовано сохранить историю, а формат применять к новым коммитам.

Локально проверены `main`, отсутствие тегов и служебные refs снимков рабочего дерева. Создан полный Git bundle, затем восстановлено зеркало и подтверждено побайтовое совпадение списка трёх refs и их хешей. `git fsck --full --no-reflogs` завершился с кодом 0, восстановлено 57 коммитов. Закрытые первичные файлы находятся в `.fortress-test/stage961`. SHA-256 bundle — `6945D67D43B683724B800A2B6FC2A8B91D1ED00890C058EE99DB32E82E346CCD`.

GitHub REST подтвердил публичный репозиторий `Sergo379/Fortress` с именем ветки по умолчанию `main`, без опубликованных веток, файлов, тегов, релизов, workflows, issues, pull requests, milestones, topics или артефактов Actions. Найдены десять меток. Первичный отчёт сохранён в `.fortress-test/stage961-github.json`. Удалённых изменений в рамках аудита не сделано.

Перед первой публикацией требуется отдельная проверка полного дерева публикуемой истории на локальные и чувствительные данные. Для согласования предлагается одна операция оформления GitHub с описанием и темами проекта; первый push и релиз нужно привязать к проверенному дереву и проверенному комплекту. Видимость репозитория и существующие хеши сохраняются.

Если будет согласована смена исторических сообщений, работу следует выполнить в отдельном зеркале из проверенного bundle. Для каждого нового коммита нужно сравнить дерево, порядок родителей, автора, даты и атрибуции с оригиналом, составить таблицу старых и новых SHA и проверить сборку и ссылки отчётов. Старый набор ссылок и подписей сохраняется в архиве. Переключение рабочей ветки и публикация требуют самостоятельного согласования.

При повторном аудите проверены заголовки и тела исторических коммитов, ветки, теги, отслеживаемые пути и организационные каталоги локальных испытаний. Локальный инвентарь кандидатов хранится в `.fortress-test/stage961/legacy-organizational-names.csv`. Действующие абсолютные пути и первичные документы оставлены доступными. Для новых Windows-прогонов каталогами по стандарту пользуются установка, сборка, smoke, сравнительные измерения, проверка допустимой нагрузки и сценарии восстановления. Зависимые от состояния лабораторные имена и технические идентификаторы не участвуют в простой замене имён.

| Исторический коммит | Предлагаемый заголовок |
| --- | --- |
| `5eaa348` | `docs(windows): close Windows acceptance after native autostart verification` |
| `f181ad3` | `docs(project): record final ordinary-token recovery access checks` |
| `c3a3397` | `docs(windows): record installed Windows recovery access verification` |
| `9e55632` | `fix(project): check recovery ACLs on the anchored directory handle` |
| `0f71e82` | `feat(windows): authorize scoped Windows recovery and publish saved file access` |
| `0d8431a` | `docs(windows): record Windows installer and SCM recovery acceptance` |
| `92635f2` | `docs(windows): record native DPI and installer preparation diagnostics` |
| `96beec7` | `fix(windows): return success after safe installer directory preparation` |
| `c4c22a5` | `fix(project): keep the Fortress window reachable after a display scale change` |
| `45ec25a` | `docs(windows): document canonical Windows installer permission checks` |
| `1e9b386` | `test(project): compare installed directory permissions and test versioned upgrades` |
| `9f15e09` | `chore(windows): prepare installed Windows vault acceptance and preserve the evidence` |
| `2ddb7c4` | `docs(windows): record Windows stabilization evidence and verify scheduled backups` |
| `6ba03cf` | `fix(windows): verify packaged Microsoft runtime signatures on Windows` |
| `aeb82e1` | `fix(windows): preserve runtime file metadata in Windows PowerShell` |
| `cad192c` | `build(windows): package and stabilize the Fortress Windows build` |
| `c37141f` | `docs(windows): record Windows stage 9.5.1 acceptance and resource measurements` |
| `43ce2ad` | `feat(project): notify users when a verified recovery copy is ready` |
| `c4a8de6` | `feat(windows): publish verified recovery copies for damaged Windows files` |
| `9444d92` | `docs(windows): document Windows automatic recovery acceptance evidence` |
| `726871d` | `docs(project): clarify automatic recovery outcomes in the admin panel` |
| `1617fe7` | `feat(windows): restore explicitly protected missing files on Windows` |
| `b2d60f9` | `docs(risk): record Windows risk holdout and isolate evaluation builds` |
| `08250de` | `fix(risk): correct Windows risk evidence and freeze a paired holdout` |
| `1ec70b8` | `test(risk): validate Windows Risk Engine against controlled file workflows` |
| `24a64e7` | `test(windows): validate driverless Windows operation for the diploma release` |
| `d96a33a` | `test(minifilter): audit several Windows Minifilter roots in one window` |
| `1c3b4ca` | `test(windows): verify Windows audit attribution across 1,000 operations` |
| `e9e6356` | `test(project): finish native post-gap reconciliation verification` |
| `3f7cc40` | `docs(minifilter): record the pending recovery of the Windows lab` |
| `9ea7ec1` | `feat(minifilter): request Windows reconciliation after Minifilter telemetry gaps` |
| `0fa1fac` | `test(minifilter): verify Windows IPC identity and Minifilter port behavior` |
| `12dacb5` | `docs(windows): record Windows driver verification and SCM diagnostics` |
| `910c574` | `docs(windows): record verified Windows restoration and native telemetry` |
| `b35d28d` | `docs(minifilter): record guest recovery and add an independent File ID probe` |
| `7d4dc8d` | `docs(minifilter): record the pending Windows lab recovery` |
| `903792c` | `test(minifilter): validate native Minifilter port admission on Windows` |
| `02daa7b` | `test(minifilter): verify guest test signing and the first Minifilter load` |
| `f5e602a` | `feat(minifilter): separate guest certificate trust from lab signing` |
| `0dd52a8` | `feat(minifilter): guard Windows lab boot changes with recovery checks` |
| `056c50c` | `chore(minifilter): prepare guest-only FortressAudit test signing` |
| `c9c8124` | `fix(minifilter): fix optional VM ID validation for stage 9.3 inventory` |
| `af27772` | `feat(minifilter): build stage 9.3 Minifilter with a pinned local WDK` |
| `6c0c54c` | `feat(windows): checkpoint stage 9.3 Windows minifilter telemetry` |
| `4e2f252` | `feat(storage): scale Fortress storage and recovery planning` |
| `ea7cd19` | `feat(risk): make Fortress risk analysis retry safely under load` |
| `986a85b` | `feat(risk): checkpoint stage 9.1 Risk Engine improvements` |
| `86e4ada` | `fix(project): harden and validate Fortress v0.9.0` |
| `9cce768` | `feat(sftp): implement Fortress v0.8.0 administration and SFTP` |
| `e2e8be5` | `feat(project): build Fortress v0.7.0 desktop interface` |
| `55db06e` | `feat(project): implement Fortress v0.6.1 sequential detection and kernel audit` |
| `ed7c3d3` | `feat(project): implement Fortress v0.6.0 audited protection and admin sessions` |
| `89aa795` | `feat(project): implement Fortress v0.5.0 threat detection and incident policies` |
| `2b8b1b2` | `feat(project): implement Fortress v0.4.0 data recovery and key portability` |
| `b2251c8` | `feat(storage): implement Fortress v0.3.0 local backup and vault` |
| `af05eb6` | `feat(project): implement Fortress v0.2.0 monitoring service and local IPC` |
| `400682f` | `chore(windows): prepare Fortress v0.1.0 workspace and Windows prototypes` |
