# Fortress

Fortress защищает файлы в выбранных каталогах. Проект дипломной работы предусматривает событийный мониторинг, инкрементальное резервное копирование, защищённые версии и восстановление после критических изменений.

## Fortress v0.9.0

Этап 9.6.1 добавляет фирменные ресурсы Windows, измеряемый прогресс заданий и редактирование названия защищаемого каталога. [Приёмка обновления](docs/test-results/stage-9.6.1.md) · [Именование](docs/naming-conventions.md)

Для Windows x64 предусмотрен офлайн-установщик с системной службой LocalService. Установленная служба проверяет права оператора и восстанавливает поддерживаемую DACL NTFS. [Установка Windows](docs/distribution.md#windows-exe) · [Руководство пользователя](docs/user-guide.md) · [Приёмка Windows](docs/test-results/windows-final-acceptance.md)

Windows поддерживает однократное автоматическое восстановление выбранного исчезнувшего файла и создание отдельной проверенной копии при явно заданном условии повреждения. Оригинал заменяется после подтверждения администратора. Наблюдение используется по умолчанию. [Проверки и демонстрация 9.5.1](docs/test-results/stage-9.5.1.md)

В этапе 9.3 код Minifilter получил ограниченные диагностические выборки и явные счётчики потерь. Штатный наблюдатель Windows продолжает обеспечивать Risk Engine. Выпуск экспериментального драйвера требует WDK, подписи и проверки в FORTRESS-WIN. [Статус приёмки](docs/test-results/stage-9.3.md)

Этап 9.2 переносит инвентаризацию, сверку наблюдателя и подготовку больших планов восстановления в дисковые рабочие таблицы SQLite. Для крупных точек CLI показывает состояние `planning`, а интерфейс обновляет план до готовности. [Результаты и ограничения](docs/test-results/stage-9.2.md)

В этапе 9.1.1 Risk Engine получил ограниченный повтор проверок и явную диагностику неполного анализа. Проба привязывается к версии, наблюдавшейся на NTFS. [Результаты и ограничения](docs/test-results/stage-9.1.1.md)

В подэтапе 9.1 уточнены сигналы Risk Engine и проверены 520 синтетических трасс. На итоговом разделе Recall 81,3%, FPR 25,0%. Подэтап остаётся открытым. [Отчёт 9.1](docs/test-results/stage-9.1.md)

Этап 9 усиливает обработку IPC и проверку путей, снижает стоимость просмотра каталога и исключает повторное чтение шифротекста при подготовке SFTP. Лимит одного корня повышен до 16 384 записей. Испытания включают крупные файлы, одновременные локальные и удалённые операции и независимую оценку Risk Engine. [Отчёт](docs/test-results/stage-9.md) · [Производительность](docs/test-results/performance.md) · [Аудит](docs/test-results/security-audit.md) · [Технический долг](docs/technical-debt.md)

## Fortress v0.8.0

Административная панель управляет политиками мониторинга, обнаружения и резервирования. Настройки можно проверить, сравнить, перенести через JSON и откатить по истории ревизий. Фоновая служба проверяет учётную запись и административную сессию через IPC v8. Интерфейс доступен на русском и английском.

Fortress передаёт зашифрованные копии на SFTP через независимую очередь. Ключ сервера проверяется до отправки пароля. Для восстановления на другой машине используются опубликованная точка и переносимый контейнер ключей. [Администрирование](docs/administration.md) · [Ресурсы](docs/resource-management.md) · [SFTP](docs/remote-storage.md) · [Удалённое восстановление](docs/remote-recovery.md) · [Испытания](docs/test-results/stage-8.md)

## Fortress v0.7.0

Fortress GUI объединяет обзор, директории, резервные копии, восстановление, инциденты, журнал и настройки. Доступны русский и английский языки, системная, светлая и тёмная темы, мастер первого запуска и вход администратора. [Руководство](docs/user-guide.md) · [Снимки интерфейса](docs/screenshots/README.md) · [Проверки этапа 7](docs/test-results/stage-7.md)

Запустите консольную службу из раздела Windows ниже. Во втором PowerShell укажите тот же адрес IPC.

~~~powershell
$env:FORTRESS_ENDPOINT = 'demo'
cargo run --locked -p fortress-gui
~~~

Служба, CLI и GUI используют IPC v7. Обновляйте их вместе.

## Аудит и защита

Штатная сборка по умолчанию работает в режиме наблюдения. Risk Engine различает исчезновение пути, быструю замену и потерю ранее проверенного формата. Слабое подозрение может зарегистрировать инцидент. Восстановление по подтверждённому плану доступно администратору, а активные автоматические политики Windows ограничены выбранными файлами. Опциональный ядерный аудит предназначен для отдельных стендов. [Подготовка стендов](docs/test-environments.md)

~~~powershell
fortress-cli capabilities
fortress-cli admin status
fortress-cli admin enroll
fortress-cli admin run directories add C:\Data\Documents --recursive
~~~

Для операций с административными полномочиями войдите в GUI или используйте `admin run` в CLI. [Авторизация](docs/administrative-auth.md) · [Возможности платформ](docs/platform-capabilities.md) · [Испытания этапа 6](docs/test-results/stage-6.md)

## Обнаружение угроз

Fortress оценивает файловые изменения в защищаемых каталогах и сохраняет причины оценки. Служба может удержать предшествующую точку от очистки и пометить более поздние точки для проверки. Выбор автоматического действия требует отдельной политики. Замена существующего оригинала проходит через подтверждённый план восстановления.

~~~powershell
fortress-cli risk status
fortress-cli risk explain DIRECTORY_ID
fortress-cli incidents list --active
fortress-cli incidents info INCIDENT_ID
fortress-cli incidents versions INCIDENT_ID
fortress-cli policies show global
~~~

Команды используют управляющий канал IPC. [Risk Engine](docs/risk-engine.md) · [Политики](docs/protection-policies.md) · [Инциденты](docs/incident-management.md) · [Сравнение моделей](docs/test-results/detection-evaluation-v2.md)

## Восстановление v0.4.0

CLI показывает состав точек и историю файлов. Запуск восстановления требует явного подтверждения запланированных действий. Для альтернативного расположения добавьте каталог через `directories add` и передайте его UUID в `--to-directory`. Пример восстановления одного файла:

~~~powershell
fortress-cli snapshots list --directory DIRECTORY_ID
fortress-cli snapshots browse SNAPSHOT_ID --parent 'documents'
fortress-cli restore plan --snapshot SNAPSHOT_ID --path 'documents/report.txt' --conflict rename
fortress-cli admin run restore start PLAN_ID
fortress-cli restore status PLAN_ID
~~~

Укажите `job.id` из результата плана. Перенос ключа доступен командами `storage keys export|import VAULT_PATH CONTAINER_PATH STATE_DIR` при остановленной службе. [Политики и примеры](docs/recovery.md) · [Копирование хранилища и импорт ключа](docs/key-recovery.md)

## Резервное копирование

Служба резервирует данные в локальное объектное хранилище с SQLite, AES-256-GCM, дедупликацией целых файлов и Zstandard. В консольном режиме включите `--owner-control` для доступа к командам резервирования. По умолчанию хранилище находится в каталоге `storage` внутри состояния службы. Другой локальный каталог можно задать через `--storage-dir`.

~~~powershell
fortress-cli backup create DIRECTORY_ID
fortress-cli backup jobs
fortress-cli snapshots list --directory DIRECTORY_ID
fortress-cli storage status
fortress-cli storage verify
fortress-cli storage prune --dry-run
~~~

Для изменения политики выполните `fortress-cli backup policy`, возьмите объект `policy` из ответа и сохраните его в отдельный JSON. Команда `fortress-cli admin run backup set-policy global --file policy.json` обновляет глобальные настройки. Вместо `global` можно передать UUID директории. Политика по умолчанию создаёт начальную точку и сочетает резервирование по событиям с интервалом 30 минут.

Операции чтения резервных метаданных также требуют управляющего канала IPC. [Хранилище](docs/storage.md) · [SQLite](docs/database.md) · [Криптография и работа с ключом](docs/cryptography.md)

## Мониторинг

Служба одновременно наблюдает до 16 каталогов, сохраняет настройки и восстанавливает наблюдение при возврате доступа. CLI получает состояние и диагностику через локальный IPC, а авторизованные клиенты добавляют, удаляют, приостанавливают и возобновляют наблюдение. GUI показывает состояние службы при открытии.

## Запуск и проверка на Windows

В одном окне PowerShell запустите консольную службу для теста.

~~~powershell
$test = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ("fortress-" + [guid]::NewGuid()))
$watch = New-Item -ItemType Directory -Path (Join-Path $test.FullName 'watch')
$watch.FullName
cargo run -p fortress-service -- run --state-dir (Join-Path $test.FullName 'state') --endpoint demo --owner-control
~~~

В другом окне укажите выведенный абсолютный путь к каталогу watch. CLI разрешает относительные пути до отправки запроса.

~~~powershell
cargo run -p fortress-cli -- --endpoint demo status
cargo run -p fortress-cli -- --endpoint demo admin enroll
cargo run -p fortress-cli -- --endpoint demo admin run directories add 'C:\path\to\fortress-test\watch' --recursive --exclude ignored
cargo run -p fortress-cli -- --endpoint demo directories list
cargo run -p fortress-cli -- --endpoint demo diagnostics
$env:FORTRESS_ENDPOINT = 'demo'
cargo run -p fortress-gui
~~~

Остановите консольную службу сочетанием Ctrl+C. Флаг **--owner-control** предназначен для управления от имени владельца тестового процесса в консольном режиме. Инструкции для Windows SCM и Linux systemd приведены в [плане распространения](docs/distribution.md).

~~~powershell
cargo fmt --all -- --check
cargo check --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --workspace --locked
cargo build --workspace --release --locked
pwsh -NoProfile -File scripts/benchmark-stage4-windows.ps1 -BinaryDirectory target/release
pwsh -NoProfile -File scripts/benchmark-stage5-windows.ps1 -BinaryDirectory target/release
~~~

Тесты и бенчмарк создают уникальные тестовые каталоги. Для межпроцессного теста Windows нужен обычный сеанс пользователя с доступом к Named Pipes. Rust и Cargo 1.100.1 с Edition 2024 остаются эталонной средой сборки.

## Документация

- [Спецификация](docs/specification.md), [архитектура](docs/architecture.md) и [безопасность](docs/security.md)
- [Окружение](docs/environment.md), [этап 1](docs/test-results/stage-1-windows.md) и [этап 2](docs/test-results/stage-2.md)
- [Испытания этапа 3](docs/test-results/stage-3.md) и [этапа 4](docs/test-results/stage-4.md)
- [Распространение](docs/distribution.md), [дорожная карта](docs/roadmap.md) и [журнал разработки](docs/progress.md)
