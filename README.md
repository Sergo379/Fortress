# Fortress

Fortress защищает файлы в выбранных каталогах. Проект дипломной работы предусматривает событийный мониторинг, инкрементальное резервное копирование, защищённые версии и восстановление после критических изменений.

## Восстановление v0.4.0

CLI показывает состав точек и историю файлов. Запуск восстановления требует явного подтверждения запланированных действий. Для альтернативного расположения добавьте каталог через `directories add` и передайте его UUID в `--to-directory`. Пример восстановления одного файла:

~~~powershell
fortress-cli snapshots list --directory DIRECTORY_ID
fortress-cli snapshots browse SNAPSHOT_ID --parent 'documents'
fortress-cli restore plan --snapshot SNAPSHOT_ID --path 'documents/report.txt' --conflict rename
fortress-cli restore start PLAN_ID
fortress-cli restore status PLAN_ID
~~~

Укажите `job.id` из результата плана. Перенос ключа доступен командами `storage keys export` и `storage keys import` при остановленной службе. [Политики и примеры](docs/recovery.md) · [Копирование хранилища и импорт ключа](docs/key-recovery.md)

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

Для изменения политики выполните `fortress-cli backup policy`, возьмите объект `policy` из ответа и сохраните его в отдельный JSON. Команда `fortress-cli backup set-policy global --file policy.json` обновляет глобальные настройки. Вместо `global` можно передать UUID директории. Политика по умолчанию создаёт начальную точку и сочетает резервирование по событиям с интервалом 30 минут.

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
cargo run -p fortress-cli -- --endpoint demo directories add 'C:\path\to\fortress-test\watch' --recursive --exclude ignored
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
~~~

Тесты и бенчмарк создают уникальные тестовые каталоги. Для межпроцессного теста Windows нужен обычный сеанс пользователя с доступом к Named Pipes. Rust и Cargo 1.100.1 с Edition 2024 остаются эталонной средой сборки.

## Документация

- [Спецификация](docs/specification.md), [архитектура](docs/architecture.md) и [безопасность](docs/security.md)
- [Окружение](docs/environment.md), [этап 1](docs/test-results/stage-1-windows.md) и [этап 2](docs/test-results/stage-2.md)
- [Испытания этапа 3](docs/test-results/stage-3.md) и [этапа 4](docs/test-results/stage-4.md)
- [Распространение](docs/distribution.md), [дорожная карта](docs/roadmap.md) и [журнал разработки](docs/progress.md)
