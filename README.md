# Fortress

Fortress защищает файлы в выбранных каталогах. Проект дипломной работы предусматривает событийный мониторинг, инкрементальное резервное копирование, защищённые версии и восстановление после критических изменений.

## v0.1.0

На первом этапе доступны переносимое ядро, прототип наблюдения за одним каталогом Windows, тестовое окно Slint и CLI с поддержкой версии. Команда `fortress-cli status` возвращает код `TRANSPORT_UNAVAILABLE` и завершает работу со статусом 1. GUI показывает тот же статус подключения. Служба пока запускается в консоли.

## Разработка

Рабочая версия Rust и Cargo — 1.100.1 (Edition 2024). Для Windows используется цель `x86_64-pc-windows-msvc`, MSVC Build Tools и Windows SDK.

```powershell
cargo fmt --all -- --check
cargo check --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --workspace --locked
cargo build --workspace --release --locked
```

```powershell
cargo run -p fortress-service -- --status
cargo run -p fortress-cli -- --version
cargo run -p fortress-gui
pwsh -NoProfile -File scripts/smoke-windows.ps1 -BinaryDirectory target/release
```

Windows smoke-тест копирует три EXE в отдельную папку, открывает окно Fortress, наблюдает события в новом каталоге и измеряет процессы. Локальные материалы теста хранятся в игнорируемой папке `.fortress-test`. Встроенный интеграционный тест Windows использует уникальный временный каталог и проверяет имена событий назначения и источника.

## Документация

- [Спецификация](docs/specification.md)
- [Архитектура](docs/architecture.md) и [безопасность](docs/security.md)
- [Окружение](docs/environment.md) и [результаты испытаний](docs/test-results/stage-1-windows.md)
- [План распространения](docs/distribution.md)
- [Дорожная карта](docs/roadmap.md) и [журнал разработки](docs/progress.md)
