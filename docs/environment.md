# Окружение разработки Fortress

Версии для текущей разработки определены в [rust-toolchain.toml](../rust-toolchain.toml), [Cargo.toml](../Cargo.toml) и [Cargo.lock](../Cargo.lock). Инструменты сборки установщика описаны в [руководстве по распространению](distribution.md#windows-exe). Требования к изолированным испытаниям приведены в [руководстве по стендам](test-environments.md).

## Историческая проверка P01

Проверка P01 выполнена 5 декабря 2026 года в `C:\MyWorkP\Fortress` на Windows 11 25H2, сборка 26200.8875, x64. Процессор Intel Core i5-1235U, доступно 12 логических процессоров.

| Инструмент | Результат |
| --- | --- |
| Git | 2.55.0.windows.3. Локально инициализирована `main`, настроен заданный `origin`. `git ls-remote` завершилась успешно без ссылок |
| Rust и Cargo | 1.100.1, активный `stable-x86_64-pc-windows-msvc`, установленная цель `x86_64-pc-windows-msvc` |
| Проверка компилятора | `rustc --edition 2024` скомпилировал тестовый EXE, запуск вернул `FORTRESS_TOOLCHAIN_OK` |
| Форматирование и Clippy | rustfmt 1.11.0-stable, Clippy 0.1.100 |
| VS Code | 1.147.0 x64, расширения rust-analyzer 0.3.3138 и Slint 1.19.1 |
| Visual Studio и MSVC | Visual Studio 2026 Community и Build Tools (ветка 18). MSVC 14.52.37025, `cl.exe` 19.52.37029 x64 |
| Windows SDK | 10.0.22621.0, 10.0.26100.0, 10.0.28000.0 |
| CMake и Python | CMake 4.3.1-msvc1 из Visual Studio, Python 3.14.7 |
| WDK | Заголовок `km/fltkernel.h` отсутствует в проверенных SDK. На стенде драйверов требуется совместимый WDK |
| Linux | WSL перечислил только остановленный служебный дистрибутив `docker-desktop`. Проверки Linux требуют отдельного тестового окружения |

Rust и Cargo в этой сессии запущены после добавления существующего `%USERPROFILE%\.cargo\bin` в PATH процесса. Кэш Cargo размещён в локальной игнорируемой папке `.cargo-cache`. Системные инструменты использованы в установленных версиях.

Официальный релиз Rust 1.100.1 опубликован 27 ноября 2026 года. Cargo подтвердил получение Slint 1.19.1 из crates.io и разрешил остальные зависимости под Rust 1.100.1. Зафиксированные версии указаны в `Cargo.lock`. [Rust 1.100.1](https://blog.rust-lang.org/2026/11/27/Rust-1.100.1/) · [Slint 1.19.1](https://github.com/slint-ui/slint/releases/tag/v1.19.1) · [Cargo registry](https://crates.io/crates/slint/1.19.1)
