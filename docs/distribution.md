# Установка и распространение

Приложение использует встроенную SQLite 3.54.1 и Zstandard. RustCrypto AES-GCM, BLAKE3 и Argon2id входят в бинарник службы. Поставляйте CLI и службу рядом для автономных операций с переносимым ключом. Обновляйте службу, CLI и GUI совместно до IPC v8. Windows-сборка включает libssh2 с системной криптографией WinCNG. Python используется только на испытательном стенде. Пакет ядра имеет отдельный маршрут проверки и подписи. [Ключи](key-recovery.md) · [Windows Minifilter](windows-minifilter.md) · [Linux](linux-protection.md)

## Windows EXE

В пользовательском сеансе запускается `fortress-gui.exe`. Для отдельной консольной службы укажите её адрес в `FORTRESS_ENDPOINT`. Настройки интерфейса хранятся в каталоге `Fortress UI` профиля пользователя. [Руководство](user-guide.md)

У всех трёх release-бинарников `dumpbin /dependents` обнаружил `VCRUNTIME140.dll` и системные DLL Windows, включая контракты Universal CRT. Служба дополнительно импортирует системную `Crypt32.dll` для DPAPI. У GUI используются системные компоненты окна и рендеринга, включая User32, GDI32, DirectWrite, DWM и COM. В прямых импортах отсутствуют отдельные DLL для SQLite, Zstandard, криптографических библиотек, Slint, Rust и Python. Полный перечень для поставки включает динамические загрузки и проверяется на чистой VM.

1. Установочный EXE должен содержать проверенные release-бинарники службы, GUI и CLI для целевой архитектуры, уведомления о лицензиях и будущую конфигурацию службы. Установить приложение в Program Files, данные службы разместить в ProgramData с отдельными ACL.
2. На этапе упаковки выбрать EXE-инструмент, поддерживающий обновление, транзакционный откат и удаление. Регистрировать службу через SCM только при установке, предусмотреть выделенную учётную запись, корректную остановку перед обновлением и сохранение резервных данных при удалении приложения.
3. Включить поддерживаемый Visual C++ v14 Redistributable соответствующей архитектуры в установщик либо подтвердить допустимый способ поставки runtime. Проверить динамическую загрузку, установку, обновление, удаление и запуск без сети и инструментов разработки на чистой VM. Подписать бинарники и установщик с отметкой времени. [Microsoft Learn](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist)

Для системной службы интеграция включает `StartServiceCtrlDispatcherW`, регистрацию обработчика контроля и переходы `START_PENDING`, `RUNNING`, `STOP_PENDING`, `STOPPED`. GUI выполняется в пользовательском сеансе, служба ожидает остановку и отменяет I/O. Пробная регистрация Fortress в SCM перенесена на стенд с разрешёнными системными изменениями. [Входная точка службы](https://learn.microsoft.com/en-us/windows/desktop/Services/service-entry-point)

В v0.2.0 скрипт копирует проверенный EXE в Program Files, задаёт учётную запись LocalService, ограничивает ACL данных, регистрирует запуск Auto и настраивает два перезапуска при сбое. Для проверки в повышенном PowerShell на выделенной Windows VM:

~~~powershell
cargo build --release --locked -p fortress-service -p fortress-cli
pwsh -NoProfile -File scripts/fortress-service-windows.ps1 -Action Install -BinaryPath target/release/fortress-service.exe
pwsh -NoProfile -File scripts/fortress-service-windows.ps1 -Action Start
target/release/fortress-cli.exe status
pwsh -NoProfile -File scripts/fortress-service-windows.ps1 -Action Restart
pwsh -NoProfile -File scripts/fortress-service-windows.ps1 -Action Stop
pwsh -NoProfile -File scripts/fortress-service-windows.ps1 -Action Remove
~~~

Проверьте запуск при перезагрузке, остановку и восстановление после аварийного завершения, независимость от сеанса и разграничение IPC для обычного и повышенного токена. Перед добавлением тестового каталога выдайте SID службы право чтения этого каталога. Remove удаляет регистрацию службы, сохраняя данные. [Параметры восстановления SCM](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_failure_actions_flag)

Развёртывание с динамическим CRT может использовать официальный v14 Redistributable в составе будущего установщика. Отдельная сборка MSVC с `-C target-feature=+crt-static` может исключить импорт VCRUNTIME140.dll. Для этого варианта предстоит проверить единообразие CRT у нативных зависимостей, лицензионные условия, размер бинарников и запуск на чистой VM. Пакеты v0.2.0 собираются с текущей динамической схемой. [Варианты линковки Rust](https://doc.rust-lang.org/reference/linkage.html#static-and-dynamic-c-runtimes)

## Windows Minifilter

Экспериментальный пакет v2 собирается и поставляется отдельно. Необходимы подходящие WDK/SDK, назначенный Microsoft altitude, проверка INF/CAT, подпись для поддерживаемого канала Windows и подтверждение реальной загрузки. Сборку службы для стенда и драйвер выбирают с одним ABI. При несовместимом или недоступном порте служба отчитывается о недоступном аудите, обычный наблюдатель продолжает работу. [Проверка пакета и гостя](test-results/minifilter-verification.md)

Minifilter может наблюдать операции I/O через точки регистрации Filter Manager. В поддерживаемых pre-operation callbacks возможен отказ до завершения операции. PID может извлекаться из контекста запроса и отсутствовать при отсутствии связанного потока. Политика при сбое службы, поддержка типов I/O, границы блокировки и стоимость обработки требуют экспериментов в VM. [Pre-operation callbacks](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/writing-preoperation-and-postoperation-callback-routines) · [Идентификатор инициатора](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fltkernel/nf-fltkernel-fltgetrequestorprocessid)

Сборка драйвера на C потребует WDK, Windows SDK и совместимую Visual Studio. Для Visual Studio 2026 документация Microsoft указывает WDK 28000.3231. Подготовить INF, SYS и CAT, зарегистрировать действующий EV-сертификат в Hardware Dashboard и подписать отправку зарегистрированным сертификатом с SHA-256. Уточнить маршрут HLK/WHCP и допустимость attestation для целевых ОС и канала, затем проверить подпись, загрузку и выгрузку пакета в VM с целевой конфигурацией Secure Boot. Пакет драйвера и реактивное пользовательское приложение имеют отдельные критерии выпуска. [WDK](https://learn.microsoft.com/en-us/windows-hardware/drivers/download-the-wdk) · [Подпись в Hardware Dashboard](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-reqs)

## Linux DEB

Выбрать поддерживаемые дистрибутивы, минимальную glibc и ядро после испытаний. Собирать ELF на старейшей поддерживаемой платформе. Проверить `readelf -d`, `dpkg-shlibdeps` и динамически загружаемые оконные библиотеки. Указать зависимости GUI через системные пакеты и проверить Wayland и X11. Фоновый пакет должен устанавливаться без графической среды. [Debian Policy](https://www.debian.org/doc/debian-policy/ch-sharedlibs.html)

Упаковать systemd unit, выделенную учётную запись, каталоги состояния и права. Проверить остановку, обновление, сохранившиеся копии, повторную установку, минимальную конфигурацию и возможность офлайн-установки с комплектом системных пакетов. Rust, Cargo, Python и Visual Studio нужны только на стендах разработки и сборки, если они используются соответствующим стендом.

На Debian-совместимой VM подготовьте Rust 1.100.1, инструменты сборки, pkg-config и libfontconfig1-dev. После сборки и тестов можно проверить unit с системной учётной записью:

~~~sh
sh scripts/check-linux.sh
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin fortress
sudo install -m 0755 target/release/fortress-service /usr/local/bin/fortress-service
sudo install -m 0644 installers/linux/fortress.service /etc/systemd/system/fortress.service
sudo systemd-analyze verify /etc/systemd/system/fortress.service
sudo systemctl daemon-reload
sudo systemctl enable --now fortress
target/release/fortress-cli status
sudo systemctl restart fortress
sudo systemctl stop fortress
~~~

В тестах ACL используйте отдельный каталог с доступом учётной записи fortress. Проверьте реакцию на SIGTERM и SIGINT, перезапуск при сбое, автозапуск при загрузке, динамику вложенных каталогов, переполнение inotify и проверку UID через Unix Domain Socket.

Для распространения GUI предстоит выбрать применимый режим лицензирования Slint и включить необходимые уведомления. Slint 1.19.1 публикуется с вариантами GPLv3, Royalty-Free и коммерческой лицензией. [Лицензирование Slint](https://slint.dev/pricing)
