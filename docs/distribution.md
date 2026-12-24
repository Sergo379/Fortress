# Установка и распространение

Приложение использует встроенную SQLite 3.54.1 и Zstandard. RustCrypto AES-GCM, BLAKE3 и Argon2id входят в бинарник службы. Поставляйте CLI и службу рядом для автономных операций с переносимым ключом. Обновляйте службу, CLI и GUI совместно до IPC v8. Windows-сборка включает libssh2 с системной криптографией WinCNG. Python используется только на испытательном стенде. Пакет ядра имеет отдельный маршрут проверки и подписи. [Ключи](key-recovery.md) · [Windows Minifilter](windows-minifilter.md) · [Linux](linux-protection.md)

## Windows EXE

Пакет устанавливает Release GUI, CLI и службу. DLL Visual C++ Runtime x64 загружается из каталога приложения. Windows предоставляет Universal CRT и WinCNG. Пакет работает офлайн и не включает Minifilter, WDK или инструменты разработки. Минимальная версия, заданная для установщика, — Windows 10.0.17763 x64. Фактически испытанные конфигурации приведены в матрице. [Развёртывание Visual C++](https://learn.microsoft.com/en-us/cpp/windows/choosing-a-deployment-method) · [Матрица](test-results/windows-final-acceptance.md)

[Опубликованный установщик, SHA-256 и метаданные v0.9.0](https://github.com/Sergo379/Fortress/releases/tag/v0.9.0) · [Доказательства установленной сборки](evidence/README.md)

Пакет содержит `NOTICE.txt` с уведомлениями о Slint и Visual C++ Runtime. Статус остальных сторонних уведомлений следует сверять по версиям в [Cargo.lock](../Cargo.lock) и исходным материалам поставляемых компонентов. Полная ведомость уведомлений для этой сборки не опубликована.

### Воспроизводимая сборка

Подготовьте PowerShell 7, Rust из `rust-toolchain.toml`, инструменты MSVC и кеш Cargo по `Cargo.lock`. Используйте подписанный `ISCC.exe` из Inno Setup 7.1.1. Официальный дистрибутив поддерживает распаковку компилятора с параметрами `/PORTABLE=1 /CURRENTUSER`. Для DLL укажите каталог Visual Studio Redist x64, доступный по условиям лицензии. [Inno Setup](https://jrsoftware.org/inno-setup/downloads/verify) · [Переносимый режим](https://jrsoftware.org/inno-setup/documentation/topic_technotes.htm) · [Правила поставки DLL](https://learn.microsoft.com/en-us/cpp/windows/determining-which-dlls-to-redistribute)

~~~powershell
Set-Location C:\MyWorkP\Fortress
$compiler = 'C:\Tools\Inno\ISCC.exe'
$runtime = 'C:\Program Files\Microsoft Visual Studio\18\Community\VC\Redist\MSVC\14.53.36930\x64\Microsoft.VC145.CRT\vcruntime140.dll'
.\scripts\build-windows-installer.ps1 -Compiler $compiler -VcRuntime $runtime -Commit HEAD
~~~

Сценарий проверяет подписи компилятора и CRT, выбирает бинарники по JSON Cargo и создаёт `FORTRESS_Setup_v0.9.0.exe`, `manifest.json` и `installer.sha256.json` в новом каталоге `.fortress-test/stage96/package-YYYYMMDD-HHmmss-NNN`. Комплект в `dist/FORTRESS_Windows_v0.9.0` сопровождается SHA-256, метаданными и инструкцией. SHA-256 относится к конкретной сборке. У выпуска нет доверенной Authenticode-подписи. Сверьте SHA-256 перед запуском и соблюдайте действующие правила Windows и организации. [Краткая инструкция](test-results/stage-9.6.1-install.md)

### Установка и обслуживание

Служба `Fortress` регистрируется в SCM с автоматическим запуском, учётной записью LocalService и собственным SID. Каталог `%ProgramFiles%\Fortress\versions` содержит отдельный комплект для каждой контрольной суммы пакета. Служба получает право прохода через `%ProgramData%\Fortress` и право изменения внутри `state`. Права на пользовательские корни выдаются отдельно и точечно. При конфликте пути, владельца или ACL установщик остановится. [Учётная запись LocalService](https://learn.microsoft.com/en-us/windows/win32/services/localservice-account)

Переустановка использует существующее состояние и ключи. Для совместимого обновления установщик добавляет новый комплект, останавливает службу перед сменой пути SCM, запускает её и запрашивает статус через IPC. При ошибке запуска он пытается восстановить предыдущую регистрацию и работу службы. Старые комплекты учитываются журналом Inno. Регистрацию со сторонним ImagePath установщик оставляет оператору. При удалении сначала снимается регистрация службы. Состояние, хранилище, ключи и настройки интерфейса в профиле остаются на диске.

Ручное восстановление в установленной службе требует управляющего IPC, административной сессии Fortress и соответствующих прав оператора на выбранную зарегистрированную папку. Служба публикует файл с DACL из проверенной точки. Если в старой точке DACL отсутствует, подготовьте новую точку с доступным исходным файлом. Однократные политики сохраняют права на файл при поддерживаемой DACL NTFS. [Правила доступа](decisions/0016-windows-restoration-access.md) · [Нативная проверка](test-results/stage-9.6-access.md)

Ярлык «Fortress» появляется в меню «Пуск». Опция «Открывать Fortress при входе» добавляет общий ярлык автозагрузки. По умолчанию опция выключена. Закрытие GUI завершает сеанс клиента, служба продолжает работу. Для обслуживания используйте `Get-Service Fortress`, `Start-Service Fortress` и `Stop-Service Fortress` в повышенном Windows PowerShell. Для защищённых настроек откройте GUI от имени администратора Windows и войдите по паролю Fortress. [Руководство](user-guide.md) · [Проверка SCM](../scripts/check-windows-installation.ps1)


## Windows Minifilter

Экспериментальный пакет с ABI v3 собирается отдельно от Rust-приложения. Для выпуска нужны назначенный Microsoft altitude, проверка INF/CAT, поддерживаемая подпись и подтверждение реальной загрузки. Сборку службы для стенда и драйвер выбирают с одним ABI. При несовместимом или недоступном порте служба отчитывается о недоступном аудите, обычный наблюдатель продолжает работу. [Проверка пакета и гостя](test-results/minifilter-verification.md)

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
