# Испытательные стенды Fortress

Приёмка опубликованной Windows v0.9.0 описана в [матрице Windows](test-results/windows-final-acceptance.md). Приведённые ниже требования к WDK относятся к экспериментальному Minifilter. Нативная приёмка Linux остаётся открытой.

## Историческая инвентаризация хоста на этапе v0.6.1

Проверены Visual Studio 2026 Community 18.12.12412.261, MSBuild, MSVC 14.44.35207, 14.52.37025 и 14.53.36930. Каталоги Windows SDK имеют номера сборок 22621, 26100 и 28000. Из SDK доступны SignTool, `fltUser.h` и `FltLib.lib`. C-клиент собран с SDK 28000 и MSVC 14.44. Заголовок ядра `fltKernel.h`, WDK-инструментарий `WindowsKernelModeDriver10.0`, InfVerif и Inf2Cat не найдены. Наличие SDK не подтверждает наличие WDK.

Работает служба Hyper-V Host Compute Service. Доступная Windows VM для проверок не подтверждена. Исполняемые файлы VirtualBox, VMware Workstation и QEMU не обнаружены по штатным путям. WSL показывает только остановленный `docker-desktop`. Linux-демон Docker и кросс-компилятор `x86_64-linux-gnu-gcc` недоступны. Запрос заголовков пакета WDK из рабочей среды через настроенный proxy завершился ошибкой соединения. Системные изменения и загрузка VM не выполнялись.

## Изолированный стенд Minifilter на Windows 11 x64

Используйте отдельную VM Windows 11 x64, тестовый том NTFS, снимок VM и учётную запись оператора с правами на установку внутри гостевой ОС. Подготовьте PowerShell 7 для сценариев, Visual Studio 2026 с **Desktop development with C++**, Windows SDK и WDK ветки **28000**. На уже подготовленной машине сохраняйте установленные VS и MSVC. Сверьте установленный SDK в «Установленных приложениях» и добавьте только отсутствующий компонент **Windows Driver Kit** через Visual Studio Installer и сам WDK с сайта Microsoft. Microsoft указывает для VS 2026 WDK **28000.3231**. Номер базовой сборки SDK и WDK должен совпадать, каталог `Include\10.0.28000.0` не отражает полный QFE. [Загрузка WDK, SDK и EWDK](https://learn.microsoft.com/en-us/windows-hardware/drivers/download-the-wdk) · [PowerShell для Windows](https://learn.microsoft.com/en-us/powershell/scripting/install/install-powershell-on-windows)

| Вариант | Назначение |
| --- | --- |
| WDK Installer + существующий VS и SDK 28000 | Основной путь для текущего проекта MSBuild. Повторное развёртывание компилятора не требуется |
| NuGet `Microsoft.Windows.WDK.x64` 28000.3231 | Альтернатива для фиксируемой сборки CI. По инструкции Microsoft остаётся связь с компонентом Windows Driver Kit в VS, SDK приходит как зависимость |
| EWDK ISO | Самодостаточный компилятор, SDK и WDK для отдельной машины сборки. Включает свой MSVC. Используйте `LaunchBuildEnv.cmd` внутри среды сборки |

[WDK NuGet](https://learn.microsoft.com/en-us/windows-hardware/drivers/install-the-wdk-using-nuget) · [Официальный пакет x64](https://www.nuget.org/packages/Microsoft.Windows.WDK.x64/10.0.28000.3231)

Соберите проект в Developer PowerShell for Visual Studio. Команды проверки INF и каталога выполняются после получения назначенного Microsoft altitude и подготовки пакета. Вместо примера Windows 11 24H2 укажите идентификатор своей тестовой VM из таблицы Inf2Cat.

~~~powershell
msbuild drivers/windows/FortressAudit.vcxproj /p:Configuration=Release /p:Platform=x64 /p:WindowsTargetPlatformVersion=10.0.28000.0
# Разместите SYS в PACKAGE_DIR перед генерацией INF
./scripts/fortress-minifilter-lab.ps1 -Action PrepareInf -Package PACKAGE_DIR -AssignedAltitude ASSIGNED_ALTITUDE -WindowsLayout 24H2
InfVerif.exe /u /v PACKAGE_DIR\FortressAudit.inf
Inf2Cat.exe /driver:PACKAGE_DIR /os:10_GE_X64 /verbose
~~~

Для загрузки используйте тестовый подписанный пакет, которому доверяет выделенная VM. Ключи и сертификаты с закрытым ключом остаются вне репозитория. Проверьте подпись командой `signtool verify /kp /v /c PACKAGE_DIR\FortressAudit.cat PACKAGE_DIR\FortressAudit.sys`. Подписание и политика загрузки Windows требуют отдельного согласования в гостевой ОС. Основная ОС сохраняет Secure Boot, HVCI и Defender. [Altitude](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/load-order-groups-and-altitudes-for-minifilter-drivers) · [InfVerif](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/running-infverif-from-the-command-line) · [Inf2Cat](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/inf2cat) · [Тестовая подпись](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/test-signing)

## Debian или Ubuntu

Подготовьте отдельную Debian 13 или Ubuntu 24.04 LTS VM x86-64 с запущенным systemd и локальным ext4 либо XFS. Сборка GUI использует библиотеки дисплея и шрифтов. Служба собирает SQLite и Zstandard из Cargo-зависимостей. Системные пакеты SQLite и Zstandard для этой сборки отсутствуют в списке.

~~~sh
sudo apt update
sudo apt install build-essential pkg-config ca-certificates curl git \
    libssl-dev libfontconfig1-dev libxkbcommon-dev libwayland-dev libx11-dev libx11-xcb-dev \
    libxcb1-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev
cc --version
rustc --version
cargo --version
sh scripts/check-linux.sh
~~~

Установите Rust через официальную инструкцию, если его ещё нет. Файл `rust-toolchain.toml` запрашивает stable, clippy и rustfmt. MSRV указан в `Cargo.toml`. Для нативного стенда используйте `Cargo.lock` и сохраните версии ядра, компилятора и libc. [Rust](https://www.rust-lang.org/tools/install) · [Debian build-essential](https://packages.debian.org/trixie/build-essential) · [Ubuntu build-essential](https://packages.ubuntu.com/noble/build-essential)

Проверьте FANOTIFY и FANOTIFY_ACCESS_PERMISSIONS в конфигурации ядра. Стендовый `FAN_OPEN_PERM` требует CAP_SYS_ADMIN. Не делегируйте этот capability постоянной службе. Для запуска отдельного испытания используйте согласованный административный контекст VM. Для проверки восстановления под systemd предоставьте `ReadWritePaths=/srv/fortress-fixtures` только специально выделенному каталогу через drop-in. Рабочая учётная запись fortress должна иметь доступ к тестовым данным. Используйте `sudo -u fortress fortress-cli` для проверки команд, которым нужен контекст владельца службы, и отдельно проверьте отказ обычному пользователю. [fanotify_init](https://man7.org/linux/man-pages/man2/fanotify_init.2.html) · [Матрица Linux](test-results/linux-native.md)
