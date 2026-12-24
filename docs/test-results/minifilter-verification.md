# Нативная приёмка FortressAudit

> Нативные испытания экспериментального компонента остановлены в дипломной редакции этапа 9.3. Команды ниже сохранены как материалы проведённых испытаний. Повторный запуск FORTRESS-WIN требует отдельного разрешения. На SERJ применяется штатный Win32-режим. [Итоговые доказательства и ограничения](stage-9.3.md)

Хостовый `Get-VM -Name FORTRESS-WIN` вернул отказ непривилегированному токену Windows, в том числе вне файловой песочницы. Оператор успешно провёл инвентаризацию через PowerShell Direct из административного PowerShell на SERJ. Гость запущен на Windows 11 Pro x64 26H2, сборка 26300.10251. На момент инвентаризации включён Secure Boot, VBS и HVCI не активны, записи TESTSIGNING нет. Гостевые испытания выполняются из административного окна оператора. [Сведения о выпуске](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information?trk=article-ssr-frontend-pulse-little-text-block)

Сборка в Visual Studio 2026 с WDK 10.0.28000.3231, SDK 10.0.28000.0 и MSVC 14.53.36930 прошла в Debug и Release. Скрипт PowerShell 7 загружает подписанный WDK и официальные импорты и Spectre-библиотеки Visual Studio в `target\wdk-nuget`. Проверяет SHA‑256 трёх архивов, создаёт локальную копию VC targets и задаёт её только этому MSBuild. MSB8020 и MSB8040 устранены в этом режиме. Режим `-Analyze` запускает анализ C в обеих конфигурациях.

~~~powershell
Set-Location C:\MyWorkP\Fortress
& .\scripts\fortress-minifilter-build.ps1 -Analyze
~~~

Для чистой рабочей копии добавьте `-Fetch` после разрешения загрузки около 193 МБ. Результаты в `target\wdk\Debug` и `target\wdk\Release`. Подпись и загрузка проверяются отдельно. [WDK через NuGet](https://learn.microsoft.com/en-us/windows-hardware/drivers/install-the-wdk-using-nuget)

## Права хоста

Разрешение выполнить `Get-VM` вне песочницы сохранило прежний токен Windows. Гостевая учётная запись нужна только для PowerShell Direct. Группа `Hyper-V Administrators` на хосте даёт права управления Hyper-V шире одной VM. Для этой приёмки оператор запускает проверяемые команды в своём административном PowerShell, а скрипт привязывает изменения к ожидаемому VM ID. [Права управления Hyper-V](https://learn.microsoft.com/en-us/troubleshoot/windows-server/virtualization/virtual-machine-settings-troubleshooting-guidance)

## Подготовка гостя

Перед запуском изменённого сценария проверьте синтаксис в Windows PowerShell 5.1. Если сценарий поддерживает PowerShell 7, повторите проверку и там. Проверка читает файлы PowerShell в каталоге `scripts` и не запускает их.

~~~powershell
powershell.exe -NoProfile -NonInteractive -File .\scripts\test-powershell-syntax.ps1 -RequireWindowsPowerShell51
pwsh.exe -NoProfile -NonInteractive -File .\scripts\test-powershell-syntax.ps1
~~~

1. В Windows PowerShell с правом управления Hyper-V выполните команды ниже на хосте. Сверьте ID, Generation 2, состояние Running, свободное место хоста и существующие контрольные точки. Введите учётные данные гостя в штатном диалоге Windows. При отказе остановите процедуру. [PowerShell Direct](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/powershell-direct)

   ~~~powershell
   $hostVm = Get-VM -Name 'FORTRESS-WIN' -ErrorAction Stop
   $hostVm | Format-List Name,Id,Generation,State
   Get-VMSnapshot -VMName 'FORTRESS-WIN'
   $inventory = & .\scripts\fortress-minifilter-lab.ps1 -Action InspectVm -ExpectedVmId $hostVm.Id
   $inventory | ConvertTo-Json -Depth 6
   ~~~

2. До системных изменений сохраните чистую контрольную точку. Имя будет проверено скриптом. Дополнительные точки создавайте перед изменением режима подписи, первым драйверным испытанием, Verifier и проверкой автозапуска. Повторно проверяйте ID перед изменениями после разрыва сеанса. [Контрольные точки Hyper-V](https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/user-guide/checkpoints)

   ~~~powershell
   $target = @{ DedicatedVm = $true; ExpectedVmId = $inventory.VmId }
   $baseline = & .\scripts\fortress-minifilter-lab.ps1 -Action Checkpoint -Checkpoint Clean-Baseline @target
   $baseline | ConvertTo-Json -Depth 8
   ~~~

3. Сверьте `Guest.BitLocker` и список томов в свежем отчёте. Перед согласованным изменением Secure Boot гостя должна быть именованная точка `Before-Signing`. При активном BitLocker согласуйте отдельно порядок доступа к гостевой системе и ключу восстановления. Лабораторному пакету с тестовым сертификатом нужен TESTSIGNING и перезапуск гостя. Текущая политика Secure Boot требует отдельного согласия на её временное изменение в VM. Скрипт подписи не меняет параметры прошивки, BCD или VBS. [Тестовый режим Windows](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option)
4. Для Windows 11 24H2 и новее используйте схему `24H2`. Её проверили через `InfVerif /w`, а `Inf2Cat /os:10_GE_X64` создал неподписанный CAT без ошибок и предупреждений. Схема `Legacy` прошла `InfVerif /u`; текущий режим `/w` отклоняет штатное для старых Windows размещение `Instances` вне `Parameters`. Подготовьте подписанную копию с выбранным altitude. После встраивания подписи в SYS сформируйте CAT заново.
5. После разрешённой настройки TESTSIGNING [подготовьте сертификат и подпишите пакет](#тестовый-сертификат-и-подписание).
6. После подготовки пакета создайте отдельный NTFS-том и контрольную точку `Before-Driver`. Затем выполните Stage. Скрипт проверяет подписанный каталог и SHA‑256 файлов в госте до PnPUtil.

   ~~~powershell
   $boot = @{ ExpectedVmId = [guid]$baseline.VmId; ExpectedBaselineId = [guid]$baseline.CheckpointId }
   $fixture = & .\scripts\fortress-minifilter-test-volume.ps1 @boot
   $checkpoint = & .\scripts\fortress-minifilter-lab.ps1 -Action Checkpoint -Checkpoint Before-Driver @target
   & .\scripts\fortress-minifilter-lab.ps1 -Action Stage -Package $signed.Package @target
   ~~~

   После успешного Stage введите опубликованное имя `oemNN.inf` из вывода PnPUtil. Один цикл проверяет загрузку, присоединение к тестовому тому и выгрузку.

   ~~~powershell
   $publishedInf = Read-Host 'Published INF for FortressAudit (oemNN.inf)'
   $firstLoad = & .\scripts\fortress-minifilter-lab.ps1 -Action LoadCycle -PublishedInf $publishedInf `
       -TestVolume $fixture.GuestVolume.Drive -Cycles 1 @target
   $firstLoad | ConvertTo-Json -Depth 8 |
       Set-Content -Encoding UTF8 -LiteralPath .\.fortress-test\fortress-win-first-load.json
   ~~~

### Тестовый сертификат и подписание

При исходном вызове `SignLab` гостевой `Import-Certificate` вернул `0x80070005`. Сценарий к этому моменту прошёл проверку активного членства в Administrators. Номер строки в хостовом скрипте указывает на удалённый вызов. Имя хранилища и подробности отказа в записи ошибки отсутствуют. `InspectSigning` фиксирует токен PowerShell Direct, результат открытия обоих хранилищ на чтение и запись, ACL соответствующих ключей реестра и отпечатки сертификатов стенда. Открытие хранилища проверяет доступ к нему. Успешное открытие само по себе не подтверждает возможность добавить конкретный сертификат. [Расположение хранилищ Windows](https://learn.microsoft.com/en-us/windows/win32/seccrypto/system-store-locations)

В административном Windows PowerShell на хосте из корня проекта выполните команды. `InspectSigning` не пишет в реестр и хранилища. Отчёт показывает, сохранился ли публичный файл и присутствует ли связанный сертификат в каждом из трёх хранилищ. Существующие сертификаты и рабочие каталоги остаются на месте для разбора ошибки. Для автоматизации можно передать `-Credential` с объектом `PSCredential` только для `FORTRESS-WIN\FortressTest`. Пароль и объект учётных данных в результаты не включаются.

~~~powershell
$ErrorActionPreference = 'Stop'
$baseline = Get-Content -Raw -LiteralPath .\.fortress-test\fortress-win-baseline.json | ConvertFrom-Json
$target = @{ DedicatedVm = $true; ExpectedVmId = [guid]$baseline.VmId }
$diag = & .\scripts\fortress-minifilter-lab.ps1 -Action InspectSigning @target
$diag | ConvertTo-Json -Depth 8 |
    Set-Content -Encoding UTF8 -LiteralPath .\.fortress-test\fortress-win-signing-diagnostics.json
$plan = & .\scripts\fortress-minifilter-lab.ps1 -Action PrepareSignLab -LabAltitude 385321 @target
$plan | ConvertTo-Json -Depth 6 |
    Set-Content -Encoding UTF8 -LiteralPath .\.fortress-test\fortress-win-signing-plan.json
$plan | Format-List GuestWorkspace, PublicCertificatePath, CertificateThumbprint, CertificateSha256, Expires
~~~

`PrepareSignLab` проверяет конфликт стендового altitude с загруженными фильтрами и SHA‑256 входных файлов, затем создаёт ключ на 14 дней в `Cert:\CurrentUser\My` гостевой учётной записи. Закрытый ключ неэкспортируемый. При повторной попытке подписи используйте сохранённый план. Новый `PrepareSignLab` создаст другой ключ.

Для согласованного автоматического импорта вызовите `TrustLabCertificate` с тем же планом. В госте он проверяет файл и приватный ключ, применяет `certutil` для двух хранилищ и проверяет отпечаток. Параметр `-f` применяется только к `TrustedPublisher` после ошибки отсутствия хранилища `0x80070002`.

~~~powershell
& .\scripts\fortress-minifilter-lab.ps1 -Action TrustLabCertificate -LabAltitude 385321 `
    -SigningWorkspace $plan.GuestWorkspace -CertificateSha256 $plan.CertificateSha256 @target
~~~

Для ручного импорта откройте **Windows PowerShell от имени администратора внутри FORTRESS-WIN через VMConnect**. Введите значения `PublicCertificatePath` и `CertificateSha256` из плана. Команды проверяют гостя и файл, затем добавляют публичный сертификат в хранилища компьютера гостя `Root` и `TrustedPublisher`. При отказе сохраните вывод с именем хранилища и остановитесь перед `SignLab`. [Установка тестового сертификата](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/installing-a-test-certificate-on-a-test-computer) · [Certutil](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certutil)

~~~powershell
$ErrorActionPreference = 'Stop'
$system = Get-CimInstance Win32_ComputerSystem
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($env:COMPUTERNAME -cne 'FORTRESS-WIN' -or
    $system.Manufacturer -ne 'Microsoft Corporation' -or $system.Model -ne 'Virtual Machine' -or
    !$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run only in an elevated VMConnect console in FORTRESS-WIN.'
}
if (Confirm-SecureBootUEFI) { throw 'The approved guest test configuration is required.' }
$cer = Read-Host 'PublicCertificatePath'
$sha256 = Read-Host 'CertificateSha256'
if ($cer -notmatch '^C:\\FortressTest\\sign-[0-9a-f]{32}\\FortressAudit-Lab\.cer\z' -or
    $sha256 -notmatch '^[a-f0-9]{64}\z') { throw 'Invalid signing plan.' }
$file = Get-Item -LiteralPath $cer -Force
$workspace = $file.Directory
foreach ($item in @($file, $workspace, $workspace.Parent)) {
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected redirected lab path.' }
}
if ($file.PSIsContainer -or (Get-FileHash -LiteralPath $cer -Algorithm SHA256).Hash -ne $sha256 -or
    [Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($cer) -ne 'Cert') {
    throw 'The file does not match the public certificate in the signing plan.'
}
$public = [Security.Cryptography.X509Certificates.X509Certificate2]::new($cer)
try {
    if ($public.Subject -cne 'CN=FortressAudit Lab') { throw 'Unexpected certificate subject.' }
    $thumb = $public.Thumbprint
} finally { $public.Dispose() }
foreach ($store in 'Root', 'TrustedPublisher') {
    $certPath = "Cert:\LocalMachine\$store\$thumb"
    if (!(Test-Path -LiteralPath $certPath)) {
        certutil.exe -addstore $store $cer
        if ($store -eq 'TrustedPublisher' -and $LASTEXITCODE -eq -2147024894) {
            certutil.exe -f -addstore $store $cer
        }
        if ($LASTEXITCODE -ne 0) {
            throw "Could not import $thumb into Cert:\LocalMachine\$store. Certutil exit code: $LASTEXITCODE."
        }
        certutil.exe -store $store $thumb
        if ($LASTEXITCODE -ne 0) { throw "Could not verify $thumb in Cert:\LocalMachine\$store." }
    } else {
        Get-Item -LiteralPath $certPath | Select-Object @{Name='Store'; Expression={$store}}, Thumbprint
    }
}
~~~

Вернитесь в административное окно Windows PowerShell на хосте. Используйте ту же гостевую учётную запись, что и при создании ключа. `SignLab` повторно сверяет хеши входов, проверяет наличие сертификата в обоих хранилищах гостя, подписывает SYS и генерирует и подписывает новый CAT. На хост возвращаются три проверенных файла и их хеши. Каждая попытка подписи использует новый вложенный каталог с копией исходной пары SYS и INF. [Подпись пакета драйвера](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/test-signing-driver-packages) · [Проверка подписи](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/verifying-the-test-signature)

~~~powershell
$plan = Get-Content -Raw -LiteralPath .\.fortress-test\fortress-win-signing-plan.json | ConvertFrom-Json
$signed = & .\scripts\fortress-minifilter-lab.ps1 -Action SignLab -LabAltitude 385321 `
    -SigningWorkspace $plan.GuestWorkspace -CertificateSha256 $plan.CertificateSha256 @target
$signed | ConvertTo-Json -Depth 8 |
    Set-Content -Encoding UTF8 -LiteralPath .\.fortress-test\fortress-win-signed-package.json
~~~

Значение altitude `385321` предназначено для стенда. Окончательное выделение altitude для выпуска проходит отдельно.

После пересборки SYS используйте `SignLab -RefreshLabBinary` с прежним планом, чтобы сохранить тестовый сертификат. Новый SYS копируется в отдельный каталог гостя, проверяется по SHA‑256 и подписывается с новым CAT. Чтобы сопоставить тест с конкретной сборкой, перед загрузкой проверьте Published INF, путь образа FortressAudit и SHA‑256 установленного SYS в госте.

Для независимой сверки пары «том и File ID» SDK-клиент поддерживает `FortressAuditProbe.exe --file-id PATH`. Эта команда открывает синтетический файл для чтения атрибутов и получает File ID через Win32, отдельно от канала Minifilter. При сравнении после перемещения в пределах тома используйте исходный и новый пути одного файла.

В FORTRESS-WIN эта процедура подтвердила стабильную пару после перемещения на одном томе и совпадение шести записей с эталонным токеном основного тестового файла. Прогон 400 созданий отдельно подтвердил границу кольца в 128 записей и 672 явно учтённых вытеснения. При сравнении счётчика с логическими действиями учитывайте отдельные записи открытия и записи данных для одного создания. [Данные измерений](stage-9.3.md)

## Драйвер, порт и перезапуски

Каждый шаг ниже выполняется внутри проверенной FORTRESS-WIN с выделенным синтетическим NTFS-томом. Перед ручными командами сверьте идентичность гостя через `InspectVm` и подтвердите сеанс в VMConnect или по `-VMId` из результата проверки.

### Конфигурация тестовой загрузки и контроль восстановления

Исходная контрольная точка подтверждена оператором. В её инвентаризации C: имел `ProtectionStatus=Off` и `VolumeStatus=FullyEncrypted`. Эти поля описывают разные состояния. До изменения гостевой прошивки нужно проверить, обнаруживается ли защитник `RecoveryPassword` или `ExternalKey`, и убедиться, что оператор может получить соответствующий пароль или файл восстановления отдельно от VM. В отчёт включаются только типы защитников. Оператор также проверяет, что в консоли Hyper‑V доступен экран FORTRESS-WIN. Пробное применение контрольной точки не требуется для проверки наличия её конфигурации и дисков. Фактическое восстановление на этом шаге не производится. [Получение ключа и восстановление BitLocker](https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/bitlocker-use-bitlocker-recovery-password-viewer) · [Контрольные точки Hyper-V](https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/user-guide/checkpoints)

В административном Windows PowerShell на SERJ выполните предварительную проверку.

~~~powershell
Set-Location C:\MyWorkP\Fortress
$baseline = Get-Content -Raw -LiteralPath .\.fortress-test\fortress-win-baseline.json | ConvertFrom-Json
$boot = @{ ExpectedVmId = $baseline.VmId; ExpectedBaselineId = $baseline.CheckpointId }
$preflight = & .\scripts\fortress-minifilter-testboot.ps1 -Action Preflight @boot
$preflight | ConvertTo-Json -Depth 8
~~~

Результат показывает наличие и читаемость цепочки виртуальных дисков именованной точки и сохранение её Secure Boot. Также фиксируются WinRE, защита C:, типы защитников и состояние Code Integrity. Если C: остаётся зашифрованным, перед дальнейшими командами требуется локально подтвердить доступ к независимому ключу восстановления. При включённой защите, отсутствующем защитнике или недоступном ключе остановитесь. Скрипт не изменяет настройки BitLocker.

Фактический preflight подтвердил читаемость цепочки VHD и включённый WinRE, при этом список защитников C: оказался пуст. На зашифрованном томе подготавливается защитник с паролем восстановления. Оператор делает это в административном PowerShell **внутри FORTRESS-WIN**, открытой через VMConnect. Этот шаг предшествует изменению загрузки.

~~~powershell
$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem
if ($env:COMPUTERNAME -cne 'FORTRESS-WIN' -or
    $computer.Manufacturer -ne 'Microsoft Corporation' -or $computer.Model -ne 'Virtual Machine') {
    throw 'Run this only in the FORTRESS-WIN guest.'
}
$disk = Get-BitLockerVolume -MountPoint $env:SystemDrive
if ($disk.ProtectionStatus -ne 'Off' -or $disk.VolumeStatus -ne 'FullyEncrypted') {
    throw 'BitLocker state changed. Inspect it before continuing.'
}
if ($disk.KeyProtector.KeyProtectorType -notcontains 'RecoveryPassword') {
    $null = Add-BitLockerKeyProtector -MountPoint $env:SystemDrive -RecoveryPasswordProtector
}
$disk = Get-BitLockerVolume -MountPoint $env:SystemDrive
$disk | Select-Object MountPoint, ProtectionStatus, VolumeStatus
$disk.KeyProtector | Select-Object KeyProtectorType
~~~

Сохраните пароль восстановления оператору в доступном ему защищённом месте вне VM через окно управления BitLocker. При необходимости посмотреть 48 цифр можно в приватной консоли гостя штатным `manage-bde -protectors -get C: -type RecoveryPassword`. Пароль не включается в отчёты и не передаётся через PowerShell Direct. Убедитесь, что сохранённый пароль можно прочитать и он относится к созданному защитнику. Перед изменением прошивки повторите `Preflight` с `-RecoveryKeyConfirmed` и проверьте `RecoveryPrerequisites`. Точка `Before-Signing`, созданная после подготовки пароля, сохраняет диск с новым защитником. Исходная `Clean-Baseline` относится к состоянию до его добавления. [Добавление защитника](https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/operations-guide?tabs=powershell#add-a-recovery-password-protector) · [Резервное сохранение ключа](https://support.microsoft.com/en-us/windows/security/encryption/back-up-your-bitlocker-recovery-key)

Для согласованной тестовой VM выполняйте следующие действия по одному. После каждой команды с выключением и запуском дождитесь рабочего стола гостя. `FirmwareOff` создаёт и проверяет точку `Before-Signing` перед штатным выключением. `EnableTestSigning` меняет только текущую запись BCD в подтверждённом госте, затем делает штатный цикл выключения и запуска этой VM. После перезапуска `Verify` проверяет флаги реально запущенного ядра, включая действующую проверку Code Integrity. [Secure Boot в Hyper-V](https://learn.microsoft.com/en-us/powershell/module/hyper-v/set-vmfirmware) · [TESTSIGNING](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option) · [Флаги Code Integrity](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntquerysysteminformation)

~~~powershell
& .\scripts\fortress-minifilter-testboot.ps1 -Action FirmwareOff @boot -RecoveryKeyConfirmed
& .\scripts\fortress-minifilter-testboot.ps1 -Action EnableTestSigning @boot -RecoveryKeyConfirmed
$verified = & .\scripts\fortress-minifilter-testboot.ps1 -Action Verify @boot
$verified | ConvertTo-Json -Depth 8
~~~

В поле `HostFirmwareSecureBoot` слово `Host` обозначает источник сведений — Hyper-V на SERJ. Значение берётся из `Get-VMFirmware -VM $vm` для проверенной FORTRESS-WIN. Гостевое `SecureBoot` проверяется отдельно. Для полностью зашифрованного диска `RecoveryPrerequisites` учитывает `-RecoveryKeyConfirmed` при каждом запуске. Успешный `Verify` без этого флага подтверждает режим ядра, но оставляет `RecoveryPrerequisites=False`. Для повторной проверки обоих условий можно передать флаг и в `Verify`.

При запросе BitLocker вводите ключ только в консоли гостя. При сбое загрузки остановите последовательность и сохраните журналы. Для восстановления исходного состояния оператор сверяет VM ID и имя точки `Before-Signing`, открывает её в Hyper-V Manager и применяет только после подтверждения, что можно отбросить изменения с момента точки. Для предпочтительного сценария восстановления исходная точка `Clean-Baseline` тоже проверяется по ожидаемому ID. При штатном завершении испытаний возвращаются исходные настройки Secure Boot и BCD и подтверждается загрузка.

### Синтетический диск

В исходной инвентаризации у гостя есть системный C: и виртуальный DVD D:. Чтобы подготовить отдельный тестовый том, после успешной загрузки гостя выполните из административного PowerShell на SERJ команду ниже. Она создаёт новый динамический VHDX на 16 ГиБ в исключённом каталоге `.fortress-test`. Диск присоединяется только к проверенной VM. Инициализация и форматирование проводятся в госте для единственного появившегося пустого диска SCSI заданного размера. Сценарий сверяет наличие отдельной буквы и метки тома после форматирования. [Создание VHDX](https://learn.microsoft.com/en-us/powershell/module/hyper-v/new-vhd) · [Форматирование конкретного раздела](https://learn.microsoft.com/en-us/powershell/module/storage/format-volume)

~~~powershell
$fixture = & .\scripts\fortress-minifilter-test-volume.ps1 @boot
$fixture | ConvertTo-Json -Depth 5
~~~

Используйте `GuestVolume.Drive` для дальнейшего `LoadCycle`. Первую загрузку выполняйте одним циклом и сохраните вывод. При ошибке сценария тома сохраните оставшийся VHDX и сведения о присоединении для разбора.

Если прежний запуск успел подключить пустой лабораторный VHDX и остановился до инициализации, сверьте его в `Get-VMHardDiskDrive` и передайте его точный локальный путь как `-ResumeVhdPath`. Сценарий проверяет путь и состояние VHDX, единственный SCSI-контроллер, LUN и пустой гостевой диск. Windows может сообщать `SAS` для такого диска.

| Испытание | Что сохранить |
| --- | --- |
| `fltmc filters`, `fltmc volumes`, `fltmc load FortressAudit`, `fltmc attach FortressAudit X:`, `fltmc instances -f FortressAudit`, `fltmc unload FortressAudit` | Вывод и коды завершения. Поменяйте X: на выделенный гостевой том. Подтвердите 20 полных циклов загрузки и выгрузки, включая циклы при активном I/O и открытом порте. |
| SDK-клиент в SYSTEM, штатная служба в LocalService с SID Fortress, отдельные обычный пользователь и администратор без service SID | Допуск только первых двух токенов, отсутствие доступа GUI/CLI к порту, отказ второму соединению. Отключение службы, освобождение слотов, новый generation после подключения. |
| Неверные версия, формат и размер сообщений, повторное SCOPE, сообщения неизвестного типа, устаревшее поколение READ | Ожидаемый код отказа, сохранение прежней области и нормальной работы I/O. Вызовы проводятся только локальным клиентом тестового порта в госте. |
| Файловые операции, перегрузка, реконнект и сверка | Ожидаемое семейство, наблюдаемое семейство, независимая разметка, счётчики потерь, состояние штатного наблюдателя и итоговый каталог. [Матрица](windows-telemetry-evaluation.md) |
| SCM, перезапуск, сбой тестового процесса, автозапуск, перезагрузка и потеря доступа к хранилищу | `sc.exe qc Fortress`, `sc.exe qsidtype Fortress`, `sc.exe qfailure Fortress`, журналы, ошибки IPC и целостность vault. Не менее пяти успешных гостевых перезагрузок после окончательных исправлений. [Проверка службы](windows-native.md) |
| Driver Verifier и File System Filter Verification | Сначала подтвердите дампы и точку восстановления. В отдельных проходах проверьте стандартный профиль для одного драйвера и минимальный профиль `verifier.exe /ruleclasses 5 37 /driver FortressAudit.sys` на Windows 11. Зафиксируйте `verifier /querysettings` и `verifier /query`, затем выполните `verifier /reset` и подтвердите штатный запуск гостя. |

При настройке и сбросе код `2` от `verifier.exe` означает необходимость перезагрузки. До проверки включите `/bootmode oneboot` и сверьте в `/querysettings`, что выбран только FortressAudit.sys. После перезагрузки и загрузки драйвера проверьте активный профиль через `/query`. Финальный сброс подтверждается отдельной штатной загрузкой и проверкой настроек. [Документация Verifier](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/verifier-command-line)

При проверке под LocalService зарегистрируйте отдельный корень через штатный IPC в изолированном состоянии службы. Сверьте `capabilities` и `directories show` для выбранного UUID. В гостевом прогоне исправленная сборка вернула `sampled` и ненулевую выборку с File ID, а Win32-наблюдатель подтвердил `watching`. После выгрузки проверьте возврат исходной команды SCM. [Нативный протокол испытаний](stage-9.3.md)

Для проверки нескольких корней гостевой сценарий `scripts/fortress-minifilter-root-set-fixture.ps1` использует два соседних рекурсивных каталога и вложенный нерекурсивный каталог на выделенном томе. Проверьте индексы исходной и конечной областей, отсутствие посторонних File ID и отклонение повторной настройки. Сценарий `scripts/fortress-minifilter-scm-fixture.ps1 -MultiScope` дополнительно проверяет два корня через IPC LocalService, работу обоих наблюдателей и возврат исходной службы. [Результаты прогонов](stage-9.3.md)

После вытеснения записей и разрыва связи проверьте, что журнал выбранного UUID содержит `MONITOR_AUDIT_TELEMETRY_LOST` и последующее `MONITOR_RECONCILED`. Сравните `indexed_entries` с независимой инвентаризацией синтетического каталога. Повторные запросы сверки могут ждать до 30 секунд. При тайм-ауте сначала подтвердите фактическое состояние SCM, загруженных фильтров и оставшегося гостевого процесса. [Механизм сверки](../decisions/0012-minifilter-diagnostic-samples.md#сверка-области-после-пропуска)

При отказе сохранить журналы System, CodeIntegrity, SetupAPI, WPR/ETW и доступные дампы за пределами Git. Зафиксировать bugcheck и стек. При необходимости после согласования применить проверенную контрольную точку, сохранив полезное состояние, где это возможно. После завершения проверить статус службы и драйвера и действующую политику подписи. При удалении пакета передать скрипту `-Action Remove -DedicatedVm -ExpectedVmId $inventory.VmId -PublishedInf oemNN.inf` с реальным опубликованным INF Fortress. [Verifier](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/verifier-command-line) · [File System Filter Verification](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/file-system-filter-verification)

Для первого автоматизированного цикла из административного PowerShell на SERJ используйте реальный опубликованный INF и выделенный фиксированный NTFS-том гостя с меткой `FORTRESS-LAB`. Создайте такой том внутри VM, если выделенного тома пока нет. Скрипт проверяет VM ID, контрольные точки, пакет, метку тома и отсутствие уже загруженного FortressAudit. При успешной загрузке выполняет выгрузку в блоке finally. Первый проход запускайте с `-Cycles 1`. Затем выполните ещё 19 циклов, включая отдельные проходы с активным I/O и открытым портом по таблице выше. Скрипт проверяет жизненный цикл без нагрузки.

~~~powershell
$loadTest = @{
    Action = 'LoadCycle'
    DedicatedVm = $true
    ExpectedVmId = $inventory.VmId
    PublishedInf = 'oemNN.inf'    # Replace with the name from Stage output
    TestVolume = 'X:'             # Replace with the guest FORTRESS-LAB drive
    Cycles = 1
}
& .\scripts\fortress-minifilter-lab.ps1 @loadTest | ConvertTo-Json -Depth 5
~~~

## Возврат гостя после тайм-аута сверки

14 декабря восстановление подтверждено. Исправленный гостевой сценарий сохранён в `scripts/fortress-minifilter-scm-fixture.ps1`. Он читает журнал открытой службы в общем режиме и сохраняет только строки и численные показатели. Сценарий ниже относится к исторической итерации. [Отчёт успешного повтора](../../.fortress-test/stage93-scm-audit-20261214-015155/reconciliation.json)

Сценарий от 13 декабря 2026 года остановился на лимите ожидания. В административном Windows PowerShell на SERJ используйте сохранённый сценарий для этой итерации. Он проверяет ID FORTRESS-WIN, при необходимости завершает только подтверждённый управляющий процесс, читает тестовый индекс, восстанавливает исходную команду SCM и выгружает FortressAudit. Отчёт сохраняется в локальном каталоге, исключённом из Git.

```powershell
Set-Location -LiteralPath 'C:\MyWorkP\Fortress'
& .\.fortress-test\stage93-recover-scm-fixture.ps1 -ReportDirectory 'stage93-scm-audit-20261213-213805' -ExpectedWorker 16272
```

Перед продолжением проверьте новый отчёт `stage93-scm-cleanup-*/cleanup.json`. Ожидаемые значения `Service=Running`, `ImageRestored=True` и `FilterUnloaded=True`. Для проверки интерфейса войдите в рабочий стол FORTRESS-WIN через VMConnect. [Порядок нативной проверки GUI](windows-native.md#повтор-scm-и-интерфейса-в-госте)
