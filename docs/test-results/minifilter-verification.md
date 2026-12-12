# Нативная приёмка FortressAudit

Хостовый `Get-VM -Name FORTRESS-WIN` вернул отказ токену Codex и вне файловой песочницы. Оператор успешно провёл инвентаризацию через PowerShell Direct из административного PowerShell на SERJ. Гость запущен на Windows 11 Pro x64 26H2, сборка 26300.10251. На момент инвентаризации включён Secure Boot, VBS и HVCI не активны, записи TESTSIGNING нет. Гостевые испытания выполняются из административного окна оператора. [Сведения о выпуске](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information?trk=article-ssr-frontend-pulse-little-text-block)

Сборка в Visual Studio 2026 с WDK 10.0.28000.3231, SDK 10.0.28000.0 и MSVC 14.53.36930 прошла в Debug и Release. Скрипт PowerShell 7 загружает подписанный WDK и официальные импорты и Spectre-библиотеки Visual Studio в `target\wdk-nuget`. Проверяет SHA‑256 трёх архивов, создаёт локальную копию VC targets и задаёт её только этому MSBuild. MSB8020 и MSB8040 устранены в этом режиме. Режим `-Analyze` запускает анализ C в обеих конфигурациях.

~~~powershell
Set-Location C:\MyWorkP\Fortress
& .\scripts\fortress-minifilter-build.ps1 -Analyze
~~~

Для чистой рабочей копии добавьте `-Fetch` после разрешения загрузки около 193 МБ. Результаты в `target\wdk\Debug` и `target\wdk\Release`. Подпись и загрузка проверяются отдельно. [WDK через NuGet](https://learn.microsoft.com/en-us/windows-hardware/drivers/install-the-wdk-using-nuget)

## Права хоста

Разрешение выполнить `Get-VM` вне песочницы сохранило прежний токен Windows. Гостевая учётная запись нужна только для PowerShell Direct. Группа `Hyper-V Administrators` на хосте даёт права управления Hyper-V шире одной VM. Для этой приёмки оператор запускает проверяемые команды в своём административном PowerShell, а скрипт привязывает изменения к ожидаемому VM ID. [Права управления Hyper-V](https://learn.microsoft.com/en-us/troubleshoot/windows-server/virtualization/virtual-machine-settings-troubleshooting-guidance)

## Подготовка гостя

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
5. После разрешённой настройки TESTSIGNING и загрузки гостя создайте подписанный пакет. `SignLab` проверяет хеши отдельных файлов Microsoft SDK и WDK, проверяет конфликт altitude с загруженными фильтрами, копирует только необходимые инструменты и пакет в подтверждённую VM. В госте создаётся неэкспортируемый тестовый ключ на 14 дней и импортируется его открытый сертификат в хранилища доверия гостя. Сначала подписывается SYS, затем строится и подписывается каталог. Проверяются обе подписи и членство INF и SYS в CAT. На хост возвращаются только три файла пакета и их хеши. [Тестовая подпись](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/test-signing-driver-packages) · [Проверка](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/verifying-the-test-signature)

   ~~~powershell
   $preSigning = & .\scripts\fortress-minifilter-lab.ps1 -Action Checkpoint -Checkpoint Before-Signing @target
   # After the approved guest boot change and restart:
   $signed = & .\scripts\fortress-minifilter-lab.ps1 -Action SignLab -LabAltitude 385321 @target
   $signed | ConvertTo-Json -Depth 6
   ~~~

   Используйте `385321` как стендовое значение только после проверки конфликта. В полученном списке работающих фильтров оно отсутствует. Окончательное выделение altitude для выпуска проходит отдельно.

6. После подготовки пакета создайте контрольную точку `Before-Driver` и выполните Stage. Скрипт проверяет подписанный каталог и SHA‑256 файлов в госте до PnPUtil.

   ~~~powershell
   & .\scripts\fortress-minifilter-lab.ps1 -Action Checkpoint -Checkpoint Before-Driver @target
   & .\scripts\fortress-minifilter-lab.ps1 -Action Stage -Package $signed.Package @target
   ~~~

## Драйвер, порт и перезапуски

Каждый шаг ниже выполняется внутри проверенной FORTRESS-WIN с выделенным синтетическим NTFS-томом. Перед ручными командами сверьте идентичность гостя через `InspectVm` и подтвердите сеанс в VMConnect или по `-VMId` из результата проверки.

| Испытание | Что сохранить |
| --- | --- |
| `fltmc filters`, `fltmc volumes`, `fltmc load FortressAudit`, `fltmc attach FortressAudit X:`, `fltmc instances -f FortressAudit`, `fltmc unload FortressAudit` | Вывод и коды завершения. Поменяйте X: на выделенный гостевой том. Подтвердите 20 полных циклов загрузки и выгрузки, включая циклы при активном I/O и открытом порте. |
| SDK-клиент в SYSTEM, штатная служба в LocalService с SID Fortress, отдельные обычный пользователь и администратор без service SID | Допуск только первых двух токенов, отсутствие доступа GUI/CLI к порту, отказ второму соединению. Отключение службы, освобождение слотов, новый generation после подключения. |
| Неверные версия, формат и размер сообщений, повторное SCOPE, сообщения неизвестного типа, устаревшее поколение READ | Ожидаемый код отказа, сохранение прежней области и нормальной работы I/O. Вызовы проводятся только локальным клиентом тестового порта в госте. |
| Файловые операции, перегрузка, реконнект и сверка | Ожидаемое семейство, наблюдаемое семейство, независимая разметка, счётчики потерь, состояние штатного наблюдателя и итоговый каталог. [Матрица](windows-telemetry-evaluation.md) |
| SCM, перезапуск, сбой тестового процесса, автозапуск, перезагрузка и потеря доступа к хранилищу | `sc.exe qc Fortress`, `sc.exe qsidtype Fortress`, `sc.exe qfailure Fortress`, журналы, ошибки IPC и целостность vault. Не менее пяти успешных гостевых перезагрузок после окончательных исправлений. [Проверка службы](windows-native.md) |
| Driver Verifier и File System Filter Verification | Сначала подтвердите дампы и точку восстановления. В отдельных проходах проверьте стандартный профиль для одного драйвера и минимальный профиль `verifier.exe /ruleclasses 5 37 /driver FortressAudit.sys` на Windows 11. Зафиксируйте `verifier /querysettings` и `verifier /query`, затем выполните `verifier /reset` и подтвердите штатный запуск гостя. |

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
