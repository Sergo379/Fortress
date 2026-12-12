# Нативная приёмка FortressAudit

На контрольной точке 9.3 хостовый `Get-VM -Name FORTRESS-WIN` вернул отказ и вне файловой песочницы. Владелец подтвердил PowerShell Direct из административного Windows PowerShell на SERJ под гостевой учётной записью `FORTRESS-WIN\FortressTest`. Повтор из текущего токена Codex снова получил отказ. Гостевая инвентаризация и испытания выполняются из административного окна оператора.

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
   $vm = Get-VM -Id $inventory.VmId
   if ($vm.Name -cne 'FORTRESS-WIN' -or $vm.Generation -ne 2) { throw 'Wrong VM' }
   Checkpoint-VM -VM $vm -SnapshotName 'FORTRESS-9.3-Clean-Baseline'
   Get-VMSnapshot -VM $vm
   ~~~

3. Запишите фактические редакцию, номер и канал Windows 11, архитектуру AMD64, FltMgr, Secure Boot, VBS/HVCI, действующий статус тестовой подписи, vCPU, RAM и размер синтетического диска. Для варианта Insider добавьте обязательный повтор на поддерживаемом стабильном выпуске. Изменения Secure Boot, VBS/HVCI, сертификатов гостя и TESTSIGNING требуют согласования. Для тестового пакета воспользуйтесь одобренным маршрутом подписи SHA‑256. Закрытый ключ остаётся вне проекта и гостевой рабочей копии. Подписывать SYS следует до создания CAT, затем подписывается CAT. Проверьте подпись CAT, подписанный SYS и членство INF и SYS в CAT. [Тестовая подпись](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/test-signing) · [Проверка](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/verifying-the-test-signature)
4. Для Windows 11 24H2 и новее используйте схему `24H2`. Её проверили через `InfVerif /w`, а `Inf2Cat /os:10_GE_X64` создал неподписанный CAT без ошибок и предупреждений. Схема `Legacy` прошла `InfVerif /u`; текущий режим `/w` отклоняет штатное для старых Windows размещение `Instances` вне `Parameters`. Подготовьте подписанную копию с выбранным altitude. После встраивания подписи в SYS сформируйте CAT заново.
5. После подготовки пакета и проверки выбранного altitude создайте вторую контрольную точку и выполните Stage. Скрипт проверяет подписанный каталог и SHA‑256 всех трёх файлов в госте до PnPUtil.

   ~~~powershell
   Checkpoint-VM -VM $vm -SnapshotName 'FORTRESS-9.3-Before-Driver'
   Get-VMSnapshot -VM $vm
   & .\scripts\fortress-minifilter-lab.ps1 -Action Stage -DedicatedVm `
       -ExpectedVmId $inventory.VmId -Package '<каталог подписанного пакета>'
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
