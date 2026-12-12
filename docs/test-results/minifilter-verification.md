# Нативная приёмка FortressAudit

Статус — заблокирована. Хостовый `Get-VM -Name FORTRESS-WIN` завершился отказом в доступе к Hyper-V как в песочнице, так и с разрешённым запуском команды вне неё. PowerShell Direct не начат. Проверенные данные о гостевой системе, контрольных точках, настройках загрузки и Verifier отсутствуют. MSBuild в Debug и Release вернул MSB8020. `InfVerif`, CAT и test-signing ожидают WDK.

## Подготовка гостя

1. В Windows PowerShell с правом управления Hyper-V выполните команды ниже на хосте. Сверьте ID, Generation 2, состояние Running, свободное место хоста и существующие контрольные точки. Введите учётные данные гостя в штатном диалоге Windows. При отказе остановите процедуру. [PowerShell Direct](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/powershell-direct)

   ~~~powershell
   Get-VM -Name 'FORTRESS-WIN' | Format-List Name,Id,Generation,State
   Get-VMSnapshot -VMName 'FORTRESS-WIN'
   $inventory = & .\scripts\fortress-minifilter-lab.ps1 -Action InspectVm
   $inventory | Format-List
   $inventory.Guest | Format-List
   ~~~

2. До системных изменений сохраните чистую контрольную точку. Имя будет проверено скриптом. Дополнительные точки создавайте перед изменением режима подписи, первым драйверным испытанием, Verifier и проверкой автозапуска. Повторно проверяйте ID перед изменениями после разрыва сеанса. [Контрольные точки Hyper-V](https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/user-guide/checkpoints)

   ~~~powershell
   $vm = Get-VM -Id $inventory.VmId
   if ($vm.Name -cne 'FORTRESS-WIN' -or $vm.Generation -ne 2) { throw 'Wrong VM' }
   Checkpoint-VM -VM $vm -SnapshotName 'FORTRESS-9.3-Clean-Baseline'
   Get-VMSnapshot -VM $vm
   ~~~

3. Запишите фактические редакцию, номер и канал Windows 11, архитектуру AMD64, FltMgr, Secure Boot, VBS/HVCI, действующий статус тестовой подписи, vCPU, RAM и размер синтетического диска. Для варианта Insider добавьте обязательный повтор на поддерживаемом стабильном выпуске. Изменения Secure Boot, VBS/HVCI, сертификатов гостя и TESTSIGNING требуют согласования. Для тестового пакета воспользуйтесь одобренным маршрутом подписи SHA‑256. Закрытый ключ остаётся вне проекта и гостевой рабочей копии. Подписывать SYS следует до создания CAT, затем подписывается CAT. Проверьте подпись CAT, подписанный SYS и членство INF и SYS в CAT. [Тестовая подпись](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/test-signing) · [Проверка](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/verifying-the-test-signature)
4. После подготовки пакета и проверки выбранного altitude создайте вторую контрольную точку и выполните Stage. Скрипт проверяет подписанный каталог и SHA‑256 всех трёх файлов в госте до PnPUtil.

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
| `fltmc filters`, `fltmc volumes`, `fltmc load FortressAudit`, `fltmc attach FortressAudit X:`, `fltmc instances FortressAudit`, `fltmc unload FortressAudit` | Вывод и коды завершения. Поменяйте X: на выделенный гостевой том. Подтвердите 20 полных циклов загрузки и выгрузки: часть при активном I/O и открытом порте. |
| SDK-клиент в SYSTEM, штатная служба в LocalService с SID Fortress, отдельные обычный пользователь и администратор без service SID | Допуск только первых двух токенов, отсутствие доступа GUI/CLI к порту, отказ второму соединению. Отключение службы, освобождение слотов, новый generation после подключения. |
| Неверные версия, формат и размер сообщений, повторное SCOPE, сообщения неизвестного типа, устаревшее поколение READ | Ожидаемый код отказа, сохранение прежней области и нормальной работы I/O. Вызовы проводятся только локальным клиентом тестового порта в госте. |
| Файловые операции, перегрузка, реконнект и сверка | Ожидаемое семейство, наблюдаемое семейство, независимая разметка, счётчики потерь, состояние штатного наблюдателя и итоговый каталог. [Матрица](windows-telemetry-evaluation.md) |
| SCM, перезапуск, сбой тестового процесса, автозапуск, перезагрузка и потеря доступа к хранилищу | `sc.exe qc Fortress`, `sc.exe qsidtype Fortress`, `sc.exe qfailure Fortress`, журналы, ошибки IPC и целостность vault. Не менее пяти успешных гостевых перезагрузок после окончательных исправлений. [Проверка службы](windows-native.md) |
| Driver Verifier и File System Filter Verification | Сначала подтвердите дампы и точку восстановления. В отдельных проходах проверьте стандартный профиль для одного драйвера и минимальный профиль `verifier.exe /ruleclasses 5 37 /driver FortressAudit.sys` на Windows 11. Зафиксируйте `verifier /querysettings` и `verifier /query`, затем выполните `verifier /reset` и подтвердите штатный запуск гостя. |

При отказе сохранить журналы System, CodeIntegrity, SetupAPI, WPR/ETW и доступные дампы за пределами Git. Зафиксировать bugcheck и стек. При необходимости после согласования применить проверенную контрольную точку, сохранив полезное состояние, где это возможно. После завершения проверить статус службы и драйвера и действующую политику подписи. При удалении пакета передать скрипту `-Action Remove -DedicatedVm -ExpectedVmId $inventory.VmId -PublishedInf oemNN.inf` с реальным опубликованным INF Fortress. [Verifier](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/verifier-command-line) · [File System Filter Verification](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/file-system-filter-verification)
