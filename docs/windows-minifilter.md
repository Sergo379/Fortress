# Windows Minifilter

В `drivers/windows` находится стендовый FortressAudit, проект WDK, шаблон INF и клиент Filter Manager. Проект ориентирован на x64. Ядерный адаптер регистрирует callbacks только для локального NTFS. В INF подавлено автоматическое подключение к томам. Для стенда используется ручное подключение к выделенному тестовому тому из VM.

| Событие | Счётчик аудита в исходнике |
| --- | --- |
| IRP_MJ_CREATE | Успешное завершение запроса открытия с доступом на запись |
| IRP_MJ_WRITE | Успешное завершение пользовательского IRP вне paging I/O |
| IRP_MJ_SET_INFORMATION | Изменение конца файла или размещения, переименование, операция disposition |
| Переименование за пределы области | Отдельный счётчик при успешном разрешении нормализованного назначения |

Pre callback проверяет тип IRP, режим инициатора, доступность PID, IRQL и срок действия области. Область сравнивается по нормализованному пути с границей компонента. Post callback считает только завершённые операции без STATUS_REPARSE. Область включает потомков одного NT-пути, который стендовый клиент загрузил в драйвер. При исчезновении клиента или истечении срока область сбрасывается либо перестаёт учитываться. Счётчик disposition означает завершённый запрос изменения атрибута удаления. Полное удаление файла может произойти позже.

Порт `\FortressAuditV1` допускает одно подключение с токеном SYSTEM или SID `NT SERVICE\Fortress`. Рукопожатие версии 1 и сообщения проверяют формат, размеры и срок области. В callback отсутствует ожидание клиентского решения, очередь и передача сырых путей. Флаг службы `--kernel-audit DIRECTORY_UUID` включает короткие выборки счётчиков одного зарегистрированного каталога. Клиент открывает каталог с проверкой компонентов, передаёт имя NT из открытого дескриптора, держит область около 600 мс и закрывает порт. Родительский процесс ограничивает дочернюю проверку четырьмя секундами и повторяет её с паузой. Код проверен на стороне SDK и IPC без подключённого драйвера. [План нативных проверок](test-results/windows-native.md)

Политика драйвера — аудит. Для превентивного применения предстоит проверить идентичность корня и объектов на томе, альтернативные имена, hard links, reparse points, различие регистра, memory-mapped I/O, cached и paging I/O, уже открытые дескрипторы, системные операции и поддерживаемые файловые системы. В исходнике отсутствуют правила отказа. [Операции Filter Manager](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/filtering-i-o-operations-in-a-minifilter-driver) · [Порты](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fltkernel/nf-fltkernel-fltcreatecommunicationport)

## Сборка и стенд

1. В выделенной Windows VM подготовить совместимые Visual Studio, SDK и WDK. Собрать `msbuild drivers/windows/FortressAudit.vcxproj /p:Configuration=Release /p:Platform=x64`. Клиент собирается SDK командой `cl /W4 /WX drivers/windows/fortress_audit_probe.c FltLib.lib`.
2. Получить выделенный Microsoft altitude и сформировать INF через `scripts/fortress-minifilter-lab.ps1 -Action PrepareInf`. Выбрать схему `24H2` или `Legacy` для целевой ОС. Создать каталог и CAT средствами WDK и провести применимые проверки INF, подписи и пакета. [INF](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/creating-an-inf-file-for-a-minifilter-driver) · [Altitude](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/load-order-groups-and-altitudes-for-minifilter-drivers)
3. Проверить вычисленный хеш, подпись и опубликованный INF. В согласованной VM использовать `-Action Stage -DedicatedVm`. Вручную загрузить фильтр и подключить к синтетическому тому. Запустить probe от LocalSystem для нормализованной тестовой директории. Проверить отказ от обычного клиента, несовместимую версию, каждую операцию, границы директорий, потерю соединения и появление нового клиента.
4. Испытать нагрузку, остановку клиента, выгрузку, перезагрузку и восстановление после отказа. Использовать Driver Verifier только на выделенной VM. Снять ETW/WPR, задержки операций, память ядра, CPU и число запросов к порту. Удалить проверенный пакет через `-Action Remove -PublishedInf oemNN.inf -DedicatedVm`.

На текущем хосте SDK собрал клиент. MSBuild вернул MSB8020 из-за отсутствия WindowsKernelModeDriver10.0. Сборка SYS, установка, измерения ядра и проверка подписи пока отсутствуют. Для производственного распространения требуется подпись Microsoft по применимому маршруту Hardware Dashboard. [WDK](https://learn.microsoft.com/en-us/windows-hardware/drivers/download-the-wdk) · [Подписание](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/driver-signing)
