# Ручная приёмка окна Fortress

В первом PowerShell создайте отдельные временные каталоги и отметьте исходные контрольные суммы:

~~~powershell
$root = Join-Path ([IO.Path]::GetTempPath()) ("fortress-visible-" + [guid]::NewGuid())
$source = New-Item -ItemType Directory -Path (Join-Path $root 'examples') -Force
Set-Content -Path (Join-Path $source 'single.txt') -Value 'Fortress visible acceptance'
Set-Content -Path (Join-Path $source 'neighbour.txt') -Value 'An unchanged neighbour'
$reference = (Get-FileHash (Join-Path $source 'single.txt') -Algorithm SHA256).Hash
$neighbour = (Get-FileHash (Join-Path $source 'neighbour.txt') -Algorithm SHA256).Hash
$source.FullName
cargo run --locked -p fortress-service -- run --state-dir (Join-Path $root 'state') --endpoint stage7-visible --owner-control
~~~

Во втором PowerShell укажите `$env:FORTRESS_ENDPOINT='stage7-visible'` и выполните `cargo run --locked -p fortress-gui`. В мастере задайте отдельный тестовый пароль от 16 байт UTF-8 и выйдите из сеанса. Войдите через видимую форму со свежим вводом пароля. Добавьте выведенный каталог, дождитесь завершённой копии, откройте точку и выделите только `single.txt`. Укажите относительный подкаталог `verified`, просмотрите план с одним файлом и подтвердите запуск. Дождитесь завершения задания.

Проверьте SHA-256 `verified/single.txt` по исходной контрольной сумме. Убедитесь, что `neighbour.txt` совпадает с прежней контрольной суммой и `verified/neighbour.txt` отсутствует. Завершите сеанс и проверьте, что защищённая операция вновь требует входа.

Для проверки DPI повторите запуск в Windows при 100%, 125%, 150%, 175% и 200%. На каждом масштабе проверьте обычный, компактный и развёрнутый режимы, обязательные подписи действий, выпадающие списки и длинные строки RU/EN. Для изолированной проверки масштабирования Slint используйте переменную `SLINT_SCALE_FACTOR` со значениями 1, 1.25, 1.5, 1.75 и 2. Это отдельная проверка рендеринга приложения. Проверка системных настроек DPI выполняется в реальном Windows-сеансе.
