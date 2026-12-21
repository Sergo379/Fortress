# Установщик Windows x64

Штатный установщик собирает [сценарий PowerShell](../../scripts/build-windows-installer.ps1) с Inno Setup 7.1.1. [Состав, ACL и воспроизведение](../../docs/distribution.md#windows-exe)

[Сценарий приёмки](../../scripts/check-windows-installation.ps1) проверяет на чистом стенде регистрацию, восстановление SCM, переустановку и сохранение файлов состояния при удалении. Исторический [скрипт регистрации](../../scripts/fortress-service-windows.ps1) используется для отдельного стенда разработки.
