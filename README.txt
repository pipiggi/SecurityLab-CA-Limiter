SecurityLab CA Limiter 0.5.1

Правила действуют в выбранном браузере на Windows, Linux или macOS. Установка и откат для Linux и macOS описаны в docs/platforms.md.

Windows: Chrome, Edge и Brave

Команда Setup.cmd без аргументов выбирает Chrome. В терминале из распакованной папки используйте .\Setup.cmd -Browser Edge или .\Setup.cmd -Browser Brave. Для отката передайте тот же -Browser в .\Undo.cmd. Для каждого браузера откройте его страницу правил (chrome://policy, edge://policy либо brave://policy) и нажмите «Повторно загрузить правила». Проверьте статус OK обеих политик и значение false у CAPlatformIntegrationEnabled. Edge требует версию 133+ и профиль без входа с личной учётной записью Microsoft. Для Chrome и Brave требуется Chromium 132+.

SecurityLab CA Limiter — предварительная версия
Windows 10/11, Google Chrome 132+, Windows PowerShell 5.1.

1. Распакуйте весь архив. Откройте CA-Limiter.ps1 в редакторе и проверьте исходный код.
2. Запустите Setup.cmd от обычного пользователя. Если PowerShell блокирует скачанный файл, после проверки исходника можно открыть свойства CA-Limiter.ps1 и снять блокировку файла, если доступно. Не отключайте корпоративные ограничения.
3. Укажите DNS-суффиксы нужных сайтов либо оставьте ru su xn--p1ai. Введите YES для подтверждения.
4. Перезапустите Chrome. На chrome://policy обновите политики и проверьте статус OK у CACertificatesWithConstraints и CAPlatformIntegrationEnabled (false). Проверьте отсутствие других неограниченных записей НУЦ в chrome://certificate-manager во всех профилях.
5. Для отмены запустите Undo.cmd. Откат удаляет только два значения, созданные утилитой, если их никто не изменил.

Утилита не удаляет сертификаты Windows и не защищает другие приложения. Отключает ВСЕ добавленные системные CA в Chrome, в том числе корпоративные и антивирусные. На управляемых устройствах не использовать. Учитывается лишь один известный RSA-корень НУЦ с SHA-256 D26D2D0231B7C39F92CC738512BA54103519E4405D68B5BD703E9788CA8ECF31. При ротации корня скрипт необходимо обновить. Прямые IP ограничены двумя адресами для документации, а не абсолютно запрещены. Не проверяет полный набор облачных политик или пользовательских CA Chrome автоматически. Запись реестра не гарантирует, что браузер применил настройки. Возможности применения локальной политики зависят от сборки и управления Chrome.

Источники:
https://chromeenterprise.google/policies/?policy=CACertificatesWithConstraints
https://chromeenterprise.google/policies/?policy=CAPlatformIntegrationEnabled
https://www.gosuslugi.ru/crt
https://pasw.ru/en/russian-trusted-ca/
https://tetiva.app/ru/blog/russian-trusted-root-ca

Скрипт PowerShell распространяется без цифровой подписи.
