# SecurityLab CA Limiter

Ограничение доверия к корневому RSA-сертификату Минцифры в Chrome, Edge и Brave с помощью политик браузера. Проект [SecurityLab.ru](https://www.securitylab.ru/).

**Версия 0.5.1** · [История версий](CHANGELOG.md)

| Платформа | Как установить |
|---|---|
| Windows | Распаковать ZIP и запустить `Setup.cmd` для Chrome, Edge или Brave. |
| macOS | Выбрать [профиль](profiles/macos) для Chrome, Edge или Brave. |
| Linux | Установить политики для Chrome или Brave через `ca_limiter.py`. |

[Установка и откат на Linux и macOS](docs/platforms.md).

## Windows: Chrome, Edge и Brave

Команда Setup.cmd без аргументов выбирает Chrome. В терминале из распакованной папки используйте .\Setup.cmd -Browser Edge или .\Setup.cmd -Browser Brave. Для отката передайте тот же -Browser в .\Undo.cmd. Для каждого браузера откройте его страницу правил (chrome://policy, edge://policy либо brave://policy) и нажмите «Повторно загрузить правила». Проверьте статус OK обеих политик и значение false у CAPlatformIntegrationEnabled. Edge требует версию 133+ и профиль без входа с личной учётной записью Microsoft. Для Chrome и Brave требуется Chromium 132+.

## Требования для Windows

Windows 10/11, Windows PowerShell 5.1, Google Chrome 132 или новее. Фактическая доступность политик зависит от версии браузера и способа управления устройством. Не используйте на корпоративных или управляемых компьютерах.

## Запуск

1. [Скачайте ZIP](https://github.com/pipiggi/SecurityLab-CA-Limiter/archive/refs/heads/main.zip) и распакуйте его.
2. Изучите исходный код [CA-Limiter.ps1](CA-Limiter.ps1).
3. Запустите **Setup.cmd** от обычного пользователя.
4. Укажите нужные DNS-суффиксы (предпочтительно конкретные домены). По умолчанию: ru, su, xn--p1ai (.рф). Подтвердите вводом YES.
5. Перезапустите Chrome. На странице chrome://policy обновите политики, проверьте их статус и значение CAPlatformIntegrationEnabled = false. Проверьте отсутствие неограниченного доверия НУЦ в chrome://certificate-manager во всех профилях.

Если возникли проблемы, запустите **Undo.cmd** и перезапустите браузер. Скрипт удаляет только созданные им значения, если они не изменились после установки.

## Как работает

- Проверяет SHA-256 корневого сертификата по закреплённому отпечатку.
- Настраивает CACertificatesWithConstraints и CAPlatformIntegrationEnabled в реестре текущего пользователя.
- Ограничивает доверие DNS-суффиксами и двумя IP-адресами из диапазонов для документации.
- Проверяет наличие ряда конфликтующих политик, сохраняет состояние для отката.

## Ограничения

Отключение интеграции с системным хранилищем затрагивает все дополнительные системные CA в Chrome, включая корпоративные и антивирусные. Сертификаты Windows не удаляются; остальные браузеры и программы не защищены. Скрипт не обнаруживает автоматически все облачные политики и ранее импортированные в Chrome сертификаты. Запись в реестр не доказывает применение политики или отсутствие альтернативной доверенной цепочки. При замене корня потребуется обновление утилиты. Два разрешённых документационных IP-адреса не являются абсолютным запретом всех IP.

Перед использованием прочитайте [полную инструкцию](README.txt).

## Документация

- [CACertificatesWithConstraints](https://chromeenterprise.google/policies/?policy=CACertificatesWithConstraints)
- [CAPlatformIntegrationEnabled](https://chromeenterprise.google/policies/?policy=CAPlatformIntegrationEnabled)
- [Сертификаты Госуслуг](https://www.gosuslugi.ru/crt)

Лицензия: см. [LICENSE](LICENSE).
