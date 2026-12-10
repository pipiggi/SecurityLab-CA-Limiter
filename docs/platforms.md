# Установка и откат на других платформах

Программа настраивает доверие к одному RSA-корню внутри выбранного браузера. Выберите конкретные домены, которым нужно доверять. Готовые профили содержат широкие суффиксы `ru`, `su` и `xn--p1ai` (.рф). Разрешённые IP по умолчанию — 192.0.2.1 и 2001:db8::1. Отключение платформенной интеграции затрагивает все добавленные в ОС удостоверяющие центры для этого браузера.

## Linux

Для официальных настольных сборок Google Chrome и Brave и Python 3.9+. Команды выполняются из распакованного проекта. Они записывают обязательные политики для **всех пользователей выбранного браузера**. На управляемом устройстве изменения согласует его администратор. Представление в JSON можно проверить без привилегий.

```sh
python3 -I ca_limiter.py render --platform linux --browser chrome --domain example.ru --output preview.json
sudo python3 -I ca_limiter.py install --browser chrome --domain example.ru --yes
sudo python3 -I ca_limiter.py undo --browser chrome --yes
```

Для Brave укажите `--browser brave`. Каждый дополнительный суффикс задаётся отдельным `--domain`. Каталоги обязательных политик — `/etc/opt/chrome/policies/managed` и `/etc/brave/policies/managed`. При обнаружении конфликтующей настройки установка останавливается. Для отката утилита сверяет SHA-256 своего файла с записью в `/var/lib/securitylab-ca-limiter`. Варианты Snap, Flatpak и сторонние пакеты Chromium требуют отдельной проверки.

## macOS

Выберите профиль для [Chrome](../profiles/macos/chrome.mobileconfig), [Edge](../profiles/macos/edge.mobileconfig) или [Brave](../profiles/macos/brave.mobileconfig). Для собственного списка доменов сформируйте профиль на компьютере с Python 3.9+:

```sh
python3 -I ca_limiter.py render --platform macos --browser chrome --domain example.ru --output chrome-custom.mobileconfig
```

На личном Mac откройте файл, проверьте его содержимое и подтвердите установку в разделе профилей в Системных настройках. На управляемом Mac администратор может назначить его через MDM в канале пользователя. Имя профиля — SecurityLab CA Limiter с названием браузера. Перед установкой проверьте существующие профили и отсутствие политик управления сертификатами. Для отката удалите только этот профиль через те же настройки или через MDM. После установки и удаления перезапустите браузер и проверьте страницу правил. Профиль содержит управляемые настройки приложения, ключи для входа или полезная нагрузка системного корневого сертификата в него не входят.

## Проверка результата

Обновите правила на chrome://policy, edge://policy либо brave://policy. Сверьте статус и значение обеих политик, списки доменов/IP, отпечаток корня и отсутствие неограниченной копии этого корня в настройках сертификатов браузера. Повторите в каждом профиле, для которого требуется ограничение. После отката обе добавленные записи должны исчезнуть после обновления правил.

## Firefox и Safari

Политики Firefox Certificates / Install и ImportEnterpriseRoots добавляют доверие к корню. В рассмотренной документации Mozilla нет равнозначной настройки, привязывающей установленный корень к списку DNS-суффиксов и IP. Простая установка сертификата даёт более широкое доверие. Для Safari Apple описывает условия доверия SSL по имени хоста в Keychain. Это другой механизм с собственной областью применения. Для него нужны испытания на Mac с несколькими именами, IP и уже установленным корнем. Для этих двух браузеров данная версия не устанавливает правила.

[Политики Mozilla](https://mozilla.github.io/policy-templates/#certificates) · [Условия доверия Apple](https://developer.apple.com/documentation/security/ksectrustsettingspolicystring) · [Профили Chrome на macOS](https://support.google.com/chrome/a/answer/7550274) · [Политики Chrome на Linux](https://support.google.com/chrome/a/answer/9027408) · [Brave](https://support.brave.app/hc/en-us/articles/360039248271-Group-Policy) · [Ограничения Edge](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/cacertificateswithconstraints)
