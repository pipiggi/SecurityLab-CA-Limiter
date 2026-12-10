param([switch]$Undo)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$regPath = 'HKCU:\Software\Policies\Google\Chrome'
$names = @('CACertificatesWithConstraints','CAPlatformIntegrationEnabled')
$stateDir = Join-Path $env:LOCALAPPDATA 'SecurityLab-CA-Limiter'
$stateFile = Join-Path $stateDir 'rollback.json'
$url = 'https://gu-st.ru/content/lending/russian_trusted_root_ca_pem.crt'
$pin = 'D26D2D0231B7C39F92CC738512BA54103519E4405D68B5BD703E9788CA8ECF31'

function Read-Value($Path, $Name) {
    if (Test-Path -LiteralPath $Path) {
        $key = Get-Item -LiteralPath $Path
        if ($key.GetValueNames() -contains $Name) { return $key.GetValue($Name) }
    }
    return $null
}
function Open-Policy($Chrome) {
    try { Start-Process -FilePath $Chrome -ArgumentList 'chrome://policy' } catch { Write-Host 'Откройте chrome://policy вручную.' }
}
function Restore-OwnValues($State) {
    $expected = @{'CACertificatesWithConstraints' = [string]$State.Json; 'CAPlatformIntegrationEnabled' = 0}
    # Never overwrite values changed by someone else after installation.
    foreach ($n in $names) {
        $v = Read-Value $regPath $n
        if ($null -ne $v -and $v -cne $expected[$n]) { throw "Параметр $n был изменён. Автоматический откат остановлен." }
    }
    foreach ($n in $names) {
        if ($null -ne (Read-Value $regPath $n)) { Remove-ItemProperty -LiteralPath $regPath -Name $n }
    }
    Remove-Item -LiteralPath $stateFile
}
function Get-Chrome {
    $roots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA)
    foreach ($r in $roots) {
        if ($r) {
            $candidate = Join-Path $r 'Google\Chrome\Application\chrome.exe'
            if (Test-Path -LiteralPath $candidate) { return $candidate }
        }
    }
    throw 'Google Chrome не найден в стандартных каталогах.'
}
function Get-RootCertificate {
    # First reuse a copy already installed in Windows, but only if its DER hash matches.
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        foreach ($store in @('Cert:\CurrentUser\Root','Cert:\LocalMachine\Root')) {
            foreach ($c in (Get-ChildItem -Path $store)) {
                $hash = [BitConverter]::ToString($sha.ComputeHash($c.RawData)).Replace('-','')
                if ($hash -eq $pin) { return $c }
            }
        }
        $tmp = [IO.Path]::GetTempFileName()
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri $url -UseBasicParsing -OutFile $tmp -TimeoutSec 30 -MaximumRedirection 0
            $bytes = [IO.File]::ReadAllBytes($tmp)
            if ($bytes.Length -gt 65536) { throw 'Неожиданный размер файла сертификата.' }
            $text = [Text.Encoding]::ASCII.GetString($bytes)
            if ($text -match '(?s)-----BEGIN CERTIFICATE-----\s*(.*?)\s*-----END CERTIFICATE-----') {
                $bytes = [Convert]::FromBase64String(($Matches[1] -replace '\s',''))
            }
            $hash = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','')
            if ($hash -ne $pin) { throw 'SHA-256 не совпадает. Сертификат не принят.' }
            return [Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$bytes)
        } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    } finally { $sha.Dispose() }
}
try {
    if ($Undo) {
        if (!(Test-Path -LiteralPath $stateFile)) { throw 'Нет данных для отката.' }
        $state = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json
        Restore-OwnValues $state
        Write-Host 'Добавленные скриптом параметры удалены. Перезапустите Chrome.' -ForegroundColor Green
        exit 0
    }
    $chrome = Get-Chrome
    if ((Get-Item -LiteralPath $chrome).VersionInfo.FileMajorPart -lt 132) { throw 'Нужен Chrome 132 или новее. Обновите браузер.' }
    if (Test-Path -LiteralPath $stateFile) { throw 'Настройка уже выполнялась. Сначала запустите Undo.cmd.' }
    if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) { throw 'Компьютер входит в домен. Обратитесь к администратору.' }
    # Do not replace existing certificate policies, including registry subkey forms.
    $checkNames = @('CACertificates','CACertificatesWithConstraints','CAPlatformIntegrationEnabled','CADistrustedCertificates','CAHintCertificates','ChromeRootStoreEnabled','CACertificateManagementAllowed')
    foreach ($path in @($regPath,'HKLM:\Software\Policies\Google\Chrome','HKLM:\Software\WOW6432Node\Policies\Google\Chrome')) {
        foreach ($p in @($path, (Join-Path $path 'Recommended'))) {
            foreach ($n in $checkNames) {
                if ($null -ne (Read-Value $p $n) -or (Test-Path -LiteralPath (Join-Path $p $n))) { throw "Обнаружена существующая политика $n. Изменения не внесены." }
            }
        }
    }
    Write-Host 'SecurityLab CA Limiter - предварительная версия' -ForegroundColor Cyan
    Write-Host 'Настройка применяется к Chrome текущего пользователя, а не ко всей Windows.'
    Write-Host 'ВНИМАНИЕ: Chrome перестанет использовать ВСЕ дополнительные системные CA,'
    Write-Host 'включая сертификаты антивирусов, локальных серверов и организаций.'
    Write-Host 'Сами сертификаты Windows не удаляются. Другие приложения не защищены.'
    Write-Host 'Если ранее вручную импортировали CA Минцифры в сам Chrome, удалите такие'
    Write-Host 'неограниченные записи через chrome://certificate-manager во всех профилях.'
    Write-Host 'Не применяйте на корпоративном или управляемом устройстве.'
    Write-Host ''
    $inputDomains = Read-Host 'Домены через пробел (Enter = ru su xn--p1ai)'
    if ([string]::IsNullOrWhiteSpace($inputDomains)) { $inputDomains = 'ru su xn--p1ai' }
    $idn = [Globalization.IdnMapping]::new()
    $domains = @($inputDomains.Trim() -split '[\s,;]+' | ForEach-Object {
        $d = $idn.GetAscii($_.TrimEnd('.')).ToLowerInvariant()
        if ($d.Length -gt 253 -or $d -notmatch '^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$') { throw "Некорректный домен: $_" }
        $d
    } | Sort-Object -Unique)
    if ($domains.Count -eq 0) { throw 'Список доменов пуст.' }
    Write-Host ('Разрешённые DNS-суффиксы: ' + ($domains -join ', '))
    Write-Host 'Подключения по IP ограничены двумя адресами из диапазонов для документации.'
    if ((Read-Host 'Применить настройки? Введите YES для подтверждения') -cne 'YES') { Write-Host 'Отменено. Изменений нет.'; exit 0 }
    $cert = Get-RootCertificate
    if ($cert.NotBefore -gt (Get-Date) -or $cert.NotAfter -lt (Get-Date)) { throw 'Сертификат вне срока действия.' }
    $entry = @{certificate=[Convert]::ToBase64String($cert.RawData); constraints=@{permitted_dns_names=@($domains); permitted_cidrs=@('192.0.2.1/32','2001:db8::1/128')}}
    $json = ConvertTo-Json -InputObject @($entry) -Depth 6 -Compress
    # The affected values did not exist. Record intended values before writing.
    New-Item -Path $stateDir -ItemType Directory -Force | Out-Null
    @{Json=$json; Created=(Get-Date).ToString('o')} | ConvertTo-Json | Set-Content -LiteralPath $stateFile -Encoding UTF8
    try {
        if (!(Test-Path -LiteralPath $regPath)) { New-Item -Path $regPath -Force | Out-Null }
        New-ItemProperty -LiteralPath $regPath -Name $names[0] -PropertyType String -Value $json | Out-Null
        New-ItemProperty -LiteralPath $regPath -Name $names[1] -PropertyType DWord -Value 0 | Out-Null
        if ((Read-Value $regPath $names[0]) -cne $json -or (Read-Value $regPath $names[1]) -ne 0) { throw 'Проверка записи не пройдена.' }
    } catch {
        $msg = $_.Exception.Message
        try { Restore-OwnValues (Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json) } catch { Write-Warning "Не удалось выполнить откат: $_" }
        throw $msg
    }
    Write-Host 'Политики записаны в реестр. Это НЕ подтверждение фактической защиты.' -ForegroundColor Green
    Write-Host 'Перезапустите Chrome, откройте chrome://policy, нажмите обновление политик.'
    Write-Host 'Проверьте статус OK обеих политик и CAPlatformIntegrationEnabled = false.'
    Write-Host 'В chrome://certificate-manager проверьте отсутствие неограниченного доверия НУЦ.'
    Write-Host 'Проверьте нужные сайты. При проблемах запустите Undo.cmd.'
    Open-Policy $chrome
} catch {
    Write-Host ('Ошибка: ' + $_.Exception.Message) -ForegroundColor Red
    exit 1
}
