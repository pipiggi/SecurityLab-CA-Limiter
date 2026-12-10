param([switch]$Undo, [ValidateSet('Chrome','Edge','Brave','Firefox')][string]$Browser = 'Chrome', [switch]$NoOpen, [switch]$ChooseBrowser)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
if ($ChooseBrowser -and -not $PSBoundParameters.ContainsKey('Browser')) {
    Write-Host 'Выберите браузер'
    Write-Host '1 — Google Chrome    2 — Microsoft Edge    3 — Brave'
    Write-Host '4 — Firefox (отдельный профиль)    0 — Выход'
    & "$env:SystemRoot\System32\choice.exe" /C 12340 /N
    switch ($LASTEXITCODE) {
        1 { $Browser = 'Chrome' }
        2 { $Browser = 'Edge' }
        3 { $Browser = 'Brave' }
        4 { $Browser = 'Firefox' }
        5 { exit 0 }
        0 { exit 0 }
        default { Write-Host 'Не удалось прочитать выбор браузера.'; exit 1 }
    }
}
if ($Browser -eq 'Firefox') {
    & (Join-Path $PSScriptRoot 'firefox\Start-Firefox.ps1') -Undo:$Undo -NoOpen:$NoOpen
    exit $LASTEXITCODE
}
$targets = @{
    Chrome = @('Google\Chrome', 'Google\Chrome\Application\chrome.exe', 'chrome://policy', 132)
    Edge   = @('Microsoft\Edge', 'Microsoft\Edge\Application\msedge.exe', 'edge://policy', 133)
    Brave  = @('BraveSoftware\Brave', 'BraveSoftware\Brave-Browser\Application\brave.exe', 'brave://policy', 132)
}
$target = $targets[$Browser]
$subpath = 'Software\Policies\' + $target[0]
$regPath = 'HKCU:\' + $subpath
$names = @('CACertificatesWithConstraints','CAPlatformIntegrationEnabled')
$stateDir = Join-Path $env:LOCALAPPDATA 'SecurityLab-CA-Limiter'
if ($Browser -ne 'Chrome') { $stateDir = Join-Path $stateDir $Browser }
$stateFile = Join-Path $stateDir 'rollback.json'
$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'config/policy.json') -Raw | ConvertFrom-Json
$version = (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'VERSION') -Raw).Trim()

function Read-Value($Path, $Name) {
    if (Test-Path -LiteralPath $Path) {
        $key = Get-Item -LiteralPath $Path
        if ($key.GetValueNames() -contains $Name) { return $key.GetValue($Name) }
    }
    return $null
}
function Open-Policy($Chrome) {
    try { Start-Process -FilePath $Chrome -ArgumentList $target[2] } catch { Write-Host ('Откройте ' + $target[2]) }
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
function Get-BrowserExecutable {
    $roots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA)
    foreach ($r in $roots) {
        if ($r) {
            $candidate = Join-Path $r $target[1]
            if (Test-Path -LiteralPath $candidate) { return $candidate }
        }
    }
    throw "$Browser не найден в стандартных каталогах."
}
function Get-RootCertificate {
    $file = Join-Path $PSScriptRoot 'config/root.pem'
    $pem = [IO.File]::ReadAllText($file)
    $der = [Convert]::FromBase64String(($pem -replace '-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s',''))
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $hash = [BitConverter]::ToString($sha.ComputeHash($der)).Replace('-','')
        if ($hash -cne $config.sha256) { throw 'SHA-256 не совпадает. Сертификат не принят.' }
        return [Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$der)
    } finally { $sha.Dispose() }
}
try {
    if ($Undo) {
        if (!(Test-Path -LiteralPath $stateFile)) { throw "Нет данных для отката $Browser." }
        $state = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json
        Restore-OwnValues $state
        Write-Host 'Добавленные скриптом параметры удалены. Перезапустите браузер.' -ForegroundColor Green
        exit 0
    }
    $chrome = Get-BrowserExecutable
    if ((Get-Item -LiteralPath $chrome).VersionInfo.FileMajorPart -lt $target[3]) { throw "$Browser требует версию Chromium $($target[3]) или новее." }
    if (Test-Path -LiteralPath $stateFile) { throw 'Настройка уже выполнялась. Сначала запустите Undo.cmd для выбранного браузера.' }
    if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) { throw 'Компьютер входит в домен. Обратитесь к администратору.' }
    # Do not replace existing certificate policies, including registry subkey forms.
    $checkNames = @('CACertificates','CACertificatesWithConstraints','CAPlatformIntegrationEnabled','CADistrustedCertificates','CAHintCertificates','ChromeRootStoreEnabled','CACertificateManagementAllowed')
    foreach ($path in @($regPath,("HKLM:\$subpath"),("HKLM:\Software\WOW6432Node\Policies\" + $target[0]))) {
        foreach ($p in @($path, (Join-Path $path 'Recommended'))) {
            foreach ($n in $checkNames) {
                if ($null -ne (Read-Value $p $n) -or (Test-Path -LiteralPath (Join-Path $p $n))) { throw "Обнаружена существующая политика $n. Изменения не внесены." }
            }
        }
    }
    Write-Host "SecurityLab CA Limiter $version / $Browser" -ForegroundColor Cyan
    Write-Host "Настройка применяется к $Browser текущего пользователя Windows."
    Write-Host "ВНИМАНИЕ: $Browser перестанет использовать ВСЕ дополнительные системные CA,"
    Write-Host 'включая сертификаты антивирусов, локальных серверов и организаций.'
    Write-Host 'Сами сертификаты Windows не удаляются. Другие приложения не защищены.'
    if ($Browser -eq 'Edge') { Write-Host 'Microsoft исключает профили с личной учётной записью Microsoft из области этих политик.' }
    Write-Host 'Проверьте ранее импортированные сертификаты Минцифры в браузере:'
    Write-Host 'проверьте отсутствие неограниченного доверия во всех профилях.'
    Write-Host 'Не применяйте на корпоративном или управляемом устройстве.'
    Write-Host ''
    $inputDomains = Read-Host 'Домены через пробел (Enter = ru su xn--p1ai)'
    if ([string]::IsNullOrWhiteSpace($inputDomains)) { $inputDomains = $config.default_dns -join ' ' }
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
    $entry = @{certificate=[Convert]::ToBase64String($cert.RawData); constraints=@{permitted_dns_names=@($domains); permitted_cidrs=@($config.permitted_cidrs)}}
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
    Write-Host "Перезапустите $Browser, откройте $($target[2]) и обновите политики."
    Write-Host 'Проверьте статус OK обеих политик и CAPlatformIntegrationEnabled = false.'
    Write-Host 'В хранилищах браузера проверьте отсутствие неограниченного доверия НУЦ.'
    Write-Host 'Проверьте нужные сайты. При проблемах запустите Undo.cmd для выбранного браузера.'
    if (!$NoOpen) { Open-Policy $chrome }
} catch {
    Write-Host ('Ошибка: ' + $_.Exception.Message) -ForegroundColor Red
    exit 1
}
