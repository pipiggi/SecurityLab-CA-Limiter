param([switch]$Undo, [switch]$NoOpen)
$ErrorActionPreference = 'Stop'
$parent = Join-Path $env:LOCALAPPDATA 'SecurityLab-CA-Limiter\Firefox'
$profile = Join-Path $parent 'Profile'
$marker = 'securitylab-profile-v1'
try {
    $exe = $null
    foreach ($dir in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA)) {
        if ($dir) {
            $candidate = Join-Path $dir 'Mozilla Firefox\firefox.exe'
            if (Test-Path -LiteralPath $candidate -PathType Leaf) { $exe = $candidate; break }
        }
    }
    if (!$exe) {
        $exe = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\firefox.exe'
        if (!(Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Firefox не найден.' }
    }
    if (Test-Path -LiteralPath $profile) {
        if (!(Test-Path -LiteralPath (Join-Path $profile $marker) -PathType Leaf)) {
            throw "Каталог уже занят другим профилем: $profile"
        }
    } elseif ($Undo) {
        throw 'Отдельный профиль Firefox ещё не создан.'
    } else {
        Write-Host 'В отдельном профиле Firefox корень Минцифры будет доверен для ВСЕХ сайтов этого профиля.'
        if ((Read-Host 'Создать профиль? Введите YES') -cne 'YES') { exit 0 }
        $configDir = Join-Path (Split-Path $PSScriptRoot) 'config'
        $cfg = Get-Content -Raw -LiteralPath (Join-Path $configDir 'policy.json') | ConvertFrom-Json
        [IO.Directory]::CreateDirectory($parent) | Out-Null
        $stage = Join-Path $parent ([guid]::NewGuid().ToString())
        [IO.Directory]::CreateDirectory($stage) | Out-Null
        try {
            $db = Join-Path $stage 'cert9.db'
            [IO.File]::Copy((Join-Path $PSScriptRoot 'cert9.db'), $db)
            $sha = [Security.Cryptography.SHA256]::Create()
            try {
                $digest = [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($db))).Replace('-','')
            } finally { $sha.Dispose() }
            if ($digest -cne $cfg.firefox_seed_sha256) {
                throw 'Отпечаток базы сертификатов Firefox не совпал.'
            }
            [IO.File]::WriteAllText((Join-Path $stage $marker), '')
            [IO.Directory]::Move($stage, $profile)
        } finally {
            if ([IO.Directory]::Exists($stage)) {
                foreach ($name in @('cert9.db', $marker)) { [IO.File]::Delete((Join-Path $stage $name)) }
                [IO.Directory]::Delete($stage)
            }
        }
    }
    Write-Host "Отдельный профиль Firefox: $profile"
    $page = 'about:blank'
    if ($Undo) {
        Write-Host 'В этом профиле откройте «Просмотр сертификатов» → «Центры сертификации».'
        Write-Host 'Выберите Russian Trusted Root CA и нажмите «Удалить или не доверять».'
        $page = 'about:preferences#privacy'
    }
    if (!$NoOpen) { Start-Process -FilePath $exe -ArgumentList ('-no-remote -profile "{0}" {1}' -f $profile, $page) }
    exit 0
} catch {
    Write-Host "Ошибка: $_" -ForegroundColor Red
    exit 1
}
