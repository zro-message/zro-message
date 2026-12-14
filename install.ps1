# One-line PowerShell installer for zromessage (zrod.exe + zroctl.exe) on Windows x86_64.
# Usage:
#   irm https://raw.githubusercontent.com/zro-message/zro-message/main/install.ps1 | iex
#   $env:VERSION="v0.1.1"; irm https://raw.githubusercontent.com/zro-message/zro-message/main/install.ps1 | iex

$ErrorActionPreference = "Stop"

$Repo = "zro-message/zro-message"
$InstallDir = if ($env:ZRO_INSTALL_DIR) { $env:ZRO_INSTALL_DIR } else { "$env:LOCALAPPDATA\zromessage\bin" }

if ($env:VERSION) {
    $Tag = $env:VERSION
} else {
    $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest"
    $Tag = $Release.tag_name
}

if (-not $Tag) {
    throw "Failed to determine latest release tag from GitHub."
}

$Archive = "zromessage-$Tag-x86_64-pc-windows-msvc.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("zro-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ZipPath = Join-Path $TmpDir $Archive
    $SumsPath = Join-Path $TmpDir "SHA256SUMS"

    Write-Host "Downloading zromessage $Tag (Windows x86_64)..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ZipPath
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS" -OutFile $SumsPath

    $ExpectedLine = (Get-Content $SumsPath | Select-String -Pattern ([regex]::Escape($Archive))).Line
    if ($ExpectedLine) {
        $ExpectedHash = ($ExpectedLine -split '\s+')[0].ToLower()
        $ActualHash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLower()
        if ($ExpectedHash -ne $ActualHash) {
            throw "SHA256 checksum mismatch for $Archive!"
        }
        Write-Host "SHA256 checksum verified."
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Expand-Archive -Path $ZipPath -DestinationPath $InstallDir -Force

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $UserPath -or ($UserPath -split ';') -notcontains $InstallDir) {
        $NewPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        Write-Host "Added $InstallDir to user PATH (restart your terminal to use 'zrod' globally)."
    }

    Write-Host "Installed zrod.exe and zroctl.exe ($Tag) to $InstallDir"
    & (Join-Path $InstallDir "zrod.exe") --version
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $TmpDir
}
