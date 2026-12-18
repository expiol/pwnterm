# One-line installer for PwnTerm (Windows PowerShell 5.1+ / PowerShell 7+).
# Usage:
#   irm https://pwnterm.sh/install.ps1 | iex
#   $env:PWNTERM_VERSION = "1.1.3"; $env:PWNTERM_INSTALL_DIR = "$HOME\.local\bin"; irm https://pwnterm.sh/install.ps1 | iex

& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
    } catch {
        # Older .NET runtime where TLS 1.2 is already configured at OS level.
    }

    $Repo = 'expiol/pwnterm'
    $Version = if ($env:PWNTERM_VERSION) { $env:PWNTERM_VERSION.Trim() } else { 'latest' }
    $InstallDir = if ($env:PWNTERM_INSTALL_DIR) { $env:PWNTERM_INSTALL_DIR.Trim() } else { Join-Path $HOME '.local\bin' }

    $RawArch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    switch -Regex ($RawArch) {
        '^(AMD64|x86_64)$' { $Arch = 'amd64' }
        '^ARM64$'          { $Arch = 'arm64' }
        default            { throw "Unsupported Windows architecture: $RawArch" }
    }

    if ($Version -eq 'latest') {
        $BaseUrl = "https://github.com/$Repo/releases/latest/download"
    } else {
        $CleanVersion = $Version -replace '^[vV]', ''
        $BaseUrl = "https://github.com/$Repo/releases/download/v$CleanVersion"
    }

    $TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("pwnterm-install-" + [System.Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

    try {
        $ChecksumsPath = Join-Path $TmpDir 'checksums.txt'
        Write-Host 'Downloading PwnTerm release metadata...'
        Invoke-WebRequest -Uri "$BaseUrl/checksums.txt" -OutFile $ChecksumsPath -UseBasicParsing

        $ChecksumLines = Get-Content -Path $ChecksumsPath
        $Asset = "pwnterm-windows-$Arch.exe"
        $MatchLine = $ChecksumLines | Where-Object { $_ -match ("^([0-9a-fA-F]{64})\s+\*?" + [Regex]::Escape($Asset) + '$') } | Select-Object -First 1

        if (-not $MatchLine -and $Arch -eq 'arm64') {
            # Windows 11 on ARM runs x64 static Go binaries natively when an arm64 asset is not published.
            $Asset = 'pwnterm-windows-amd64.exe'
            $MatchLine = $ChecksumLines | Where-Object { $_ -match ("^([0-9a-fA-F]{64})\s+\*?" + [Regex]::Escape($Asset) + '$') } | Select-Object -First 1
        }

        if (-not $MatchLine) {
            throw "Checksum entry for $Asset not found in checksums.txt"
        }

        $ExpectedHash = (($MatchLine -split '\s+')[0]).ToLowerInvariant()
        $DownloadPath = Join-Path $TmpDir $Asset

        Write-Host "Downloading $Asset..."
        Invoke-WebRequest -Uri "$BaseUrl/$Asset" -OutFile $DownloadPath -UseBasicParsing

        $ActualHash = (Get-FileHash -Path $DownloadPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ActualHash -ne $ExpectedHash) {
            throw "SHA-256 checksum mismatch for $Asset (expected $ExpectedHash, got $ActualHash)"
        }

        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
        $TargetExe = Join-Path $InstallDir 'pwnterm.exe'
        $OldExe = "$TargetExe.old"

        if (Test-Path $OldExe) {
            Remove-Item -Path $OldExe -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path $TargetExe) {
            try {
                Remove-Item -Path $TargetExe -Force
            } catch {
                Move-Item -Path $TargetExe -Destination $OldExe -Force
            }
        }

        Move-Item -Path $DownloadPath -Destination $TargetExe -Force
        Write-Host "Installed pwnterm to $TargetExe"

        $NormDir = $InstallDir.TrimEnd('\')
        $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        $UserEntries = if ($UserPath) { $UserPath -split ';' | Where-Object { $_ -ne '' } } else { @() }
        $InUserPath = $false
        foreach ($Entry in $UserEntries) {
            if ($Entry.TrimEnd('\') -ieq $NormDir) {
                $InUserPath = $true
                break
            }
        }
        if (-not $InUserPath) {
            $NewUserPath = if ($UserPath) { "$NormDir;$UserPath" } else { $NormDir }
            [Environment]::SetEnvironmentVariable('Path', $NewUserPath, 'User')
            Write-Host "Added $NormDir to your user PATH."
        }

        $SessionEntries = if ($env:Path) { $env:Path -split ';' | Where-Object { $_ -ne '' } } else { @() }
        $InSessionPath = $false
        foreach ($Entry in $SessionEntries) {
            if ($Entry.TrimEnd('\') -ieq $NormDir) {
                $InSessionPath = $true
                break
            }
        }
        if (-not $InSessionPath) {
            $env:Path = "$NormDir;$env:Path"
        }

        Write-Host "Done! Run 'pwnterm' to get started."
    } finally {
        Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
