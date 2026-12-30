# Downloads the newest metastore-rs for Windows and installs or upgrades it, for
# the current user only. METASTORE_URL is where to download from.

# A block of its own, so that `iex` does not change the settings of the terminal.
& {
    $ErrorActionPreference = 'Stop'
    $url = $env:METASTORE_URL
    if (-not $url) { $url = 'https://github.com/mnalmahmud/metastore-rs/releases/latest/download' }
    # Unlike the variable, this also tells the truth to a program made for the other kind.
    $machine = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
    $kind = if ((Get-ItemProperty $machine).PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'aarch64' } else { 'x86_64' }
    $name = "metastore-rs-windows-$kind"
    $folder = "$env:LOCALAPPDATA\Programs\metastore-rs"
    $work = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid())
    New-Item -ItemType Directory $work | Out-Null
    try {
        Write-Host "Downloading $name"
        foreach ($file in 'SHA256SUMS', "$name.tar.gz") {
            (New-Object Net.WebClient).DownloadFile("$url/$file", "$work\$file")
        }
        # Not Get-FileHash: that is a script, which Windows blocks by default.
        $bytes = [IO.File]::ReadAllBytes("$work\$name.tar.gz")
        $hash = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($bytes)) -replace '-'
        if ((Get-Content "$work\SHA256SUMS") -notcontains "$hash  $name.tar.gz") {
            throw 'The download is damaged. Nothing was changed.'
        }
        # By its full path, because the tar of Git takes C: for another computer.
        & "$env:SystemRoot\System32\tar.exe" -xzf "$work\$name.tar.gz" -C $work
        if ($LASTEXITCODE -ne 0) { throw 'The archive could not be unpacked. Nothing was changed.' }
        $version = & "$work\$name\metastore.exe" --version
        if ($LASTEXITCODE -ne 0) { throw 'The program does not start on this Windows. Nothing was changed.' }
        New-Item -ItemType Directory -Force $folder | Out-Null
        Copy-Item -Force "$work\$name\metastore.exe" $folder
    }
    finally { Remove-Item -Recurse -Force $work }

    # SetEnvironmentVariable would replace every %NAME% in the list by its value now.
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    $path = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    if ($path.Split(';') -notcontains $folder) {
        $key.SetValue('Path', "$folder;$path".TrimEnd(';'), 'ExpandString')
        # Any change made this way tells Windows to read the list again.
        [Environment]::SetEnvironmentVariable('METASTORE_INSTALL', $null, 'User')
    }
    $key.Close()
    if ($env:Path.Split(';') -notcontains $folder) { $env:Path = "$folder;$env:Path" }
    Write-Host "Installed $version in $folder"
}
