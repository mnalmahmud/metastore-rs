# Run the tests of Windows again as an ordinary user, because CI is an
# administrator. This makes a new account, so it only runs in CI.
# It starts itself once more as that user, then with the test programs.
$ErrorActionPreference = 'Stop'
if (-not $env:GITHUB_ACTIONS) { throw 'this makes a new account, so it only runs in CI' }
$name = 'tester'

if ($args) {
    if ((whoami /groups) -match 'S-1-5-32-544') { throw 'this user is an administrator' }
    # Windows passes on the variables of whoever started this.
    $env:USERPROFILE = $env:HOME = "C:\Users\$name"
    $env:TMP = $env:TEMP = "C:\Users\$name\AppData\Local\Temp"
    $failed = 0
    foreach ($test in $args) {
        & $test --include-ignored --test-threads=1
        if ($LASTEXITCODE) { $failed = 1 }
    }
    exit $failed
}

$PSNativeCommandUseErrorActionPreference = $true
$tests = cargo test --locked --release --no-run --lib --test windows --message-format json |
    ConvertFrom-Json | Where-Object { $_.profile.test -and $_.executable } | ForEach-Object executable
if ($tests.Count -ne 2) { throw "these are not the two test programs: $tests" }
$password = ConvertTo-SecureString "aA1!$(New-Guid)" -AsPlainText -Force
New-LocalUser $name -Password $password | Out-Null
Add-LocalGroupMember Users $name
icacls $pwd /grant "${name}:(OI)(CI)RX" /Q
$run = @{
    FilePath = 'pwsh'
    ArgumentList = @('-NoProfile', '-File', $PSCommandPath) + $tests
    Credential = [pscredential]::new($name, $password)
    LoadUserProfile = $true
    WorkingDirectory = $pwd
    RedirectStandardOutput = "$env:RUNNER_TEMP\out"
    RedirectStandardError = "$env:RUNNER_TEMP\err"
    PassThru = $true
}
$process = Start-Process @run
$null = $process.Handle # without this, the exit code gets lost
$process.WaitForExit()
Get-Content "$env:RUNNER_TEMP\out", "$env:RUNNER_TEMP\err"
exit $process.ExitCode
