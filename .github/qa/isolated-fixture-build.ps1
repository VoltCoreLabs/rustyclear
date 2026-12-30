# Runs only as the fresh ordinary account on the disposable hosted VM.
# Stage A compiles the fixed examples and unit-test harness. It executes only
# the actual current-token probe, never the harmless child or ignored harness.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = 'C:\RustyClearQualification'
$inputDir = Join-Path $root 'input'
$work = Join-Path $root 'work'
$project = Join-Path $work 'project'
$cargoHome = Join-Path $work 'cargo-home'
try {
    if (![Environment]::Is64BitProcess -or (Test-Path -LiteralPath $work)) { exit 42 }
    # The fresh process must not be an administrator. The actual Rust probe
    # later checks primary token, no impersonation, medium integrity, nonzero
    # session/logon SID and native+process x64. No token/policy alteration.
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 41 }
    $owner = $identity.User
    [void](New-Item -ItemType Directory -Path $work)
    [void](New-Item -ItemType Directory -Path $project)
    [void](New-Item -ItemType Directory -Path $cargoHome)
    foreach ($path in @($work,$project,$cargoHome)) {
        if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { exit 42 }
        if ((Get-Acl -LiteralPath $path).GetOwner([Security.Principal.SecurityIdentifier]) -ne $owner) { exit 42 }
    }

    $source = Get-Content -LiteralPath (Join-Path $inputDir 'source.json') -Raw | ConvertFrom-Json
    $archive = Join-Path $inputDir 'source.zip'
    if ($source.commit -cnotmatch '^[0-9a-f]{40}$' -or
        $source.archive_sha256 -cnotmatch '^[0-9a-f]{64}$' -or
        $source.rust -cne '1.101.0' -or $source.target -cne 'x86_64-pc-windows-msvc' -or
        (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant() -cne $source.archive_sha256) { exit 42 }
    if ((Get-Item -LiteralPath $archive).Length -gt 512MB) { exit 42 }
    # Reviewed tracked zip, no links or out-of-project paths. Extract to the
    # new own project only, create-new files and bounded actual entry bytes.
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($archive)
    try {
        $count = 0
        [long]$total = 0
        foreach ($entry in $zip.Entries) {
            $count++
            $total += $entry.Length
            $relative = $entry.FullName
            if ($count -gt 10000 -or $total -gt 512MB -or $entry.Length -gt 64MB -or
                (($entry.ExternalAttributes -shr 16) -band 0xF000) -eq 0xA000 -or
                !$relative -or $relative.Contains('\') -or $relative.Contains(':') -or
                $relative.StartsWith('/') -or ($relative -split '/' | Where-Object { $_ -eq '.' -or $_ -eq '..' })) { exit 42 }
            $destination = [IO.Path]::GetFullPath((Join-Path $project ($relative.Replace('/','\'))))
            if (!$destination.StartsWith($project + '\',[StringComparison]::OrdinalIgnoreCase)) { exit 42 }
            if ($relative.EndsWith('/')) {
                [void][IO.Directory]::CreateDirectory($destination)
            } else {
                [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($destination))
                [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$destination,$false)
            }
        }
    } finally { $zip.Dispose() }

    # Profile was loaded by LOGON_WITH_PROFILE with no runner env block.
    # Fixed local Cargo home, exact staged toolchain, no target override,
    # no admin Cargo config/cache or arbitrary compiler/launcher.
    foreach ($variable in @('CARGO_TARGET_DIR','CARGO_BUILD_TARGET','RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS',
        'RUSTC_WRAPPER','RUSTC_WORKSPACE_WRAPPER','CARGO_BUILD_RUSTC','RUSTUP_TOOLCHAIN','CARGO_NET_OFFLINE',
        'CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER','CARGO_REGISTRIES_CRATES_IO_TOKEN','RUSTYCLEAR_QA_STANDARD_FIXTURE','RUSTYCLEAR_QA_STANDARD_FIXTURE_SHA256')) {
        [Environment]::SetEnvironmentVariable($variable,$null,'Process')
    }
    $env:CARGO_HOME = $cargoHome
    $env:RUSTC = Join-Path $inputDir 'toolchain\bin\rustc.exe'
    $env:RUSTDOC = Join-Path $inputDir 'toolchain\bin\rustdoc.exe'
    $cargo = Join-Path $inputDir 'toolchain\bin\cargo.exe'
    $version = & $env:RUSTC -Vv
    if ($LASTEXITCODE -ne 0 -or !($version -ccontains 'release: 1.101.0') -or
        !($version -ccontains 'host: x86_64-pc-windows-msvc')) { exit 42 }
    Set-Location -LiteralPath $project
    & $cargo build --locked -p rustyclear-windows --example rustyclear-medium-fixture-probe | Out-Null
    if ($LASTEXITCODE -ne 0) { exit 43 }
    $target = Join-Path $project 'target\debug'
    $probe = Join-Path $target 'examples\rustyclear-medium-fixture-probe.exe'
    # Sole native execution in Stage A, no arguments or fixture authorization.
    & $probe
    if ($LASTEXITCODE -ne 0) { exit 41 }

    & $cargo build --locked -p rustyclear-windows --example rustyclear-standard-fixture-child | Out-Null
    if ($LASTEXITCODE -ne 0) { exit 43 }
    $child = Join-Path $target 'examples\rustyclear-standard-fixture-child.exe'
    $candidates = @()
    & $cargo test --locked -p rustyclear-windows --lib --no-run --message-format=json | ForEach-Object {
        $message = $_ | ConvertFrom-Json
        if ($message.reason -eq 'compiler-artifact' -and
            $message.target.name -eq 'rustyclear_windows' -and
            $message.profile.test -eq $true -and $message.executable) {
            $candidates += $message.executable
            if ($candidates.Count -gt 1) { throw 'Ambiguous test artifact' }
        }
    }
    if ($LASTEXITCODE -ne 0 -or $candidates.Count -ne 1) { exit 43 }
    $test = [IO.Path]::GetFullPath($candidates[0])
    $harness = [IO.Path]::GetFileName($test)
    if ($harness -cnotmatch '^rustyclear_windows-[a-f0-9]{16}\.exe$' -or
        [IO.Path]::GetDirectoryName($test) -cne (Join-Path $target 'deps')) { exit 43 }
    foreach ($path in @((Join-Path $project 'target'),$target,(Join-Path $target 'examples'),(Join-Path $target 'deps'),$child,$test)) {
        if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint -or
            (Get-Acl -LiteralPath $path).GetOwner([Security.Principal.SecurityIdentifier]) -ne $owner) { exit 43 }
    }
    $childBytes = (Get-Item -LiteralPath $child).Length
    $testBytes = (Get-Item -LiteralPath $test).Length
    if ($childBytes -lt 1 -or $childBytes -gt 64MB -or $testBytes -lt 1 -or $testBytes -gt 512MB) { exit 43 }
    @{
        commit=$source.commit
        archive_sha256=$source.archive_sha256
        rust='1.101.0'
        target='x86_64-pc-windows-msvc'
        token_probe='passed'
        harness=$harness
        child_sha256=(Get-FileHash -LiteralPath $child -Algorithm SHA256).Hash.ToLowerInvariant()
        child_bytes=$childBytes
        test_sha256=(Get-FileHash -LiteralPath $test -Algorithm SHA256).Hash.ToLowerInvariant()
        test_bytes=$testBytes
    } | ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $work 'provenance.json') -Encoding UTF8
    # No execution, ignored tests, source mutation, profile/registry scan, or
    # self-approval of these digests. Parent independently rehashes and retains.
    exit 0
} catch {
    # Never echo exception text, account details, paths, or environment.
    exit 42
}
