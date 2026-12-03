# Install a Probeward remote probe on this Windows machine from a published release: downloads the
# MSI, checks it against the release's SHA256SUMS and installs it silently as the service
# "Probeward probe". Every release carries it as install-probe.ps1. In an elevated PowerShell:
#
#   [Net.ServicePointManager]::SecurityProtocol = 'Tls12'
#   & ([scriptblock]::Create((New-Object Net.WebClient).DownloadString(
#       'https://github.com/Probeward/probeward/releases/latest/download/install-probe.ps1'))) `
#       -Core core.example.org:8443 -Token PWP1-...
#
#   -Core      the core's probe listener, host:port. Required for the first installation.
#   -Token     the pairing token from Settings, Probes. Leave it out to give it afterwards on
#              standard input, which keeps it off every command line (docs/probes-windows.md).
#   -Channel   stable: the latest release. edge: the newest build of the main branch. The default
#              is the channel of the release this script came from.
#   -Version   install exactly this release, for example 0.3.0
#
# After that the core keeps the probe up to date. See docs/probes-windows.md.
param(
    [string]$Core = '',
    [string]$Token = '',
    [ValidateSet('', 'stable', 'edge')][string]$Channel = '',
    [string]$Version = ''
)

$ErrorActionPreference = 'Stop'
# Windows PowerShell draws a progress bar for every block it downloads, which makes it slow.
$ProgressPreference = 'SilentlyContinue'

# Which release this copy follows when nothing else says so. A release build sets both.
$DefaultChannel = 'stable'
$DefaultVersion = ''

$GitHub = 'https://github.com/Probeward/probeward'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'This installs a service: run it in an elevated PowerShell (Run as administrator).'
}
if (-not [Environment]::Is64BitOperatingSystem) {
    throw 'The probe is built for 64-bit Windows only.'
}
if ($Channel -and $Version) {
    throw 'Give -Channel or -Version, not both.'
}
if (-not $Channel -and -not $Version) {
    $Channel = $DefaultChannel
    $Version = $DefaultVersion
}
$Version = $Version -replace '^v', ''
if ($Version -and $Version -notmatch '^[0-9][0-9A-Za-z.-]*$') {
    throw "'$Version' is not a version."
}
if ($Core -and $Core -notmatch '^[0-9A-Za-z._-]+:[0-9]+$') {
    throw '-Core takes host:port, for example core.example.org:8443.'
}
if ($Token -and $Token -notmatch '^[0-9A-Za-z._-]+$') {
    throw 'That is not a pairing token: it looks like PWP1-...'
}

if ($env:PROBEWARD_DOWNLOAD_URL) {
    $base = $env:PROBEWARD_DOWNLOAD_URL
} elseif ($Version) {
    $base = "$GitHub/releases/download/v$Version"
} elseif ($Channel -eq 'edge') {
    $base = "$GitHub/releases/download/edge"
} else {
    $base = "$GitHub/releases/latest/download"
}

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$work = Join-Path ([IO.Path]::GetTempPath()) ("probeward-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $sums = Join-Path $work 'SHA256SUMS'
    try {
        Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS" -OutFile $sums
    } catch {
        $hint = ''
        if (-not $Version -and $Channel -eq 'stable') {
            $hint = ' If no release has been published yet, run again with -Channel edge.'
        }
        throw "Cannot download $base/SHA256SUMS.$hint"
    }
    $line = Get-Content $sums | Where-Object { $_ -match '^[0-9a-f]{64}[ *] ?probeward-probe-[0-9A-Za-z.-]+-x64\.msi$' } |
        Select-Object -First 1
    if (-not $line) {
        throw "The release at $base has no Windows installer."
    }
    $expected = $line.Substring(0, 64)
    $name = ($line.Substring(64)).TrimStart(' ', '*')
    $msi = Join-Path $work $name

    Write-Host "Downloading $name..."
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$name" -OutFile $msi
    $actual = (Get-FileHash -Algorithm SHA256 -Path $msi).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "$name does not match its checksum in SHA256SUMS."
    }

    # An upgrade needs neither value: the installer finds the settings of the installed probe.
    $arguments = @('/i', "`"$msi`"", '/qn', '/norestart')
    if ($Core) { $arguments += "CORE=$Core" }
    if ($Token) { $arguments += "TOKEN=$Token" }
    Write-Host 'Installing...'
    $process = Start-Process -FilePath msiexec.exe -ArgumentList $arguments -Wait -PassThru
    if ($process.ExitCode -ne 0) {
        $log = Join-Path $env:ProgramData 'Probeward\logs\configure.log'
        throw "The installer ended with code $($process.ExitCode). Without -Core a first installation stops; otherwise see $log."
    }
} finally {
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}

$service = Get-Service -Name ProbewardProbe -ErrorAction SilentlyContinue
if ($service) {
    Write-Host "The Probeward probe is installed; its service is $($service.Status)."
} else {
    Write-Host 'The Probeward probe is installed.'
}
Write-Host 'Settings, Probes on the core shows it as connected within a few seconds.'
if (-not $Token) {
    Write-Host 'No token was given. For a new probe, give it now:'
    Write-Host '  & "C:\Program Files\Probeward\probeward.exe" service configure --token -'
}
