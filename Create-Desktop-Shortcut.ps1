param(
    [string]$WebAppUrl = "",
    [string]$ChromeProfile = "",
    [string]$OwnerEmail = ""
)

$ErrorActionPreference = "Stop"

if (-not $WebAppUrl) {
    $WebAppUrl = Read-Host "Paste your deployed Google Apps Script Web App URL (https://script.google.com/macros/s/.../exec)"
}

$WebAppUrl = $WebAppUrl.Trim()
if ($WebAppUrl -notmatch '^https://script\.google\.com/macros/(s|u/\d+/s)/[A-Za-z0-9_-]+/exec(\?.*)?$') {
    Write-Error "Invalid Google Apps Script Web App URL. Expected https://script.google.com/macros/s/<DEPLOYMENT_ID>/exec"
    exit 1
}

if (-not $ChromeProfile -and $OwnerEmail) {
    $localStatePath = Join-Path $env:LOCALAPPDATA "Google\Chrome\User Data\Local State"
    if (Test-Path $localStatePath) {
        try {
            $localState = Get-Content -Raw -Path $localStatePath | ConvertFrom-Json
            $profiles = $localState.profile.info_cache
            foreach ($prop in $profiles.PSObject.Properties) {
                if ($prop.Value.user_name -eq $OwnerEmail.Trim()) {
                    $ChromeProfile = $prop.Name
                    break
                }
            }
        } catch {
            # Ignore if Chrome Local State cannot be parsed
        }
    }
}

$desktopPath = [Environment]::GetFolderPath("Desktop")
$shortcutPath = Join-Path $desktopPath "Family Vault.lnk"

$wsh = New-Object -ComObject WScript.Shell
$shortcut = $wsh.CreateShortcut($shortcutPath)

$edgePath = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
$chromePath = "$env:ProgramFiles\Google\Chrome\Application\chrome.exe"

if (Test-Path $chromePath) {
    $shortcut.TargetPath = $chromePath
    $argParts = @()
    if ($ChromeProfile) {
        $argParts += "--profile-directory=`"$ChromeProfile`""
    }
    $argParts += "--app=`"$WebAppUrl`""
    $shortcut.Arguments = ($argParts -join " ")
    $shortcut.IconLocation = "$chromePath,0"
} elseif (Test-Path $edgePath) {
    $shortcut.TargetPath = $edgePath
    $shortcut.Arguments = "--app=`"$WebAppUrl`""
    $shortcut.IconLocation = "$edgePath,0"
} else {
    $urlShortcut = Join-Path $desktopPath "Family Vault.url"
    Set-Content -Path $urlShortcut -Value "[InternetShortcut]`r`nURL=$WebAppUrl" -Encoding ASCII
    Write-Host "Created browser shortcut at: $urlShortcut"
    exit 0
}

$shortcut.Description = "Family Vault - Secure Family Digital Document Wallet"
$shortcut.Save()
Write-Host "Created Family Vault desktop app shortcut at: $shortcutPath"
if ($ChromeProfile) {
    Write-Host "Pinned to Chrome profile: $ChromeProfile"
}
