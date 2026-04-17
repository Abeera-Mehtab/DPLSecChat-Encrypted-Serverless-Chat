# Get current directory and exe path
$exePath = Join-Path (Get-Location) "dplsec_chat.exe"

# Check if exe exists
if (-Not (Test-Path $exePath)) {
    Write-Host "ERROR: dplsec_chat.exe not found in current directory!" -ForegroundColor Red
    exit
}

# Get current IP address
$ipAddress = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object {$_.InterfaceAlias -notlike "*Loopback*" -and $_.IPAddress -notlike "169.254.*"}).IPAddress | Select-Object -First 1

Write-Host "Current Directory: $(Get-Location)"
Write-Host "Executable Path: $exePath"
Write-Host "Local IP Address: $ipAddress"
Write-Host ""

# Add firewall rules
Write-Host "Adding firewall rules..."
netsh advfirewall firewall add rule name="DPLSecChat TCP 5555" dir=in action=allow protocol=TCP localport=5555 | Out-Null
netsh advfirewall firewall add rule name="DPLSecChat TCP 5545" dir=in action=allow protocol=TCP localport=5545 | Out-Null
netsh advfirewall firewall add rule name="DPLSecChat EXE" dir=in action=allow program="$exePath" enable=yes | Out-Null
Write-Host "Firewall rules added!"
Write-Host ""
