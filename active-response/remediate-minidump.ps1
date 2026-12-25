param(
    [Parameter(Mandatory=$true)]
    [string]$DumpPath
)

if (Test-Path $DumpPath) {
    Remove-Item -Path $DumpPath -Force
    Write-Output "Removed minidump: $DumpPath"
} else {
    Write-Output "No dump found at $DumpPath"
}
