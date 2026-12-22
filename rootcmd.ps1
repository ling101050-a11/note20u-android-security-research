param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Command,
    [int]$TimeoutSec = 10
)

$ErrorActionPreference = 'Continue'
$adb = (Get-ChildItem (Join-Path $env:USERPROFILE 'Downloads') -Recurse -Filter adb.exe -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match 'bundle\\adb\\adb\.exe$' } |
    Select-Object -First 1).FullName
if (-not $adb) { throw 'adb.exe not found' }
$serial = 'REDACTED_SERIAL'
$tag = '__WQDONE_' + ([guid]::NewGuid().ToString('N').Substring(0, 10)) + '__'

$before = (& $adb -s $serial shell 'wc -c < /data/local/tmp/wqcred_out').Trim()
if ($before -notmatch '^\d+$') { throw "Unexpected output size: $before" }
$offset = [long]$before

$local = Join-Path $env:TEMP 'wq_root_command.txt'
[IO.File]::WriteAllText($local, $Command + "`necho $tag`n", [Text.UTF8Encoding]::new($false))
& $adb -s $serial push $local /data/local/tmp/wq_root_command.txt 2>$null | Out-Null
& $adb -s $serial shell 'cat /data/local/tmp/wq_root_command.txt >> /data/local/tmp/wqcred_in' | Out-Null

$deadline = (Get-Date).AddSeconds($TimeoutSec)
$text = ''
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Milliseconds 200
    $text = (& $adb -s $serial shell "tail -c +$($offset + 1) /data/local/tmp/wqcred_out") -join "`n"
    if ($text.Contains($tag)) { break }
}
if (-not $text.Contains($tag)) { throw "Timed out waiting for root shell marker $tag. Partial output:`n$text" }
$index = $text.IndexOf($tag)
$text.Substring(0, $index).TrimEnd()
