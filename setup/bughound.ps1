# Runs Bughound from PowerShell on Windows. Copy this file to a folder that is on your PATH, and change the two names below if
# yours are different. It is not a .cmd file, because Windows would run whatever follows an & in an address as a command.
$distro = 'bughunter'
$folder = '/home/mr/bughunter'
# PowerShell reads 1,4,7-9 as a list and would pass on separate words, so a list becomes one word again.
$words = @($args | ForEach-Object { if ($_ -is [array]) { $_ -join ',' } else { $_ } })
wsl.exe -d $distro --cd $folder -e ./bughound @words
$code = $LASTEXITCODE
if ($code -eq 0 -and $args.Count -and $args[0] -eq 'show') {
    Start-Process "\\wsl.localhost\$distro$($folder.Replace('/', '\'))\runs\overview\viewer\open.html"
}
exit $code
