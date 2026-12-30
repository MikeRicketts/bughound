# Runs Bughound from PowerShell on Windows. Copy this file to a folder that is on your PATH, and change the two names below if
# yours are different. It is not a .cmd file, because Windows would run whatever follows an & in an address as a command.
$distro = 'bughunter'
$folder = '/home/mr/bughunter'
wsl.exe -d $distro --cd $folder -e ./bughound @args
$code = $LASTEXITCODE
if ($code -eq 0 -and $args.Count -and $args[0] -eq 'show') {
    Start-Process "\\wsl.localhost\$distro$($folder.Replace('/', '\'))\runs\overview\viewer\open.html"
}
exit $code
