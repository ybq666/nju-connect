# 一键编译原生单文件托盘程序 NjuVpnTray.exe（使用 Windows 内置 .NET Framework 4.x csc.exe，零外部依赖）
$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $scriptDir

$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path $csc)) {
    $csc = "C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe"
}
if (-not (Test-Path $csc)) {
    throw "未找到 .NET Framework 4.x csc.exe 编译器！"
}

$srcFile = Join-Path $scriptDir "NjuVpnTray.cs"
$outExe = Join-Path $scriptDir "NjuVpnTray.exe"
$icoFile = Join-Path $scriptDir "nju.ico"

$argsList = @(
    "/nologo",
    "/target:winexe",
    "/optimize+",
    "/utf8output",
    "/out:$outExe",
    "/r:System.dll",
    "/r:System.Core.dll",
    "/r:System.Drawing.dll",
    "/r:System.Windows.Forms.dll"
)
if (Test-Path $icoFile) {
    $argsList += "/win32icon:$icoFile"
}
$argsList += $srcFile

Write-Host "正在编译 NjuVpnTray.exe ..."
& $csc @argsList
if ($LASTEXITCODE -ne 0) {
    throw "编译失败，退出码: $LASTEXITCODE"
}

$fi = Get-Item $outExe
Write-Host "编译成功: $($fi.FullName) ($([Math]::Round($fi.Length / 1KB, 1)) KB)"
