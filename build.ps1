# 一键编译原生单文件托盘程序 NjuVpnTray.exe（使用 Windows 内置 .NET Framework 4.x csc.exe，零外部依赖）
# 可选参数：-FetchCore（编译同时自动从上游官方 Releases 拉取并 SHA-256 校验 zju-connect.exe）
param(
    [switch]$FetchCore
)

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
    "/r:System.Windows.Forms.dll",
    "/r:System.Web.Extensions.dll",
    "/r:System.IO.Compression.dll",
    "/r:System.IO.Compression.FileSystem.dll"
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

$coreExe = Join-Path $scriptDir "zju-connect.exe"
if ($FetchCore -and -not (Test-Path $coreExe)) {
    $coreVer = "v1.3.1"
    $expectedSha256 = "AEE7D8DBBF4DB98FBFF2B36D657094D95F3F6209DC3168914C62AEA01A8732BE"
    $tmpZip = Join-Path $scriptDir "zju-connect-windows-amd64.zip.tmp"
    $tmpDir = Join-Path $scriptDir "_core_extract_tmp"
    $url = "https://github.com/Mythologyli/zju-connect/releases/download/$coreVer/zju-connect-windows-amd64.zip"

    Write-Host "正在拉取上游核心引擎 zju-connect $coreVer ..."
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri $url -OutFile $tmpZip -UseBasicParsing
    try {
        if (Test-Path $tmpDir) { Remove-Item $tmpDir -Recurse -Force }
        Expand-Archive -Path $tmpZip -DestinationPath $tmpDir -Force
        $extracted = Get-ChildItem -Path $tmpDir -Filter *.exe -Recurse | Select-Object -First 1
        if (-not $extracted) { throw "压缩包内未找到 zju-connect.exe" }
        $hash = (Get-FileHash $extracted.FullName -Algorithm SHA256).Hash
        if ($hash -ne $expectedSha256) {
            throw "SHA-256 校验失败！期望: $expectedSha256, 实际: $hash"
        }
        Move-Item $extracted.FullName $coreExe -Force
        Write-Host "核心引擎已就绪并校验通过: $coreExe"
    }
    finally {
        if (Test-Path $tmpZip) { Remove-Item $tmpZip -Force -ErrorAction SilentlyContinue }
        if (Test-Path $tmpDir) { Remove-Item $tmpDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
} elseif (-not (Test-Path $coreExe)) {
    Write-Host "提示：当前目录尚无 zju-connect.exe。首次启动 NjuVpnTray.exe 点击连接时将自动下载并校验，或运行 .\build.ps1 -FetchCore 预先拉取。"
}
