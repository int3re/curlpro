<#
  Builds the curlpro native library and CLI. Use -Check to verify a local build.

  cgo needs a C compiler. On Windows that is MinGW-w64 (x86_64, posix threads):
  winget install BrechtSanders.WinLibs.POSIX.UCRT
  or an unpacked archive from winlibs.com.

  Usage: .\build.ps1 [-CC D:\mingw64\bin\gcc.exe]
#>
param(
    [string]$CC = "",
    [string]$Out = "dist",
    [switch]$Check
)

$ErrorActionPreference = 'Stop'

function Get-CurlproBuildStamp {
    # Include source paths as well as hashes so renames and deletions count.
    $sources = Get-ChildItem -LiteralPath internal,lib,cmd/curlpro,third_party,vendor -File -Recurse |
        Where-Object { $_.Extension -in '.go','.s','.c','.h','.syso' -and $_.Name -notlike '*_test.go' }
    $sources += Get-Item -LiteralPath go.mod,go.sum,vendor/modules.txt,curlpro.go,build.ps1
    $lines = foreach ($source in ($sources | Sort-Object FullName)) {
        $relative = $source.FullName.Substring($PWD.Path.Length + 1)
        "$relative $((Get-FileHash -LiteralPath $source.FullName).Hash)"
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($lines -join "`n"))))
    } finally {
        $sha.Dispose()
    }
}

$stampPath = Join-Path $Out 'curlpro.build'
$outputs = @("$Out\curlpro.dll", "$Out\curlpro.exe", "$Out\curlpro.h")
if ($Check) {
    foreach ($path in ($outputs + $stampPath)) {
        if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing $path. Run .\build.ps1 -Out $Out" }
    }
    $expected = Get-Content -LiteralPath $stampPath
    $actual = @((Get-CurlproBuildStamp)) + (Get-FileHash -LiteralPath $outputs).Hash
    if (($actual -join "`n") -ne ($expected -join "`n")) {
        throw "Stale build in $Out. Run .\build.ps1 -Out $Out"
    }
    Write-Host "Verified $Out\curlpro.dll and $Out\curlpro.exe"
    return
}

if (-not $CC) {
    $found = @(
        "D:\mingw64\bin\gcc.exe",
        "C:\mingw64\bin\gcc.exe",
        "$env:LOCALAPPDATA\Microsoft\WinGet\Links\gcc.exe"
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1

    if (-not $found) {
        $found = (Get-Command gcc -ErrorAction SilentlyContinue).Source
    }
    if (-not $found) {
        throw "gcc not found. Install MinGW-w64 or give the path: .\build.ps1 -CC path\to\gcc.exe"
    }
    $CC = $found
}

$env:PATH = (Split-Path $CC) + ";C:\Program Files\Go\bin;$env:PATH"
$env:CGO_ENABLED = "1"
$env:CC = $CC

Write-Host "CC: $CC" -ForegroundColor Cyan
New-Item -ItemType Directory -Force $Out | Out-Null

$stamp = Get-CurlproBuildStamp
go build -buildmode=c-shared -o "$Out\curlpro.dll" ./lib
if ($LASTEXITCODE -ne 0) { throw "the build failed" }
go build -o "$Out\curlpro.exe" ./cmd/curlpro
if ($LASTEXITCODE -ne 0) { throw "the CLI build failed" }
@($stamp) + (Get-FileHash -LiteralPath $outputs).Hash | Set-Content -LiteralPath $stampPath -Encoding ascii

Get-Item -LiteralPath $outputs | Select-Object Name, @{n = 'MB'; e = { [math]::Round($_.Length / 1MB, 1) } }
Write-Host "Done. Verify with .\build.ps1 -Check -Out $Out" -ForegroundColor Green
