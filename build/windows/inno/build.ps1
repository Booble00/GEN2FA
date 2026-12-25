Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..")).Path

$compiler = Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 7\ISCC.exe"

$exe = Join-Path $root "bin\GEN2FA.exe"
$icon = Join-Path $root "build\windows\icon.ico"
$iss = Join-Path $PSScriptRoot "GEN2FA.iss"
$webview = Join-Path $root "build\windows\nsis\MicrosoftEdgeWebview2Setup.exe"

$binDir = Join-Path $root "bin"

# IMPORTANTE: Inno Setup agrega automaticamente la extension .exe.
$outputBaseName = "GEN2FA-Setup-0.9.0-x64"
$outputName = "$outputBaseName.exe"
$output = Join-Path $binDir $outputName

$expectedExeHash = "17A13C84A3873C12B04B71051B77064BD4A3E13985C775BE6D283EAC0DA3E5CD"
$expectedWebViewHash = "7EBC4CE80143EF89CEA86A61EA151502868DB6CAAA678B8B43660A66ACE11C3A"

Write-Host "`n===== 1. VALIDAR COMPILADOR =====" -ForegroundColor Cyan

if (!(Test-Path $compiler -PathType Leaf)) {
    throw "No se encuentra ISCC.exe: $compiler"
}

$spanish = Join-Path (Split-Path $compiler -Parent) "Languages\Spanish.isl"

if (!(Test-Path $spanish -PathType Leaf)) {
    throw "Falta Spanish.isl."
}

Write-Host "Inno Setup disponible." -ForegroundColor Green

Write-Host "`n===== 2. VALIDAR ARCHIVOS =====" -ForegroundColor Cyan

foreach ($file in @($exe, $icon, $iss, $webview)) {
    if (!(Test-Path $file -PathType Leaf)) {
        throw "Falta el archivo requerido: $file"
    }
}

$actualExeHash = (Get-FileHash $exe -Algorithm SHA256).Hash

if ($actualExeHash -ne $expectedExeHash) {
    throw "El ejecutable GEN2FA.exe no coincide con el binario validado."
}

Write-Host "GEN2FA.exe: SHA-256 correcto." -ForegroundColor Green

Write-Host "`n===== 3. VALIDAR WEBVIEW2 =====" -ForegroundColor Cyan

$actualWebViewHash = (Get-FileHash $webview -Algorithm SHA256).Hash

if ($actualWebViewHash -ne $expectedWebViewHash) {
    throw "El SHA-256 de WebView2 no coincide."
}

$signature = Get-AuthenticodeSignature -FilePath $webview

if ($signature.Status -ne "Valid") {
    throw "La firma digital de WebView2 no es valida."
}

if ($signature.SignerCertificate.Subject -notmatch "Microsoft Corporation") {
    throw "El firmante no es Microsoft Corporation."
}

Write-Host "SHA-256 WebView2 correcto." -ForegroundColor Green
Write-Host "Firma Microsoft valida." -ForegroundColor Green

Write-Host "`n===== 4. PREPARAR COMPILACION TEMPORAL =====" -ForegroundColor Cyan

$timestamp = Get-Date -Format "yyyyMMdd-HHmmss-fff"
$stagingDir = Join-Path $binDir ".inno-staging-$timestamp"

New-Item -ItemType Directory -Path $stagingDir | Out-Null

$stagedOutput = Join-Path $stagingDir $outputName

try {
    Write-Host "`n===== 5. COMPILAR INSTALADOR =====" -ForegroundColor Cyan

    Push-Location $PSScriptRoot

    try {
        # No incluir .exe: Inno Setup agrega la extension automaticamente.
        & $compiler "--output-dir=$stagingDir" "--output-filename=$outputBaseName" "GEN2FA.iss"

        $compileExitCode = $LASTEXITCODE
    }
    finally {
        Pop-Location
    }

    if ($compileExitCode -ne 0) {
        throw "Inno Setup termino con codigo de error: $compileExitCode"
    }

    if (!(Test-Path $stagedOutput -PathType Leaf)) {
        throw "No se encontro el instalador esperado: $stagedOutput"
    }

    $item = Get-Item $stagedOutput

    if ($item.Length -lt 1000000) {
        throw "El instalador generado tiene un tamano inesperadamente pequeno."
    }

    $newHash = (Get-FileHash $stagedOutput -Algorithm SHA256).Hash

    Write-Host "`nCompilacion temporal verificada." -ForegroundColor Green
    Write-Host "Tamano: $($item.Length) bytes"
    Write-Host "SHA-256: $newHash"

    Write-Host "`n===== 6. CONSERVAR INSTALADOR ANTERIOR =====" -ForegroundColor Cyan

    if (Test-Path $output) {
        $archive = Join-Path $binDir "GEN2FA-Setup-0.9.0-x64-previous-$timestamp.exe"

        if (Test-Path $archive) {
            throw "Ya existe el archivo de respaldo: $archive"
        }

        Move-Item -LiteralPath $output -Destination $archive

        Write-Host "Instalador anterior conservado:" -ForegroundColor Yellow
        Write-Host $archive
    }

    Write-Host "`n===== 7. PROMOVER NUEVO INSTALADOR =====" -ForegroundColor Cyan

    Move-Item -LiteralPath $stagedOutput -Destination $output

    if (!(Test-Path $output -PathType Leaf)) {
        throw "No se encontro el instalador final."
    }

    $finalHash = (Get-FileHash $output -Algorithm SHA256).Hash

    if ($finalHash -ne $newHash) {
        throw "El SHA-256 del instalador final no coincide."
    }

    Write-Host "`n===== 8. RESULTADO FINAL =====" -ForegroundColor Cyan

    Get-Item $output |
        Format-List FullName,Length,LastWriteTime

    Get-FileHash $output -Algorithm SHA256

    Write-Host "`nINSTALADOR NUEVO GENERADO Y VERIFICADO." -ForegroundColor Green
    Write-Host "Pendiente: analisis antivirus y pruebas finales."
}
finally {
    if (Test-Path $stagingDir) {
        Remove-Item $stagingDir -Recurse -Force
    }
}