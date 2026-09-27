param(
    [Parameter(Mandatory)]
    [string] $ReleaseNumber,

    [Parameter(Mandatory)]
    [string] $ArtifactDirectory
)

$ErrorActionPreference = 'Stop'

$archive   = Join-Path $ArtifactDirectory "myapp-$ReleaseNumber.zip"
$signature = "$archive.sig"
$publicKey = Join-Path $ArtifactDirectory 'cosign.pub'

foreach ($path in @($archive, $signature, $publicKey)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Required file not found: $path"
    }
}

if (-not (Get-Command cosign -ErrorAction SilentlyContinue)) {
    throw 'Cosign is not installed or is not on the agent PATH.'
}

& cosign verify-blob `
    --key $publicKey `
    --signature $signature `
    $archive

if ($LASTEXITCODE -ne 0) {
    throw "Cosign verification failed for $archive"
}

Write-Host "Cosign signature verified successfully for $archive."
