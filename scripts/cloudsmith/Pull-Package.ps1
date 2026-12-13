function Pull-Package {
    <#
    .SYNOPSIS
      Downloads a Portfolio .tgz from Cloudsmith using the Octopus
      release number, extracts it to a target folder, and cleans
      up the archive files.

    .PARAMETER FolderPath
      Destination folder to recreate and extract into.

    .PARAMETER ReleaseNumber
      Release number to use in the artifact name and URL.
      Defaults to Octopus.Release.Number.

    .PARAMETER BaseUrl
      Cloudsmith base URL.

    .PARAMETER KeepArchives
      If set, keeps the downloaded .tgz archive.

    .EXAMPLE
      Pull-Package

    .EXAMPLE
      Pull-Package -FolderPath 'C:\deployment\portfolio' `
                   -ReleaseNumber '1.2.345'
    #>

    [CmdletBinding()]
    param(
        [string]$FolderPath = 'C:\deployment\portfolio',

        [string]$ReleaseNumber = $OctopusParameters["Octopus.Release.Number"],

        [string]$BaseUrl = 'https://dl.cloudsmith.io/public/gurdipdevops/portfolio/raw/files',

        [switch]$KeepArchives
    )

    $ErrorActionPreference = "Stop"

    # Validate release number
    if ([string]::IsNullOrWhiteSpace($ReleaseNumber)) {
        throw "ReleaseNumber is required (Octopus.Release.Number was empty)."
    }

    if ($ReleaseNumber -notmatch '^[a-zA-Z0-9][a-zA-Z0-9._+-]*$') {
        throw "Invalid release number: $ReleaseNumber"
    }

    # Validate extraction utility
    $TarExecutable = Get-Command tar.exe -ErrorAction SilentlyContinue

    if (-not $TarExecutable) {
        throw "tar.exe is not installed or available on PATH."
    }

    # Resolve deployment folder
    $FolderPath = [System.IO.Path]::GetFullPath($FolderPath)

    if ($FolderPath.TrimEnd('\') -eq
        [System.IO.Path]::GetPathRoot($FolderPath).TrimEnd('\')) {
        throw "The deployment folder cannot be a drive root."
    }

    # Build file paths
    $PackageName = "Portfolio-$ReleaseNumber.tgz"
    $PackageUrl  = "$($BaseUrl.TrimEnd('/'))/$PackageName"

    $TempFolder = Join-Path `
        -Path ([System.IO.Path]::GetTempPath()) `
        -ChildPath ([guid]::NewGuid().ToString())

    $TgzPath = Join-Path $TempFolder $PackageName

    Write-Host "========================================"
    Write-Host "Portfolio Package Deployment"
    Write-Host "========================================"
    Write-Host "Release:     $ReleaseNumber"
    Write-Host "Package:     $PackageName"
    Write-Host "Destination: $FolderPath"
    Write-Host "========================================"

    try {
        # Create temporary download directory
        New-Item -ItemType Directory `
            -Path $TempFolder `
            -Force | Out-Null

        # Download package
        Write-Host "Downloading package from Cloudsmith..."

        $ProgressPreference = 'SilentlyContinue'

        Invoke-WebRequest `
            -Uri $PackageUrl `
            -OutFile $TgzPath `
            -UseBasicParsing `
            -ErrorAction Stop

        # Validate downloaded package
        if (-not (Test-Path -LiteralPath $TgzPath)) {
            throw "Package download failed. File does not exist."
        }

        $PackageSize = (Get-Item -LiteralPath $TgzPath).Length

        if ($PackageSize -eq 0) {
            throw "Downloaded package is empty."
        }

        Write-Host "Package downloaded successfully."
        Write-Host "Package size: $([math]::Round($PackageSize / 1MB, 2)) MB"

        # Validate archive before removing existing deployment
        Write-Host "Validating package archive..."

        & $TarExecutable.Source -tzf $TgzPath | Out-Null

        if ($LASTEXITCODE -ne 0) {
            throw "Package archive validation failed."
        }

        # Ensure deployment folder exists and is empty
        if (Test-Path -LiteralPath $FolderPath) {
            Write-Host "Cleaning existing folder: $FolderPath"

            Remove-Item `
                -LiteralPath $FolderPath `
                -Recurse `
                -Force `
                -ErrorAction Stop
        }

        Write-Host "Creating deployment folder: $FolderPath"

        New-Item `
            -ItemType Directory `
            -Path $FolderPath `
            -Force | Out-Null

        # Extract package
        Write-Host "Extracting package..."

        & $TarExecutable.Source `
            -xzf $TgzPath `
            -C $FolderPath

        if ($LASTEXITCODE -ne 0) {
            throw "Package extraction failed. Exit code: $LASTEXITCODE"
        }

        # Validate extracted content
        $ExtractedFiles = @(
            Get-ChildItem `
                -LiteralPath $FolderPath `
                -Recurse `
                -File `
                -Force
        )

        if ($ExtractedFiles.Count -eq 0) {
            throw "Package extraction completed but no files were found."
        }

        Write-Host "Extracted $($ExtractedFiles.Count) files successfully."

        # Optionally retain downloaded archive
        if ($KeepArchives) {
            $ArchiveDestination = Join-Path $FolderPath $PackageName

            Copy-Item `
                -LiteralPath $TgzPath `
                -Destination $ArchiveDestination `
                -Force

            Write-Host "Archive retained: $ArchiveDestination"
        }

        Write-Host "========================================"
        Write-Host "Package deployment completed successfully."
        Write-Host "Release: $ReleaseNumber"
        Write-Host "Files extracted: $($ExtractedFiles.Count)"
        Write-Host "Location: $FolderPath"
        Write-Host "========================================"
    }
    catch {
        Write-Host "Package deployment failed." -ForegroundColor Red
        throw
    }
    finally {
        # Clean temporary download directory
        if (Test-Path -LiteralPath $TempFolder) {
            Write-Host "Cleaning temporary archive files..."

            Remove-Item `
                -LiteralPath $TempFolder `
                -Recurse `
                -Force `
                -ErrorAction SilentlyContinue
        }
    }
}

# Execute package deployment
Pull-Package
