$ErrorActionPreference = 'Stop'
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("signing-test-" + [guid]::NewGuid())
$profileEku = '1.3.6.1.4.1.311.97.463203905.194164305.189419576.777365369'
$verifyScript = Join-Path $PSScriptRoot '../scripts/Verify-Signatures.ps1'
$rsa = [System.Security.Cryptography.RSA]::Create(2048)
$certificates = @()

function Get-AuthenticodeSignature {
    param([string]$LiteralPath)
    return @{
        Status = 'Valid'
        SignerCertificate = $global:TestSigningCertificate
        TimeStamperCertificate = $null
    }
}

function New-TestCertificate([string[]]$Ekus) {
    $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        'CN=Test Signer', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
    )
    if ($Ekus.Count -gt 0) {
        $oids = [System.Security.Cryptography.OidCollection]::new()
        foreach ($oid in $Ekus) {
            [void]$oids.Add([System.Security.Cryptography.Oid]::new($oid))
        }
        $request.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids, $false)
        )
    }
    return $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(1))
}

try {
    [void](New-Item -ItemType Directory -Path $work)
    @{
        azure = @{
            expected_subject = 'CN=Test Signer'
            profile_eku = $profileEku
            signer_root_sha256 = @('root')
            timestamp_root_sha256 = @('root')
        }
    } | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $work 'policy.json')
    @{ files = @(@{ path = 'test.exe' }) } |
        ConvertTo-Json -Depth 4 | Set-Content (Join-Path $work 'evidence.json')

    foreach ($case in @(
        @{ ekus = @(); expected = 'Missing enhanced key usage extension' },
        @{ ekus = @('1.3.6.1.5.5.7.3.3'); expected = 'Unexpected profile EKU' },
        @{ ekus = @('1.3.6.1.5.5.7.3.3', $profileEku); expected = 'Missing RFC 3161 timestamp' }
    )) {
        $global:TestSigningCertificate = New-TestCertificate $case.ekus
        $certificates += $global:TestSigningCertificate
        $actual = $null
        try {
            & $verifyScript -Work $work
        }
        catch {
            $actual = $_.Exception.Message
        }
        if ($actual -notlike "$($case.expected)*") {
            throw "Expected '$($case.expected)' but got '$actual'"
        }
    }
    Write-Output 'Profile EKU verification tests passed.'
}
finally {
    foreach ($certificate in $certificates) { $certificate.Dispose() }
    Remove-Variable -Name TestSigningCertificate -Scope Global -ErrorAction SilentlyContinue
    $rsa.Dispose()
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
}
