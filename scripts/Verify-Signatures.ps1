param(
    [Parameter(Mandatory = $true)][string]$Work
)

$ErrorActionPreference = 'Stop'
$policy = Get-Content -Raw (Join-Path $Work 'policy.json') | ConvertFrom-Json
$evidence = Get-Content -Raw (Join-Path $Work 'evidence.json') | ConvertFrom-Json
$expectedSignerRoots = @($policy.azure.signer_root_sha256 | ForEach-Object { $_.ToLowerInvariant() })
$expectedTimestampRoots = @($policy.azure.timestamp_root_sha256 | ForEach-Object { $_.ToLowerInvariant() })
$expectedProfileEku = $policy.azure.profile_eku

function Get-RootSha256([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate) {
    $chain = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
    try {
        if (-not $chain.Build($Certificate)) {
            throw "Certificate chain validation failed: $($chain.ChainStatus.StatusInformation -join '; ')"
        }
        $root = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate
        $bytes = [System.Security.Cryptography.SHA256]::HashData($root.RawData)
        return [Convert]::ToHexString($bytes).ToLowerInvariant()
    }
    finally {
        $chain.Dispose()
    }
}

$results = foreach ($item in $evidence.files) {
    $path = Join-Path (Join-Path $Work 'signing') ($item.path -replace '/', '\')
    $signature = Get-AuthenticodeSignature -LiteralPath $path
    if ($signature.Status -ne 'Valid') {
        throw "Authenticode verification failed for $($item.path): $($signature.StatusMessage)"
    }
    if ($signature.SignerCertificate.Subject -cne $policy.azure.expected_subject) {
        throw "Unexpected signer subject for $($item.path)"
    }
    $ekuExtension = $signature.SignerCertificate.Extensions |
        Where-Object { $_.Oid.Value -eq '2.5.29.37' } |
        Select-Object -First 1
    if (-not $ekuExtension) {
        throw "Missing enhanced key usage extension for $($item.path)"
    }
    $eku = [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new(
        $ekuExtension,
        $false
    )
    $ekuOids = @($eku.EnhancedKeyUsages | ForEach-Object { $_.Value })
    if ($expectedProfileEku -notin $ekuOids) {
        throw "Unexpected profile EKU for $($item.path)"
    }
    if (-not $signature.TimeStamperCertificate) {
        throw "Missing RFC 3161 timestamp for $($item.path)"
    }
    $signerRoot = Get-RootSha256 $signature.SignerCertificate
    $timestampRoot = Get-RootSha256 $signature.TimeStamperCertificate
    if ($signerRoot -notin $expectedSignerRoots) {
        throw "Unexpected signer root certificate for $($item.path)"
    }
    if ($timestampRoot -notin $expectedTimestampRoots) {
        throw "Unexpected timestamp root certificate for $($item.path)"
    }
    [ordered]@{
        path = $item.path
        valid = $true
        subject = $signature.SignerCertificate.Subject
        profile_eku = $expectedProfileEku
        signer_thumbprint = $signature.SignerCertificate.Thumbprint
        signer_root_sha256 = $signerRoot
        timestamped = $true
        timestamp_subject = $signature.TimeStamperCertificate.Subject
        timestamp_root_sha256 = $timestampRoot
    }
}

ConvertTo-Json -InputObject @($results) -Depth 6 |
    Set-Content (Join-Path $Work 'signature-verification.json') -Encoding utf8
