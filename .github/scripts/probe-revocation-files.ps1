<#
.SYNOPSIS
    Makes certificates for the probe of how Windows asks whether a
    certificate was revoked: a root, and under it certificates that each
    name an address on this machine as the place of the list of revoked
    certificates. And two such lists, signed by the root.

.DESCRIPTION
    Nothing is added to any certificate store, and nothing is signed with
    these certificates but the two lists. For PowerShell 7.
#>
[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$Out)

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Out = (Resolve-Path -LiteralPath $Out).Path

$sha256 = [System.Security.Cryptography.HashAlgorithmName]::SHA256
$padding = [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
$now = [DateTimeOffset]::UtcNow

$rootKey = [System.Security.Cryptography.RSA]::Create(2048)
$rootRequest = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
    'CN=Warden Probe Root, O=Warden Test', $rootKey, $sha256, $padding)
$rootRequest.CertificateExtensions.Add(
    [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
$rootRequest.CertificateExtensions.Add(
    [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
        [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]'KeyCertSign, CrlSign, DigitalSignature', $true))
$rootRequest.CertificateExtensions.Add(
    [System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($rootRequest.PublicKey, $false))
$root = $rootRequest.CreateSelfSigned($now.AddDays(-1), $now.AddDays(30))
[IO.File]::WriteAllBytes((Join-Path $Out 'root.cer'), $root.RawData)

function New-Leaf([string]$Name, [string]$Address) {
    $key = [System.Security.Cryptography.RSA]::Create(2048)
    $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        "CN=Warden Probe $Name, O=Warden Test", $key, $sha256, $padding)
    $request.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true))
    if ($Address) {
        $request.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.CertificateRevocationListBuilder]::BuildCrlDistributionPointExtension(
                [string[]]@($Address)))
    }
    $serial = [byte[]]::new(8)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($serial)
    $serial[0] = $serial[0] -band 0x7F
    $certificate = $request.Create($root, $now.AddDays(-1), $now.AddDays(29), $serial)
    [IO.File]::WriteAllBytes((Join-Path $Out "$Name.cer"), $certificate.RawData)
    Write-Host "made $Name, which names $Address"
    $certificate
}

# Nothing listens at the first address. At the second something takes
# the call and never answers. The third serves the lists below.
New-Leaf 'a' 'http://127.0.0.1:47911/a.crl' | Out-Null
New-Leaf 'b' 'http://127.0.0.1:47912/b.crl' | Out-Null
New-Leaf 'c' 'http://127.0.0.1:47913/good.crl' | Out-Null
$revoked = New-Leaf 'd' 'http://127.0.0.1:47913/d.crl'
New-Leaf 'e' '' | Out-Null
New-Leaf 'f' 'http://127.0.0.1:47913/missing.crl' | Out-Null
New-Leaf 'g' 'http://127.0.0.1:47913/garbage.crl' | Out-Null

$good = [System.Security.Cryptography.X509Certificates.CertificateRevocationListBuilder]::new()
[IO.File]::WriteAllBytes(
    (Join-Path $Out 'good.crl'),
    $good.Build($root, [System.Numerics.BigInteger]1, $now.AddDays(7), $sha256, $padding))

$listing = [System.Security.Cryptography.X509Certificates.CertificateRevocationListBuilder]::new()
$listing.AddEntry($revoked) | Out-Null
[IO.File]::WriteAllBytes(
    (Join-Path $Out 'd.crl'),
    $listing.Build($root, [System.Numerics.BigInteger]2, $now.AddDays(7), $sha256, $padding))

[IO.File]::WriteAllBytes((Join-Path $Out 'garbage.crl'), [byte[]](1..64))
Get-ChildItem -LiteralPath $Out | ForEach-Object { Write-Host "$($_.Name): $($_.Length) bytes" }
