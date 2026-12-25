<#
.SYNOPSIS
    Makes the lists of revoked certificates for the test chain that
    signed-test-files.ps1 made.

.DESCRIPTION
    That script made a root, an authority under it and a publisher under
    that, and left their keys in the certificate store of the runner's
    user. This one signs four lists with those keys:

    - lists\authority-good.crl     the root's list, which names nothing
    - lists\authority-revoked.crl  the root's list, which names the
                                   authority's certificate
    - lists\publisher-good.crl     the authority's list, which names nothing
    - lists\publisher-revoked.crl  the authority's list, which names the
                                   publisher's certificate

    Nothing is added to any certificate store, and nothing is sent
    anywhere. A test serves the lists at an address of the machine while
    it runs. For PowerShell 7: the older PowerShell has nothing that makes
    such a list.

.PARAMETER Out
    The folder that signed-test-files.ps1 wrote to.
#>
[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$Out)

$ErrorActionPreference = 'Stop'

$made = Get-Content -LiteralPath (Join-Path $Out 'fixtures.json') -Raw | ConvertFrom-Json
if (-not $made.listed) { throw 'fixtures.json names no chain to make lists for.' }
$root = Get-Item -LiteralPath "Cert:\CurrentUser\My\$($made.listed.root)"
$authority = Get-Item -LiteralPath "Cert:\CurrentUser\My\$($made.listed.authority)"
$publisher = Get-Item -LiteralPath "Cert:\CurrentUser\My\$($made.listed.publisher)"

$lists = Join-Path $Out 'lists'
New-Item -ItemType Directory -Force -Path $lists | Out-Null

$sha256 = [System.Security.Cryptography.HashAlgorithmName]::SHA256
$padding = [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
$now = [DateTimeOffset]::UtcNow

# A list of `Issuer`, good from yesterday for a week, which names
# `Revoked` if there is one.
function New-List([string]$File, $Issuer, $Revoked) {
    $builder = [System.Security.Cryptography.X509Certificates.CertificateRevocationListBuilder]::new()
    if ($Revoked) { $builder.AddEntry($Revoked) | Out-Null }
    $bytes = $builder.Build($Issuer, [System.Numerics.BigInteger]1, $now.AddDays(7), $sha256, $padding, $now.AddDays(-1))
    [IO.File]::WriteAllBytes((Join-Path $lists $File), $bytes)
    Write-Host "$($File): $($bytes.Length) bytes, signed by $($Issuer.Subject)"
}

New-List 'authority-good.crl' $root $null
New-List 'authority-revoked.crl' $root $authority
New-List 'publisher-good.crl' $authority $null
New-List 'publisher-revoked.crl' $authority $publisher
