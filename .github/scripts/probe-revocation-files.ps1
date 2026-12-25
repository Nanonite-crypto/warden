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

function New-Root([string]$Name) {
    $key = [System.Security.Cryptography.RSA]::Create(2048)
    $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        "CN=Warden Probe Root $Name, O=Warden Test", $key, $sha256, $padding)
    $request.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
    $request.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
            [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]'KeyCertSign, CrlSign, DigitalSignature', $true))
    $request.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($request.PublicKey, $false))
    $root = $request.CreateSelfSigned($now.AddDays(-1), $now.AddDays(30))
    [IO.File]::WriteAllBytes((Join-Path $Out "root-$Name.cer"), $root.RawData)
    $root
}

# A certificate under a root of its own, which names `Address` as the
# place of the list of revoked certificates. A root of its own each: a
# list that Windows has from an issuer answers for every certificate of
# that issuer, whatever address the certificate names.
function New-Leaf([string]$Name, [string[]]$Address) {
    $root = New-Root $Name
    $key = [System.Security.Cryptography.RSA]::Create(2048)
    $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        "CN=Warden Probe $Name, O=Warden Test", $key, $sha256, $padding)
    $request.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true))
    if ($Address) {
        $request.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.CertificateRevocationListBuilder]::BuildCrlDistributionPointExtension(
                [string[]]$Address))
    }
    $serial = [byte[]]::new(8)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($serial)
    $serial[0] = $serial[0] -band 0x7F
    $certificate = $request.Create($root, $now.AddDays(-1), $now.AddDays(29), $serial)
    [IO.File]::WriteAllBytes((Join-Path $Out "$Name.cer"), $certificate.RawData)
    Write-Host "made $Name, which names $Address"
    @{ Root = $root; Certificate = $certificate }
}

function New-List([string]$File, $Made, [bool]$NamesIt, [int]$DaysValid) {
    $builder = [System.Security.Cryptography.X509Certificates.CertificateRevocationListBuilder]::new()
    if ($NamesIt) { $builder.AddEntry($Made.Certificate) | Out-Null }
    $next = $now.AddDays($DaysValid)
    $this = $now.AddDays([Math]::Min(-1, $DaysValid - 2))
    [IO.File]::WriteAllBytes(
        (Join-Path $Out $File),
        $builder.Build($Made.Root, [System.Numerics.BigInteger]1, $next, $sha256, $padding, $this))
}

# Nothing listens at the first address. At the second something takes
# the call and never answers. The third serves the lists below.
New-Leaf 'a' 'http://127.0.0.1:47911/a.crl' | Out-Null
New-Leaf 'b' 'http://127.0.0.1:47912/b.crl' | Out-Null
New-List 'c.crl' (New-Leaf 'c' 'http://127.0.0.1:47913/c.crl') $false 7
New-List 'd.crl' (New-Leaf 'd' 'http://127.0.0.1:47913/d.crl') $true 7
New-List 'e.crl' (New-Leaf 'e' '') $false 7
# A list for f that is not valid yet: its time begins in three days.
$f = New-Leaf 'f' 'http://127.0.0.1:47913/missing.crl'
$early = [System.Security.Cryptography.X509Certificates.CertificateRevocationListBuilder]::new()
[IO.File]::WriteAllBytes(
    (Join-Path $Out 'f-early.crl'),
    $early.Build($f.Root, [System.Numerics.BigInteger]1, $now.AddDays(10), $sha256, $padding, $now.AddDays(3)))
New-Leaf 'g' 'http://127.0.0.1:47913/garbage.crl' | Out-Null
# A list whose time is over.
New-List 'h.crl' (New-Leaf 'h' 'http://127.0.0.1:47913/h.crl') $false -1
# A list of another issuer than the certificate's.
$other = New-Leaf 'other' ''
New-Leaf 'i' 'http://127.0.0.1:47913/i.crl' | Out-Null
New-List 'i.crl' $other $false 7
New-Leaf 'j' 'http://127.0.0.1:47912/j.crl' | Out-Null
New-Leaf 'k' 'http://127.0.0.1:47912/k.crl' | Out-Null
# Two addresses: the first never answers, the second serves the list.
New-List 'l.crl' (New-Leaf 'l' @('http://127.0.0.1:47912/l.crl', 'http://127.0.0.1:47913/l.crl')) $false 7
# Listeners that do not behave: a list a byte a second, zeros without
# end, a name that nobody knows, and the first line of an answer a byte
# a second.
New-List 'm.crl' (New-Leaf 'm' 'http://127.0.0.1:47914/m.crl') $false 7
New-Leaf 'n' 'http://127.0.0.1:47915/n.crl' | Out-Null
New-Leaf 'o' 'http://warden-probe.invalid/o.crl' | Out-Null
New-Leaf 'p' 'http://127.0.0.1:47916/p.crl' | Out-Null
New-List 'q.crl' (New-Leaf 'q' 'http://127.0.0.1:47914/q.crl') $false 7
# For the questions that a process of its own asks: zeros without end.
New-Leaf 'r' 'http://127.0.0.1:47917/r.crl' | Out-Null
New-Leaf 's' 'http://127.0.0.1:47917/s.crl' | Out-Null
New-Leaf 't' 'http://127.0.0.1:47917/t.crl' | Out-Null
New-Leaf 'u' 'http://127.0.0.1:47918/u.crl' | Out-Null
New-Leaf 'w' 'http://127.0.0.1:47918/w.crl' | Out-Null
New-List 'v.crl' (New-Leaf 'v' 'http://127.0.0.1:47919/v.crl') $false 7
# An address that sends its callers elsewhere, and one that wants them
# to log in. The names lead to this computer, by its own list of names.
New-List 'xa-moved.crl' (New-Leaf 'xa' 'http://127.0.0.1:47920/xa.crl') $false 7
New-List 'xb-moved.crl' (New-Leaf 'xb' 'http://probe.warden-test.example:47920/xb.crl') $false 7
New-Leaf 'xc' 'http://probe.warden-test.example:47920/xc.crl' | Out-Null
New-Leaf 'xd' 'http://probe.warden-test.example:47920/xd.crl' | Out-Null
New-Leaf 'xe' 'http://probe.warden-test.example:47920/xe.crl' | Out-Null
New-Leaf 'xf' 'http://probe.warden-test.example:47920/xf.crl' | Out-Null
New-Leaf 'za' 'http://127.0.0.1:47922/za.crl' | Out-Null
New-Leaf 'zb' 'http://probe.warden-test.example:47922/zb.crl' | Out-Null
New-Leaf 'zc' 'http://probe-short:47922/zc.crl' | Out-Null

[IO.File]::WriteAllBytes((Join-Path $Out 'garbage.crl'), [byte[]](1..64))
Get-ChildItem -LiteralPath $Out | ForEach-Object { Write-Host "$($_.Name): $($_.Length) bytes" }
