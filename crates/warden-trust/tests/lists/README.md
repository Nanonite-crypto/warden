# Made-up certificates and lists of revoked certificates

Test material for the check that asks about listed signers. Nothing here
stands for anybody: the names are made up, the keys were thrown away when
the files were made, and no machine trusts any of these certificates. The
tests hand them to Windows and never put one into a store of Windows'.

`make.sh` made all of it with OpenSSL 3 from `lists.cnf`. Running it again
makes new keys, and so a new set of files that belong together.

| File | What it is |
|---|---|
| `root.cer` | An authority, "Warden Test Lists Root". |
| `other-root.cer` | Another authority with the same name and another key. |
| `other-authority.cer` | An authority with another name. |
| `signer.cer` | A certificate that the first authority issued. It names `http://lists.warden-test.example/full.crl` as the place of its list. |

The lists are the first authority's unless the table says otherwise.

| File | What it is |
|---|---|
| `full.crl` | A full list that does not name the certificate. |
| `names-it.crl` | A full list that names it. |
| `user-only.crl` | A list for the certificates of users only. |
| `same-point.crl` | A list for the place that the certificate names. |
| `unknown-plain.crl` | A list with a part that nobody knows, marked as one that need not be understood. |
| `early.crl` | A list whose time begins in 2120. |
| `ca-only.crl`, `names-it-ca-only.crl` | Lists for the certificates of authorities only. |
| `other-point.crl` | A list for another place than the certificate names. |
| `some-reasons.crl` | A list of only some reasons. |
| `indirect.crl` | A list that its issuer makes for other issuers. |
| `delta.crl`, `names-it-delta.crl` | Lists of changes alone. |
| `unknown-critical.crl` | A list with a part that nobody knows, marked as one that has to be understood. |
| `expired.crl`, `names-it-expired.crl` | Lists whose time was over on 10 December 2026. |
| `other-key.crl` | A full list of the second authority. |
| `other-authority.crl` | A full list of the third authority. |

The certificates are good from 1 December 2026 to 1 December 2126, and
the lists that are in their time run out on that last day, so that the
tests do not stop passing with the years.
