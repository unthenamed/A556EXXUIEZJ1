# Manager signing certificate (public part)

`manager-cert.der` is the self-signed EC P-256 certificate used to sign
`a556e-manager.apk` (package `gksglg.xqqehj.rfznpe`, label "Updates").

| Item | Value |
|------|-------|
| Subject | `C=ID, O=A556E, CN=A556E` |
| Signature | `SHA256withECDSA`, 256-bit EC (secp256r1) |
| Serial | `EB15F289DB70C67C` |
| Validity | 2026-12-13 → 2056-12-05 |
| DER size | 376 bytes (`0x178`) |
| SHA-256 | `fb0cd35df99a51a134c5bd84c50a82a4958ee087e87649a7dd1dfa734fc29efa` |

`manager-cert.env` holds the size/hash that `scripts/build_kernelsu_lkm.sh`
bakes into `kernelsu.ko`. The APK must be signed with the matching key or
the kernel will not treat it as the manager.

Verify:

```bash
openssl x509 -inform der -in manager-cert.der -noout -subject -dates -fingerprint -sha256
sha256sum manager-cert.der   # == MANAGER_CERT_HASH
apksigner verify --print-certs ../path/to/a556e-manager.apk
```

The private keystore (`a556e-manager.jks`) and its credentials are **not**
in this repo; keep a backup, because a new APK signed with another key
will not be recognised until the kernel is rebuilt with the new hash.
