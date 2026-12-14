# Manager signing material (public)

Everything here is public on purpose: the certificate, the keystore, and
the keystore passwords. This lets anyone rebuild and sign an
`a556e-manager.apk` that the A556E `kernelsu.ko` recognises.

| File | Purpose |
|------|---------|
| `manager-cert.der` | self-signed EC P-256 certificate (DER, public) |
| `manager-cert.env` | DER size/hash baked into `kernelsu.ko` |
| `a556e-manager.jks` | keystore with the private key (alias `a556e`) |
| `credentials.env` | keystore/key passwords and relative keystore path |

Certificate details:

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

`scripts/build_manager.sh` reads `credentials.env`, resolves
`KEYSTORE_FILE` relative to this directory, and signs the APK with it. It
then verifies the APK's signer hash against `manager-cert.env` and fails
the build on a mismatch.

Verify:

```bash
openssl x509 -inform der -in manager-cert.der -noout -subject -dates -fingerprint -sha256
sha256sum manager-cert.der   # == MANAGER_CERT_HASH
keytool -list -keystore a556e-manager.jks \
  -storepass "$(grep '^STORE_PASSWORD' credentials.env | cut -d= -f2-)"
apksigner verify --print-certs ../path/to/a556e-manager.apk
```

Security note: because the private key is published, **anyone can sign a
manager APK that the A556E kernel accepts**. Do not reuse this key for
anything else, and do not treat the manager identity as a secret. If the
key ever needs to be rotated, regenerate the keystore, update
`manager-cert.env`, and rebuild `kernelsu.ko` so the new hash is embedded.
