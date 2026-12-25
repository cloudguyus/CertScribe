# <img src="CertScribe/Assets.xcassets/AppIcon.appiconset/icon_128x128@2x.png" alt="CertScribe app icon" width="96" height="96" align="absmiddle"> CertScribe

CertScribe is a native macOS and iPadOS X.509 certificate viewer and inspector. Open a `.cer`, `.crt`, `.der`, `.pem`, PKCS#12 (`.p12`, `.pfx`), or PKCS#7 (`.p7b`, `.p7c`) file and review the certificate, chain, and trust result without importing it into Keychain and without OpenSSL.

The official build is the one published from [github.com/cloudguyus/CertScribe](https://github.com/cloudguyus/CertScribe).

Create CSR builds a PKCS#10 request and an in-memory private key. Convert rewrites certificates among PEM, DER, PKCS#7, and PKCS#12. Test Cert creates a self-signed leaf, or a test root CA plus a signed leaf, for development and testing only.

## What you can do

- Drop a certificate on the window, or use Open. macOS and iPadOS can also open a certificate file with CertScribe from Finder, Files, or Mail.
- **Clear** in Inspect returns to the empty drop area after a certificate, an error, or a PKCS#12 password prompt.
- **Convert** reads PEM, DER, PKCS#7, or PKCS#12 and writes PEM, DER, PKCS#7, or a new PKCS#12 file. A PKCS#12 password or export passphrase stays in memory and is discarded. Certificate export never includes a private key. Exporting a PKCS#8 private key is a separate action.
- **Inspect** shows friendly names for post-quantum algorithms, including ML-DSA-44/65/87, the twelve SLH-DSA parameter sets, ML-KEM-512/768/1024, and the RFC 10073 composite ML-DSA identifiers. The field list stays available when this device's Security framework cannot build a trust object or open the macOS certificate panel for that certificate.
- **Create CSR** and **Test Cert** build a development certificate with ECDSA P-256, ECDSA P-384, RSA 2048, or RSA 4096. ECDSA P-256 is the default. ML-DSA-65 and ML-DSA-87 are available on macOS 26 or iPadOS 26. On earlier systems those choices stay visible and marked as requiring macOS 26 / iPadOS 26. Choose a self-signed leaf or a test root CA that signs the leaf. DNS, IPv4, IPv6, and email SANs are accepted. **Inspect in CertScribe** loads the generated certificate or chain into the inspector. Private keys stay in memory until you export PKCS#8 PEM or, for ECDSA and RSA, a PKCS#12 file. ML-DSA PKCS#12 export is not offered. These certificates are not publicly trusted.
- PKCS#12 (`.p12`, `.pfx`) opens after a password prompt. Leave the password blank when the file has none. Blank-password encodings differ by platform: macOS opens a file whose MAC uses a zero-length password, and iPadOS opens OpenSSL 3's unmodified blank-password export. The encoding that platform cannot import is listed under What it refuses. Every certificate in the bundle is listed, leaf first. When a private key is present, CertScribe shows its type and size only. The password and the key bytes are discarded after import and are not added to Keychain. A Keychain export that uses RC2 or 3DES opens when this device can decrypt it.
- PKCS#7 (`.p7b`, `.p7c`) opens a certs-only bundle in DER or PEM (`-----BEGIN PKCS7-----`). Certificates are ordered leaf to root when they chain, and a certificate that does not chain is marked.
- The header shows the subject, issuer, serial number, and the not-before and not-after dates, with a trust badge beside the name.
- **System view** is the default on macOS. It is the macOS certificate panel for the selected certificate. That panel only sees the selected certificate, without its chain, so CertScribe hides the panel's own trust line. The trust badge and Certification Path show the chain trust result. Trust settings in that panel cannot be edited. On iPadOS, Inspect shows the field list for the selected certificate.
- **View Text** shows the selected certificate as `-----BEGIN CERTIFICATE-----` … `-----END CERTIFICATE-----` text. You can select it.
- **Copy Certificate** copies that same text. The toolbar Copy command does this too, unless RAW is on.
- **RAW** lists each field and its value. The field list is a fixed-width column, and the value uses the rest of the pane. Copy then copies the selected field.
- A file with more than one certificate lists them in a sidebar. The window title is the file name. The selected certificate is the one on screen. Trust evaluation treats that certificate as the leaf and includes the others from the file.
- **Certification Path** shows the chain the system built and the evaluation result.
- **Fetch intermediates** stays off unless you turn it on. Off, trust uses the certificates in the file and the local trust store. On, that trust check may download a missing intermediate. It does not import anything into Keychain, and it cannot make an expired or untrusted certificate trusted.

## What it refuses

- A PEM file that contains a private key. The key bytes are not shown.
- A PKCS#7 file that is signed or enveloped data, rather than a certificate bundle.
- Certificate revocation lists. Those are not supported yet.
- A blank-password `.p12` whose encoding this platform's `SecPKCS12Import` cannot open. On macOS, that is an unmodified OpenSSL 3 export: OpenSSL writes two null bytes into the MAC and a zero-length password into the AES encryption. On iPadOS, that is the rewritten zero-length MAC form that macOS opens. CertScribe says: This PKCS#12 file uses a blank-password encoding that this device cannot import. Export it again and set a password. It does not call the file corrupt or the password wrong.
- A PKCS#12 file whose encryption is legacy RC2 or 3DES, when this device cannot decrypt it. CertScribe says: This PKCS#12 file uses legacy RC2 or 3DES encryption, which this device cannot open. Export it again with AES-256. The password is not reported as wrong when the cipher is the problem.

CertScribe keeps the certificate in memory. It does not add it to a keychain.

How to regenerate the test bundles and check them on a Mac is in [docs/TESTING-PKCS.md](docs/TESTING-PKCS.md).

## Requirements

macOS 15 or later, or iPadOS 18 or later. The published Mac app is a universal binary for Apple silicon (arm64) and Intel (x86_64). The iPad app uses the same bundle identifier, `com.cloudguyus.CertScribe`, for Universal Purchase. It runs on iPad only, in all four orientations, including Split View, Slide Over, and Stage Manager. Post-quantum certificate inspection works on those minimum versions. ML-DSA-65 and ML-DSA-87 key generation requires macOS 26 or iPadOS 26.

## Install with Homebrew

```
brew install --cask cloudguyus/tap/certscribe
```

Upgrade with:

```
brew upgrade --cask cloudguyus/tap/certscribe
```

This is a public tap under the cloudguyus account. It is not the untapped `brew install --cask certscribe` catalog.

The bundle identifier is `com.cloudguyus.CertScribe`.

## Install from a download

Download `CertScribe-<version>.zip` from the [releases](https://github.com/cloudguyus/CertScribe/releases) page, unzip it, and move `CertScribe.app` to Applications.

Release builds are signed with a Developer ID Application certificate and notarized by Apple. After you move `CertScribe.app` to Applications, open it normally. The Homebrew cask installs that same signed and notarized app.

`brew upgrade --cask cloudguyus/tap/certscribe` updates an existing install.

## Privacy

The certificate stays in memory for the session. The network is used only while Fetch intermediates is on, and only for that trust check. CertScribe collects no personal data. See [PRIVACY.md](PRIVACY.md).

## Open source notices

CertScribe includes Apple's swift-certificates, swift-asn1, and swift-crypto packages. License and NOTICE texts are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The same file is bundled in the app and can be opened from About CertScribe or Help > Open Source Notices.

## Disclaimer

CertScribe is provided for informational use only, as-is, without warranty of any kind. See [LICENSE](LICENSE).

## License

MIT. Copyright (c) 2026 cloudguyus. Copies of this code keep that copyright notice. See [LICENSE](LICENSE).

## Publishing a version

Bump `MARKETING_VERSION` in the Xcode project so it matches the tag, commit, and push a tag such as `v1.1.0`. The release workflow builds a universal app (arm64 and x86_64), signs it with Developer ID, notarizes and staples it with Apple, publishes `CertScribe-1.1.0.zip` on GitHub, and updates the Homebrew tap checksum.
