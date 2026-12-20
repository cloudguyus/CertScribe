# CertScribe Privacy Policy

Last updated: 20 December 2026

CertScribe is a native macOS and iPadOS app for inspecting, requesting, converting, and generating test X.509 certificates. This policy describes what the app does with data on your Mac or iPad.

## Data collection

CertScribe does not collect personal data.

The app has:

- no accounts
- no analytics or telemetry
- no advertising
- no tracking
- no crash-reporting service operated by the publisher

Certificate files you open stay on your Mac or iPad. CertScribe reads them into memory for the current session so it can show the certificate, chain, and trust result, create a CSR, convert a certificate format, or generate a test certificate. It does not import certificates or private keys into Keychain.

When you convert a file, private keys and PKCS#12 passphrases stay in memory for that conversion. They are not logged or written to disk unless you explicitly export a PKCS#8 private key or save a converted file. Certificate-only exports never include a private key.

When you generate a test certificate, the private keys and any PKCS#12 passphrase stay in memory. They are not logged, saved in preferences, or added to Keychain. A PKCS#8 private key or PKCS#12 file is written only when you export it. Certificate PEM and DER exports never include a private key.

## Network use

CertScribe makes network requests only when you turn on **Fetch intermediates**.

That option is off by default. When it is on, system trust evaluation may download a missing intermediate certificate from a CA server listed in the certificate's Authority Information Access (AIA) extension. Those requests go to the CA hosts named in that certificate. CertScribe does not send the certificate, its private key, or any personal data to the publisher.

When **Fetch intermediates** is off, trust evaluation uses the certificates in the file and the local trust store only.

## Files and permissions

CertScribe is sandboxed. It reads a certificate or key file only after you open it, drop it on the window, or ask Finder, Files, or Mail to open it with CertScribe. Saving a CSR, converted certificate, test certificate, PKCS#12 bundle, or private key writes only to the location you choose in the save panel.

The sidebar divider position may be remembered in the app's own preferences on this Mac. That preference stays on the device and is not sent anywhere.

## Children

CertScribe is a developer tools app for inspecting certificate files. It does not knowingly collect personal data from anyone, including children.

## Changes

If this policy changes, the updated text will be published with the app and in this repository.

## Contact

Questions about this policy can be filed on the project repository: [https://github.com/cloudguyus/CertScribe](https://github.com/cloudguyus/CertScribe).
