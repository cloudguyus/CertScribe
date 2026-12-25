import Foundation
import SwiftASN1
import X509
import _CryptoExtras

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// Builds development X.509 v3 certificates with swift-certificates.
/// All work stays in process: no AppKit, UIKit, Security, OpenSSL, or extra packages.
enum TestCertificateGenerator {
    static let defaultRootCommonName = "CertScribe Test Root CA"
    static let validityDayRange = 1...3_650

    /// Validates inputs, generates keys, and signs certificates off the calling actor.
    static func generate(_ request: TestCertificateRequest) async throws -> GeneratedTestCertificate {
        let normalized = try validate(request)
        return try await Task.detached(priority: .userInitiated) {
            try generateSynchronously(normalized)
        }.value
    }

    /// Checks subject fields, SANs, and validity without generating a key.
    @discardableResult
    static func validate(_ request: TestCertificateRequest) throws -> TestCertificateRequest {
        var normalized = request
        normalized.leaf = normalize(request.leaf)
        normalized.root = normalize(request.root)
        normalized.subjectAlternativeNames = request.subjectAlternativeNames

        guard !normalized.leaf.commonName.isEmpty else {
            throw TestCertificateGeneratorError.emptyCommonName
        }
        try validateCountry(normalized.leaf.country, original: request.leaf.country, root: false)
        guard validityDayRange.contains(normalized.validityDays) else {
            throw TestCertificateGeneratorError.invalidValidityDays(request.validityDays)
        }

        if normalized.mode == .rootCAAndLeaf {
            guard !normalized.root.commonName.isEmpty else {
                throw TestCertificateGeneratorError.emptyRootCommonName
            }
            try validateCountry(normalized.root.country, original: request.root.country, root: true)
            guard validityDayRange.contains(normalized.rootValidityDays) else {
                throw TestCertificateGeneratorError.invalidRootValidityDays(request.rootValidityDays)
            }
        }

        guard normalized.keyAlgorithm.isAvailableOnThisOS else {
            throw TestCertificateGeneratorError.algorithmUnavailable(
                "\(normalized.keyAlgorithm.displayName) \(CSRKeyAlgorithm.mldsaAvailabilityNote)."
            )
        }

        do {
            _ = try SANParser.parse(normalized.subjectAlternativeNames)
        } catch let error as CSRGeneratorError {
            if case .invalidSubjectAlternativeName(let value) = error {
                throw TestCertificateGeneratorError.invalidSubjectAlternativeName(value)
            }
            throw TestCertificateGeneratorError.generationFailed(error.localizedDescription)
        }
        return normalized
    }

    /// Bundles the leaf certificate, optional root CA certificate, and leaf private key.
    static func exportPKCS12(
        from generated: GeneratedTestCertificate,
        passphrase: String,
        confirmation: String,
        options: PKCS12BuildOptions = .default
    ) throws -> Data {
        guard generated.keyAlgorithm.supportsPKCS12Export else {
            throw TestCertificateGeneratorError.pkcs12UnsupportedForMLDSA
        }
        guard !passphrase.isEmpty else {
            throw TestCertificateGeneratorError.passphraseRequired
        }
        guard passphrase == confirmation else {
            throw TestCertificateGeneratorError.passphraseMismatch
        }
        var certificates = [generated.leafCertificateDER]
        if let root = generated.rootCertificateDER {
            certificates.append(root)
        }
        do {
            return try PKCS12Codec.build(
                certificates: certificates,
                privateKeyPKCS8: generated.leafPrivateKeyPKCS8,
                passphrase: passphrase,
                friendlyName: generated.leafCommonName,
                options: options
            )
        } catch let error as TestCertificateGeneratorError {
            throw error
        } catch {
            throw TestCertificateGeneratorError.generationFailed(error.localizedDescription)
        }
    }

    // MARK: - Generation

    private static func generateSynchronously(_ request: TestCertificateRequest) throws -> GeneratedTestCertificate {
        let names = try parseSANs(request.subjectAlternativeNames)
        let now = Date()
        let notBefore = now.addingTimeInterval(-300)

        switch request.mode {
        case .selfSignedLeaf:
            return try issueSelfSignedLeaf(request, names: names, now: now, notBefore: notBefore)
        case .rootCAAndLeaf:
            return try issueRootAndLeaf(request, names: names, now: now, notBefore: notBefore)
        }
    }

    private static func issueSelfSignedLeaf(
        _ request: TestCertificateRequest,
        names: [ClassifiedSAN],
        now: Date,
        notBefore: Date
    ) throws -> GeneratedTestCertificate {
        let leafKey = try makeKey(request.keyAlgorithm)
        let subject = try makeSubject(request.leaf)
        let notAfter = notBefore.addingTimeInterval(TimeInterval(request.validityDays) * 86_400)
        let leaf = try issueCertificate(
            subject: subject,
            issuer: subject,
            publicKey: leafKey.privateKey.publicKey,
            issuerKey: leafKey.privateKey,
            algorithm: request.keyAlgorithm,
            notBefore: notBefore,
            notAfter: notAfter,
            extensions: try leafExtensions(
                publicKey: leafKey.privateKey.publicKey,
                issuerSKI: nil,
                names: names,
                usage: request.usageProfile,
                keyAlgorithm: request.keyAlgorithm
            )
        )
        let leafPEM = PEMEncoding.certificate(from: leaf.der)
        return GeneratedTestCertificate(
            mode: .selfSignedLeaf,
            leafCertificatePEM: leafPEM,
            leafCertificateDER: leaf.der,
            leafPrivateKeyPEM: leafKey.pkcs8PEM,
            leafPrivateKeyPKCS8: leafKey.pkcs8DER,
            rootCertificatePEM: nil,
            rootCertificateDER: nil,
            rootPrivateKeyPEM: nil,
            rootPrivateKeyPKCS8: nil,
            chainPEM: leafPEM,
            leafSubjectDisplay: String(describing: subject),
            rootSubjectDisplay: nil,
            leafSerialHex: hexSerial(leaf.certificate.serialNumber),
            rootSerialHex: nil,
            leafNotBefore: leaf.certificate.notValidBefore,
            leafNotAfter: leaf.certificate.notValidAfter,
            rootNotBefore: nil,
            rootNotAfter: nil,
            keyAlgorithm: request.keyAlgorithm,
            usageProfile: request.usageProfile,
            subjectAlternativeNames: names,
            generatedAt: now,
            leafCommonName: request.leaf.commonName,
            rootCommonName: nil
        )
    }

    private static func issueRootAndLeaf(
        _ request: TestCertificateRequest,
        names: [ClassifiedSAN],
        now: Date,
        notBefore: Date
    ) throws -> GeneratedTestCertificate {
        let rootKey = try makeKey(request.keyAlgorithm)
        let leafKey = try makeKey(request.keyAlgorithm)
        let rootSubject = try makeSubject(request.root)
        let leafSubject = try makeSubject(request.leaf)
        let rootNotAfter = notBefore.addingTimeInterval(TimeInterval(request.rootValidityDays) * 86_400)
        var leafNotAfter = notBefore.addingTimeInterval(TimeInterval(request.validityDays) * 86_400)
        if leafNotAfter > rootNotAfter {
            leafNotAfter = rootNotAfter
        }
        guard leafNotAfter > notBefore else {
            throw TestCertificateGeneratorError.generationFailed("The leaf validity window is empty after matching the root CA.")
        }

        let rootSKI = SubjectKeyIdentifier(hash: rootKey.privateKey.publicKey)
        let root = try issueCertificate(
            subject: rootSubject,
            issuer: rootSubject,
            publicKey: rootKey.privateKey.publicKey,
            issuerKey: rootKey.privateKey,
            algorithm: request.keyAlgorithm,
            notBefore: notBefore,
            notAfter: rootNotAfter,
            extensions: try Certificate.Extensions {
                Critical(BasicConstraints.isCertificateAuthority(maxPathLength: 0))
                Critical(KeyUsage(keyCertSign: true, cRLSign: true))
                rootSKI
                AuthorityKeyIdentifier(keyIdentifier: rootSKI.keyIdentifier)
            }
        )
        let leaf = try issueCertificate(
            subject: leafSubject,
            issuer: rootSubject,
            publicKey: leafKey.privateKey.publicKey,
            issuerKey: rootKey.privateKey,
            algorithm: request.keyAlgorithm,
            notBefore: notBefore,
            notAfter: leafNotAfter,
            extensions: try leafExtensions(
                publicKey: leafKey.privateKey.publicKey,
                issuerSKI: rootSKI,
                names: names,
                usage: request.usageProfile,
                keyAlgorithm: request.keyAlgorithm
            )
        )

        let leafPEM = PEMEncoding.certificate(from: leaf.der)
        let rootPEM = PEMEncoding.certificate(from: root.der)
        return GeneratedTestCertificate(
            mode: .rootCAAndLeaf,
            leafCertificatePEM: leafPEM,
            leafCertificateDER: leaf.der,
            leafPrivateKeyPEM: leafKey.pkcs8PEM,
            leafPrivateKeyPKCS8: leafKey.pkcs8DER,
            rootCertificatePEM: rootPEM,
            rootCertificateDER: root.der,
            rootPrivateKeyPEM: rootKey.pkcs8PEM,
            rootPrivateKeyPKCS8: rootKey.pkcs8DER,
            chainPEM: leafPEM + rootPEM,
            leafSubjectDisplay: String(describing: leafSubject),
            rootSubjectDisplay: String(describing: rootSubject),
            leafSerialHex: hexSerial(leaf.certificate.serialNumber),
            rootSerialHex: hexSerial(root.certificate.serialNumber),
            leafNotBefore: leaf.certificate.notValidBefore,
            leafNotAfter: leaf.certificate.notValidAfter,
            rootNotBefore: root.certificate.notValidBefore,
            rootNotAfter: root.certificate.notValidAfter,
            keyAlgorithm: request.keyAlgorithm,
            usageProfile: request.usageProfile,
            subjectAlternativeNames: names,
            generatedAt: now,
            leafCommonName: request.leaf.commonName,
            rootCommonName: request.root.commonName
        )
    }

    private struct IssuedCertificate {
        var certificate: Certificate
        var der: Data
    }

    private static func issueCertificate(
        subject: DistinguishedName,
        issuer: DistinguishedName,
        publicKey: Certificate.PublicKey,
        issuerKey: Certificate.PrivateKey,
        algorithm: CSRKeyAlgorithm,
        notBefore: Date,
        notAfter: Date,
        extensions: Certificate.Extensions
    ) throws -> IssuedCertificate {
        do {
            let certificate = try Certificate(
                version: .v3,
                serialNumber: try randomSerialNumber(),
                publicKey: publicKey,
                notValidBefore: notBefore,
                notValidAfter: notAfter,
                issuer: issuer,
                subject: subject,
                signatureAlgorithm: signatureAlgorithm(for: algorithm),
                extensions: extensions,
                issuerPrivateKey: issuerKey
            )
            var serializer = DER.Serializer()
            try serializer.serialize(certificate)
            return IssuedCertificate(certificate: certificate, der: Data(serializer.serializedBytes))
        } catch let error as TestCertificateGeneratorError {
            throw error
        } catch {
            throw TestCertificateGeneratorError.generationFailed(error.localizedDescription)
        }
    }

    private static func leafExtensions(
        publicKey: Certificate.PublicKey,
        issuerSKI: SubjectKeyIdentifier?,
        names: [ClassifiedSAN],
        usage: TestCertificateUsageProfile,
        keyAlgorithm: CSRKeyAlgorithm
    ) throws -> Certificate.Extensions {
        let ski = SubjectKeyIdentifier(hash: publicKey)
        let aki = AuthorityKeyIdentifier(keyIdentifier: (issuerSKI ?? ski).keyIdentifier)
        let isRSA = keyAlgorithm == .rsa2048 || keyAlgorithm == .rsa4096
        do {
            return try Certificate.Extensions {
                Critical(BasicConstraints.notCertificateAuthority)
                Critical(keyUsage(for: usage, isRSA: isRSA))
                try extendedKeyUsage(for: usage)
                ski
                aki
                if !names.isEmpty {
                    SubjectAlternativeNames(generalNames(from: names))
                }
            }
        } catch {
            throw TestCertificateGeneratorError.generationFailed(error.localizedDescription)
        }
    }

    private static func keyUsage(for usage: TestCertificateUsageProfile, isRSA: Bool) -> KeyUsage {
        switch usage {
        case .tlsServer, .serverAndClient:
            return KeyUsage(digitalSignature: true, keyEncipherment: isRSA)
        case .tlsClient:
            return KeyUsage(digitalSignature: true)
        }
    }

    private static func extendedKeyUsage(for usage: TestCertificateUsageProfile) throws -> ExtendedKeyUsage {
        switch usage {
        case .tlsServer:
            return try ExtendedKeyUsage([.serverAuth])
        case .tlsClient:
            return try ExtendedKeyUsage([.clientAuth])
        case .serverAndClient:
            return try ExtendedKeyUsage([.serverAuth, .clientAuth])
        }
    }

    private static func generalNames(from names: [ClassifiedSAN]) -> [GeneralName] {
        names.map { san in
            switch san.kind {
            case .dns:
                return .dnsName(san.value)
            case .ipv4, .ipv6:
                return .ipAddress(ASN1OctetString(contentBytes: ArraySlice(san.addressBytes)))
            case .email:
                return .rfc822Name(san.value)
            }
        }
    }

    private static func makeSubject(_ subject: TestCertificateSubject) throws -> DistinguishedName {
        do {
            return try DistinguishedName {
                if !subject.country.isEmpty {
                    CountryName(subject.country)
                }
                if !subject.stateOrProvince.isEmpty {
                    StateOrProvinceName(subject.stateOrProvince)
                }
                if !subject.locality.isEmpty {
                    LocalityName(subject.locality)
                }
                if !subject.organization.isEmpty {
                    OrganizationName(subject.organization)
                }
                if !subject.organizationalUnit.isEmpty {
                    OrganizationalUnitName(subject.organizationalUnit)
                }
                CommonName(subject.commonName)
            }
        } catch {
            throw TestCertificateGeneratorError.generationFailed(error.localizedDescription)
        }
    }

    private struct KeyMaterial {
        var privateKey: Certificate.PrivateKey
        var pkcs8PEM: String
        var pkcs8DER: Data
    }

    private static func makeKey(_ algorithm: CSRKeyAlgorithm) throws -> KeyMaterial {
        do {
            switch algorithm {
            case .ecdsaP256:
                let key = P256.Signing.PrivateKey()
                let wrapped = Certificate.PrivateKey(key)
                return try material(from: wrapped, fallbackPEM: key.pemRepresentation)
            case .ecdsaP384:
                let key = P384.Signing.PrivateKey()
                let wrapped = Certificate.PrivateKey(key)
                return try material(from: wrapped, fallbackPEM: key.pemRepresentation)
            case .rsa2048:
                let key = try _RSA.Signing.PrivateKey(keySize: .bits2048)
                return try rsaMaterial(key)
            case .rsa4096:
                let key = try _RSA.Signing.PrivateKey(keySize: .bits4096)
                return try rsaMaterial(key)
            case .mldsa65:
                return try mldsa65Material()
            case .mldsa87:
                return try mldsa87Material()
            }
        } catch let error as TestCertificateGeneratorError {
            throw error
        } catch {
            throw TestCertificateGeneratorError.generationFailed(error.localizedDescription)
        }
    }

    private static func mldsa65Material() throws -> KeyMaterial {
        guard #available(macOS 26, iOS 26, *) else {
            throw TestCertificateGeneratorError.algorithmUnavailable("ML-DSA-65 \(CSRKeyAlgorithm.mldsaAvailabilityNote).")
        }
        let key = try MLDSA65.PrivateKey()
        return try material(from: Certificate.PrivateKey(key), fallbackPEM: "")
    }

    private static func mldsa87Material() throws -> KeyMaterial {
        guard #available(macOS 26, iOS 26, *) else {
            throw TestCertificateGeneratorError.algorithmUnavailable("ML-DSA-87 \(CSRKeyAlgorithm.mldsaAvailabilityNote).")
        }
        let key = try MLDSA87.PrivateKey()
        return try material(from: Certificate.PrivateKey(key), fallbackPEM: "")
    }

    private static func rsaMaterial(_ key: _RSA.Signing.PrivateKey) throws -> KeyMaterial {
        let pem = normalizedPEM(key.pkcs8PEMRepresentation)
        guard let der = PEMCodec.blocks(in: pem).first?.der else {
            throw TestCertificateGeneratorError.generationFailed("The RSA private key could not be exported as PKCS#8.")
        }
        return KeyMaterial(privateKey: Certificate.PrivateKey(key), pkcs8PEM: pem, pkcs8DER: der)
    }

    /// `Certificate.PrivateKey.serializeAsPEM()` writes PKCS#8 for elliptic-curve keys.
    /// RSA keys serialize as PKCS#1, so those are exported with `_RSA.Signing.PrivateKey`.
    private static func material(from privateKey: Certificate.PrivateKey, fallbackPEM: String) throws -> KeyMaterial {
        let serialized = try privateKey.serializeAsPEM()
        let pem: String
        if serialized.discriminator == "PRIVATE KEY" {
            pem = normalizedPEM(serialized.pemString)
        } else {
            let fallback = normalizedPEM(fallbackPEM)
            guard fallback.contains("-----BEGIN PRIVATE KEY-----") else {
                throw TestCertificateGeneratorError.generationFailed("The private key could not be exported as PKCS#8 PEM.")
            }
            pem = fallback
        }
        guard let der = PEMCodec.blocks(in: pem).first?.der else {
            throw TestCertificateGeneratorError.generationFailed("The private key could not be exported as PKCS#8.")
        }
        return KeyMaterial(privateKey: privateKey, pkcs8PEM: pem, pkcs8DER: der)
    }

    /// CSPRNG 16-byte serial with the top bit cleared so the DER INTEGER is positive and ≤ 20 octets.
    static func randomSerialNumber() throws -> Certificate.SerialNumber {
        var bytes = (0..<16).map { _ in UInt8.random(in: .min ... .max) }
        bytes[0] &= 0x7F
        // Keep a non-zero high byte so the serial stays 16 octets and DER never
        // needs a leading 0x00 pad after a stripped leading zero.
        if bytes[0] == 0 {
            bytes[0] = 0x01
        }
        return Certificate.SerialNumber(bytes: ArraySlice(bytes))
    }

    private static func signatureAlgorithm(for algorithm: CSRKeyAlgorithm) -> Certificate.SignatureAlgorithm {
        switch algorithm {
        case .ecdsaP256:
            return .ecdsaWithSHA256
        case .ecdsaP384:
            return .ecdsaWithSHA384
        case .rsa2048, .rsa4096:
            return .sha256WithRSAEncryption
        case .mldsa65:
            return .mldsa65
        case .mldsa87:
            return .mldsa87
        }
    }

    private static func parseSANs(_ text: String) throws -> [ClassifiedSAN] {
        do {
            return try SANParser.parse(text)
        } catch let error as CSRGeneratorError {
            if case .invalidSubjectAlternativeName(let value) = error {
                throw TestCertificateGeneratorError.invalidSubjectAlternativeName(value)
            }
            throw TestCertificateGeneratorError.generationFailed(error.localizedDescription)
        }
    }

    private static func normalize(_ subject: TestCertificateSubject) -> TestCertificateSubject {
        TestCertificateSubject(
            commonName: subject.commonName.trimmingCharacters(in: .whitespacesAndNewlines),
            organization: subject.organization.trimmingCharacters(in: .whitespacesAndNewlines),
            organizationalUnit: subject.organizationalUnit.trimmingCharacters(in: .whitespacesAndNewlines),
            locality: subject.locality.trimmingCharacters(in: .whitespacesAndNewlines),
            stateOrProvince: subject.stateOrProvince.trimmingCharacters(in: .whitespacesAndNewlines),
            country: subject.country.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        )
    }

    private static func validateCountry(_ country: String, original: String, root: Bool) throws {
        guard !country.isEmpty else { return }
        guard isISOCountryCode(country) else {
            let raw = original.trimmingCharacters(in: .whitespacesAndNewlines)
            throw root
                ? TestCertificateGeneratorError.invalidRootCountryCode(raw)
                : TestCertificateGeneratorError.invalidCountryCode(raw)
        }
    }

    private static func isISOCountryCode(_ value: String) -> Bool {
        value.count == 2 && value.unicodeScalars.allSatisfy { scalar in
            scalar.value >= 65 && scalar.value <= 90
        }
    }

    private static func hexSerial(_ serial: Certificate.SerialNumber) -> String {
        serial.bytes.map { String(format: "%02X", $0) }.joined(separator: ":")
    }

    private static func normalizedPEM(_ pem: String) -> String {
        var text = pem.trimmingCharacters(in: .whitespacesAndNewlines)
        if !text.hasSuffix("\n") {
            text.append("\n")
        }
        return text
    }
}
