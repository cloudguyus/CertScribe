import Foundation
import SwiftASN1
import X509
import _CryptoExtras

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// Builds PKCS#10 certificate signing requests with swift-certificates.
/// All work stays in process: no AppKit, no OpenSSL, and no extra packages.
enum CSRGenerator {
    /// Validates inputs, generates a key, and signs a CSR off the calling actor.
    static func generate(_ request: CSRRequest) async throws -> GeneratedCSR {
        let normalized = try validate(request)
        return try await Task.detached(priority: .userInitiated) {
            try generateSynchronously(normalized)
        }.value
    }

    /// Checks subject fields and SANs without generating a key.
    @discardableResult
    static func validate(_ request: CSRRequest) throws -> CSRRequest {
        var normalized = request
        normalized.commonName = request.commonName.trimmingCharacters(in: .whitespacesAndNewlines)
        normalized.organization = request.organization.trimmingCharacters(in: .whitespacesAndNewlines)
        normalized.organizationalUnit = request.organizationalUnit.trimmingCharacters(in: .whitespacesAndNewlines)
        normalized.locality = request.locality.trimmingCharacters(in: .whitespacesAndNewlines)
        normalized.stateOrProvince = request.stateOrProvince.trimmingCharacters(in: .whitespacesAndNewlines)
        normalized.country = request.country.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        normalized.emailAddress = request.emailAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        normalized.subjectAlternativeNames = request.subjectAlternativeNames

        guard !normalized.commonName.isEmpty else {
            throw CSRGeneratorError.emptyCommonName
        }
        if !normalized.country.isEmpty {
            guard isISOCountryCode(normalized.country) else {
                throw CSRGeneratorError.invalidCountryCode(request.country.trimmingCharacters(in: .whitespacesAndNewlines))
            }
        }
        if !normalized.emailAddress.isEmpty {
            guard SANParser.isValidEmailAddress(normalized.emailAddress) else {
                throw CSRGeneratorError.invalidEmailAddress(normalized.emailAddress)
            }
        }
        _ = try SANParser.parse(normalized.subjectAlternativeNames)
        guard normalized.keyAlgorithm.isAvailableOnThisOS else {
            throw CSRGeneratorError.algorithmUnavailable(
                "\(normalized.keyAlgorithm.displayName) \(CSRKeyAlgorithm.mldsaAvailabilityNote)."
            )
        }
        return normalized
    }

    static func parseSubjectAlternativeNames(_ text: String) throws -> [ClassifiedSAN] {
        try SANParser.parse(text)
    }

    static func sanitizedFileName(from commonName: String) -> String {
        let trimmed = commonName.trimmingCharacters(in: .whitespacesAndNewlines)
        let replaced = trimmed
            .replacingOccurrences(of: "*", with: "wildcard")
            .map { character -> Character in
                if character.isLetter || character.isNumber || character == "." || character == "-" || character == "_" {
                    return character
                }
                return "-"
            }
        let collapsed = String(replaced)
            .replacingOccurrences(of: "-{2,}", with: "-", options: .regularExpression)
            .trimmingCharacters(in: CharacterSet(charactersIn: "-."))
        return collapsed.isEmpty ? "certificate" : collapsed
    }

    // MARK: - Generation

    private static func generateSynchronously(_ request: CSRRequest) throws -> GeneratedCSR {
        let names = try SANParser.parse(request.subjectAlternativeNames)
        let subject = try makeSubject(request)
        let material = try makeKey(request.keyAlgorithm)
        let attributes = try makeAttributes(names)

        let csr: CertificateSigningRequest
        do {
            csr = try CertificateSigningRequest(
                version: .v1,
                subject: subject,
                privateKey: material.privateKey,
                attributes: attributes
            )
        } catch {
            throw CSRGeneratorError.generationFailed(error.localizedDescription)
        }

        let csrPEM: String
        let csrDER: Data
        do {
            csrPEM = try csr.serializeAsPEM().pemString
            var serializer = DER.Serializer()
            try serializer.serialize(csr)
            csrDER = Data(serializer.serializedBytes)
        } catch {
            throw CSRGeneratorError.generationFailed(error.localizedDescription)
        }

        return GeneratedCSR(
            csrPEM: csrPEM,
            csrDER: csrDER,
            privateKeyPEM: material.pkcs8PEM,
            publicKeySHA256Fingerprint: try fingerprint(of: material.privateKey.publicKey),
            subjectDisplay: String(describing: subject),
            keyAlgorithm: request.keyAlgorithm,
            subjectAlternativeNames: names,
            generatedAt: Date(),
            commonName: request.commonName
        )
    }

    private static func makeSubject(_ request: CSRRequest) throws -> DistinguishedName {
        do {
            return try DistinguishedName {
                if !request.country.isEmpty {
                    CountryName(request.country)
                }
                if !request.stateOrProvince.isEmpty {
                    StateOrProvinceName(request.stateOrProvince)
                }
                if !request.locality.isEmpty {
                    LocalityName(request.locality)
                }
                if !request.organization.isEmpty {
                    OrganizationName(request.organization)
                }
                if !request.organizationalUnit.isEmpty {
                    OrganizationalUnitName(request.organizationalUnit)
                }
                CommonName(request.commonName)
                if !request.emailAddress.isEmpty {
                    EmailAddress(request.emailAddress)
                }
            }
        } catch {
            throw CSRGeneratorError.generationFailed(error.localizedDescription)
        }
    }

    private static func makeAttributes(_ names: [ClassifiedSAN]) throws -> CertificateSigningRequest.Attributes {
        guard !names.isEmpty else {
            return CertificateSigningRequest.Attributes()
        }
        do {
            let generalNames: [GeneralName] = names.map { san in
                switch san.kind {
                case .dns:
                    return .dnsName(san.value)
                case .ipv4, .ipv6:
                    return .ipAddress(ASN1OctetString(contentBytes: ArraySlice(san.addressBytes)))
                case .email:
                    return .rfc822Name(san.value)
                }
            }
            let extensions = try Certificate.Extensions {
                SubjectAlternativeNames(generalNames)
            }
            return try CertificateSigningRequest.Attributes([
                .init(ExtensionRequest(extensions: extensions)),
            ])
        } catch {
            throw CSRGeneratorError.generationFailed(error.localizedDescription)
        }
    }

    private struct KeyMaterial {
        var privateKey: Certificate.PrivateKey
        var pkcs8PEM: String
    }

    private static func makeKey(_ algorithm: CSRKeyAlgorithm) throws -> KeyMaterial {
        do {
            switch algorithm {
            case .ecdsaP256:
                let key = P256.Signing.PrivateKey()
                let wrapped = Certificate.PrivateKey(key)
                return KeyMaterial(privateKey: wrapped, pkcs8PEM: try pkcs8PEM(from: wrapped, fallback: key.pemRepresentation))
            case .ecdsaP384:
                let key = P384.Signing.PrivateKey()
                let wrapped = Certificate.PrivateKey(key)
                return KeyMaterial(privateKey: wrapped, pkcs8PEM: try pkcs8PEM(from: wrapped, fallback: key.pemRepresentation))
            case .rsa2048:
                let key = try _RSA.Signing.PrivateKey(keySize: .bits2048)
                return KeyMaterial(
                    privateKey: Certificate.PrivateKey(key),
                    pkcs8PEM: normalizedPEM(key.pkcs8PEMRepresentation)
                )
            case .rsa4096:
                let key = try _RSA.Signing.PrivateKey(keySize: .bits4096)
                return KeyMaterial(
                    privateKey: Certificate.PrivateKey(key),
                    pkcs8PEM: normalizedPEM(key.pkcs8PEMRepresentation)
                )
            case .mldsa65:
                return try mldsa65Material()
            case .mldsa87:
                return try mldsa87Material()
            }
        } catch let error as CSRGeneratorError {
            throw error
        } catch {
            throw CSRGeneratorError.generationFailed(error.localizedDescription)
        }
    }

    private static func mldsa65Material() throws -> KeyMaterial {
        guard #available(macOS 26, iOS 26, *) else {
            throw CSRGeneratorError.algorithmUnavailable("ML-DSA-65 \(CSRKeyAlgorithm.mldsaAvailabilityNote).")
        }
        let key = try MLDSA65.PrivateKey()
        let wrapped = Certificate.PrivateKey(key)
        return KeyMaterial(privateKey: wrapped, pkcs8PEM: try pkcs8PEM(from: wrapped, fallback: ""))
    }

    private static func mldsa87Material() throws -> KeyMaterial {
        guard #available(macOS 26, iOS 26, *) else {
            throw CSRGeneratorError.algorithmUnavailable("ML-DSA-87 \(CSRKeyAlgorithm.mldsaAvailabilityNote).")
        }
        let key = try MLDSA87.PrivateKey()
        let wrapped = Certificate.PrivateKey(key)
        return KeyMaterial(privateKey: wrapped, pkcs8PEM: try pkcs8PEM(from: wrapped, fallback: ""))
    }

    /// `Certificate.PrivateKey.serializeAsPEM()` writes PKCS#8 for elliptic-curve keys.
    /// RSA keys serialize as PKCS#1 (`RSA PRIVATE KEY`), so those are exported with
    /// `_RSA.Signing.PrivateKey.pkcs8PEMRepresentation` instead.
    private static func pkcs8PEM(from privateKey: Certificate.PrivateKey, fallback: String) throws -> String {
        let serialized = try privateKey.serializeAsPEM()
        if serialized.discriminator == "PRIVATE KEY" {
            return normalizedPEM(serialized.pemString)
        }
        let fallbackPEM = normalizedPEM(fallback)
        if fallbackPEM.contains("-----BEGIN PRIVATE KEY-----") {
            return fallbackPEM
        }
        throw CSRGeneratorError.generationFailed("The private key could not be exported as PKCS#8 PEM.")
    }

    private static func fingerprint(of publicKey: Certificate.PublicKey) throws -> String {
        do {
            var serializer = DER.Serializer()
            try serializer.serialize(publicKey)
            let digest = SHA256.hash(data: Data(serializer.serializedBytes))
            return digest.map { String(format: "%02X", $0) }.joined(separator: ":")
        } catch {
            throw CSRGeneratorError.generationFailed(error.localizedDescription)
        }
    }

    private static func normalizedPEM(_ pem: String) -> String {
        var text = pem.trimmingCharacters(in: .whitespacesAndNewlines)
        if !text.hasSuffix("\n") {
            text.append("\n")
        }
        return text
    }

    private static func isISOCountryCode(_ value: String) -> Bool {
        value.count == 2 && value.unicodeScalars.allSatisfy { scalar in
            scalar.value >= 65 && scalar.value <= 90
        }
    }

}
