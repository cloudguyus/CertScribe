import Foundation

enum CertificateInputFormat: String, Sendable, Equatable {
    case pem
    case der
    case pkcs7DER
    case pkcs7PEM
    case pkcs12

    var displayName: String {
        switch self {
        case .pem: return "PEM"
        case .der: return "DER"
        case .pkcs7DER: return "PKCS#7 DER"
        case .pkcs7PEM: return "PKCS#7 PEM"
        case .pkcs12: return "PKCS#12"
        }
    }
}

enum ConverterOutputFormat: String, CaseIterable, Identifiable, Sendable {
    case pem
    case der
    case pkcs7DER
    case pkcs7PEM
    case pkcs12
    case pfx

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .pem: return "PEM"
        case .der: return "DER"
        case .pkcs7DER: return "PKCS#7 (.p7b)"
        case .pkcs7PEM: return "PKCS#7 PEM"
        case .pkcs12: return "PKCS#12 (.p12)"
        case .pfx: return "PKCS#12 (.pfx)"
        }
    }

    var fileExtension: String {
        switch self {
        case .pem: return "pem"
        case .der: return "der"
        case .pkcs7DER, .pkcs7PEM: return "p7b"
        case .pkcs12: return "p12"
        case .pfx: return "pfx"
        }
    }

    var isPKCS12: Bool {
        self == .pkcs12 || self == .pfx
    }
}

/// Certificates and an optional private key loaded for conversion. Key bytes stay in memory.
struct ConverterInput: Sendable {
    var format: CertificateInputFormat
    var fileName: String
    var certificateDERs: [Data]
    var leafSubject: String
    var leafCommonName: String
    var chainCount: Int
    var hasPrivateKey: Bool
    var privateKeyPKCS8: Data?
    var needsPassword: Bool

    var certificateCount: Int { certificateDERs.count }

    var defaultBaseName: String {
        CSRGenerator.sanitizedFileName(from: leafCommonName.isEmpty ? "certificate" : leafCommonName)
    }
}

struct ConversionResult: Sendable {
    var data: Data
    var fileName: String
    var note: String?
}

struct PKCS12BuildOptions: Sendable {
    var encryptionIterations: Int
    var macIterations: Int

    static let `default` = PKCS12BuildOptions(encryptionIterations: 100_000, macIterations: 100_000)
    static let testing = PKCS12BuildOptions(encryptionIterations: 2_048, macIterations: 2_048)
}

enum CertificateConverterError: Error, Equatable, LocalizedError, Sendable {
    case empty
    case malformed(String)
    case notACertificate
    case privateKeyUnreadable
    case encryptedPrivateKey
    case pkcs12PasswordRequired
    case pkcs12WrongPassword
    case pkcs12LegacyEncryption
    case pkcs7NotACertificateBundle
    case missingPrivateKey
    case keyDoesNotMatchCertificate
    case passphraseRequired
    case passphraseMismatch
    case privateKeyExportUnavailable
    case encryptionFailed
    case unsupportedPrivateKey(String)
    case pkcs12UnsupportedForMLDSA

    var errorDescription: String? {
        switch self {
        case .empty:
            return "The file is empty."
        case .malformed(let reason):
            return reason
        case .notACertificate:
            return "This file is not a certificate, PKCS#7 bundle, or PKCS#12 bundle."
        case .privateKeyUnreadable:
            return "The private key could not be read. Use PKCS#8, SEC1 EC, or PKCS#1 RSA in PEM or DER."
        case .unsupportedPrivateKey(let reason):
            return reason
        case .pkcs12UnsupportedForMLDSA:
            return "PKCS#12 export is not available for ML-DSA keys. CertScribe opens PKCS#12 with Apple's importer, which is not verified to import ML-DSA identities. Export PEM, DER, or a PKCS#8 private key instead."
        case .encryptedPrivateKey:
            return "Encrypted private keys are not supported. Decrypt the key and try again."
        case .pkcs12PasswordRequired:
            return "This PKCS#12 file needs a password."
        case .pkcs12WrongPassword:
            return "The password is incorrect."
        case .pkcs12LegacyEncryption:
            return "This PKCS#12 file uses encryption CertScribe cannot open. Export it again with AES-256."
        case .pkcs7NotACertificateBundle:
            return "This PKCS#7 file is signed or enveloped data, not a certificate bundle."
        case .missingPrivateKey:
            return "A private key is required to create a PKCS#12 file."
        case .keyDoesNotMatchCertificate:
            return "The private key does not match the leaf certificate."
        case .passphraseRequired:
            return "Enter a passphrase for the PKCS#12 file."
        case .passphraseMismatch:
            return "The PKCS#12 passphrases do not match."
        case .privateKeyExportUnavailable:
            return "This file does not contain a private key to export."
        case .encryptionFailed:
            return "The PKCS#12 file could not be encrypted."
        }
    }
}
