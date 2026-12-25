import Foundation
import SwiftASN1

/// Post-quantum algorithm identifiers and human-readable labels.
///
/// OID decoding does not need ML-DSA key support, so these labels are available
/// on every OS CertScribe supports. Key generation stays behind the CryptoKit /
/// swift-certificates availability check in `CSRKeyAlgorithm`.
enum PQCAlgorithm {
    struct Entry: Equatable, Sendable {
        var oid: ASN1ObjectIdentifier
        var dotted: String
        var label: String
        var kind: Kind
    }

    enum Kind: Equatable, Sendable {
        case mlDSA
        case slhDSA
        case mlKEM
        case compositeMLDSA
    }

    /// NIST CSOR / RFC 9881. The same OID identifies the public key and the signature.
    static let mlDSA: [Entry] = [
        entry([2, 16, 840, 1, 101, 3, 4, 3, 17], "2.16.840.1.101.3.4.3.17", "ML-DSA-44", .mlDSA),
        entry([2, 16, 840, 1, 101, 3, 4, 3, 18], "2.16.840.1.101.3.4.3.18", "ML-DSA-65", .mlDSA),
        entry([2, 16, 840, 1, 101, 3, 4, 3, 19], "2.16.840.1.101.3.4.3.19", "ML-DSA-87", .mlDSA),
    ]

    /// NIST CSOR / RFC 9909 pure SLH-DSA parameter sets.
    static let slhDSA: [Entry] = [
        entry([2, 16, 840, 1, 101, 3, 4, 3, 20], "2.16.840.1.101.3.4.3.20", "SLH-DSA-SHA2-128s", .slhDSA),
        entry([2, 16, 840, 1, 101, 3, 4, 3, 21], "2.16.840.1.101.3.4.3.21", "SLH-DSA-SHA2-128f", .slhDSA),
        entry([2, 16, 840, 1, 101, 3, 4, 3, 22], "2.16.840.1.101.3.4.3.22", "SLH-DSA-SHA2-192s", .slhDSA),
        entry([2, 16, 840, 1, 101, 3, 4, 3, 23], "2.16.840.1.101.3.4.3.23", "SLH-DSA-SHA2-192f", .slhDSA),
        entry([2, 16, 840, 1, 101, 3, 4, 3, 24], "2.16.840.1.101.3.4.3.24", "SLH-DSA-SHA2-256s", .slhDSA),
        entry([2, 16, 840, 1, 101, 3, 4, 3, 25], "2.16.840.1.101.3.4.3.25", "SLH-DSA-SHA2-256f", .slhDSA),
        entry([2, 16, 840, 1, 101, 3, 4, 3, 26], "2.16.840.1.101.3.4.3.26", "SLH-DSA-SHAKE-128s", .slhDSA),
        entry([2, 16, 840, 1, 101, 3, 4, 3, 27], "2.16.840.1.101.3.4.3.27", "SLH-DSA-SHAKE-128f", .slhDSA),
        entry([2, 16, 840, 1, 101, 3, 4, 3, 28], "2.16.840.1.101.3.4.3.28", "SLH-DSA-SHAKE-192s", .slhDSA),
        entry([2, 16, 840, 1, 101, 3, 4, 3, 29], "2.16.840.1.101.3.4.3.29", "SLH-DSA-SHAKE-192f", .slhDSA),
        entry([2, 16, 840, 1, 101, 3, 4, 3, 30], "2.16.840.1.101.3.4.3.30", "SLH-DSA-SHAKE-256s", .slhDSA),
        entry([2, 16, 840, 1, 101, 3, 4, 3, 31], "2.16.840.1.101.3.4.3.31", "SLH-DSA-SHAKE-256f", .slhDSA),
    ]

    /// NIST CSOR / RFC 9935. ML-KEM is a KEM, so these appear as public-key OIDs.
    static let mlKEM: [Entry] = [
        entry([2, 16, 840, 1, 101, 3, 4, 4, 1], "2.16.840.1.101.3.4.4.1", "ML-KEM-512", .mlKEM),
        entry([2, 16, 840, 1, 101, 3, 4, 4, 2], "2.16.840.1.101.3.4.4.2", "ML-KEM-768", .mlKEM),
        entry([2, 16, 840, 1, 101, 3, 4, 4, 3], "2.16.840.1.101.3.4.4.3", "ML-KEM-1024", .mlKEM),
    ]

    /// RFC 10073 composite ML-DSA OIDs, repeated in RFC 10082. Same OID for key and signature.
    static let compositeMLDSA: [Entry] = [
        entry([1, 3, 6, 1, 5, 5, 7, 6, 37], "1.3.6.1.5.5.7.6.37", "ML-DSA-44 + RSA-2048 PSS SHA-256", .compositeMLDSA),
        entry([1, 3, 6, 1, 5, 5, 7, 6, 38], "1.3.6.1.5.5.7.6.38", "ML-DSA-44 + RSA-2048 PKCS#1 SHA-256", .compositeMLDSA),
        entry([1, 3, 6, 1, 5, 5, 7, 6, 39], "1.3.6.1.5.5.7.6.39", "ML-DSA-44 + Ed25519 SHA-512", .compositeMLDSA),
        entry([1, 3, 6, 1, 5, 5, 7, 6, 40], "1.3.6.1.5.5.7.6.40", "ML-DSA-44 + ECDSA P-256 SHA-256", .compositeMLDSA),
        entry([1, 3, 6, 1, 5, 5, 7, 6, 41], "1.3.6.1.5.5.7.6.41", "ML-DSA-65 + RSA-3072 PSS SHA-512", .compositeMLDSA),
        entry([1, 3, 6, 1, 5, 5, 7, 6, 42], "1.3.6.1.5.5.7.6.42", "ML-DSA-65 + RSA-3072 PKCS#1 SHA-512", .compositeMLDSA),
        entry([1, 3, 6, 1, 5, 5, 7, 6, 43], "1.3.6.1.5.5.7.6.43", "ML-DSA-65 + RSA-4096 PSS SHA-512", .compositeMLDSA),
        entry([1, 3, 6, 1, 5, 5, 7, 6, 44], "1.3.6.1.5.5.7.6.44", "ML-DSA-65 + RSA-4096 PKCS#1 SHA-512", .compositeMLDSA),
        entry([1, 3, 6, 1, 5, 5, 7, 6, 45], "1.3.6.1.5.5.7.6.45", "ML-DSA-65 + ECDSA P-256 SHA-512", .compositeMLDSA),
        entry([1, 3, 6, 1, 5, 5, 7, 6, 46], "1.3.6.1.5.5.7.6.46", "ML-DSA-65 + ECDSA P-384 SHA-512", .compositeMLDSA),
        entry([1, 3, 6, 1, 5, 5, 7, 6, 47], "1.3.6.1.5.5.7.6.47", "ML-DSA-65 + ECDSA brainpoolP256r1 SHA-512", .compositeMLDSA),
        entry([1, 3, 6, 1, 5, 5, 7, 6, 48], "1.3.6.1.5.5.7.6.48", "ML-DSA-65 + Ed25519 SHA-512", .compositeMLDSA),
        entry([1, 3, 6, 1, 5, 5, 7, 6, 49], "1.3.6.1.5.5.7.6.49", "ML-DSA-87 + ECDSA P-384 SHA-512", .compositeMLDSA),
        entry([1, 3, 6, 1, 5, 5, 7, 6, 50], "1.3.6.1.5.5.7.6.50", "ML-DSA-87 + ECDSA brainpoolP384r1 SHA-512", .compositeMLDSA),
        entry([1, 3, 6, 1, 5, 5, 7, 6, 51], "1.3.6.1.5.5.7.6.51", "ML-DSA-87 + Ed448 SHAKE256", .compositeMLDSA),
        entry([1, 3, 6, 1, 5, 5, 7, 6, 52], "1.3.6.1.5.5.7.6.52", "ML-DSA-87 + RSA-3072 PSS SHA-512", .compositeMLDSA),
        entry([1, 3, 6, 1, 5, 5, 7, 6, 53], "1.3.6.1.5.5.7.6.53", "ML-DSA-87 + RSA-4096 PSS SHA-512", .compositeMLDSA),
        entry([1, 3, 6, 1, 5, 5, 7, 6, 54], "1.3.6.1.5.5.7.6.54", "ML-DSA-87 + ECDSA P-521 SHA-512", .compositeMLDSA),
    ]

    static let all: [Entry] = mlDSA + slhDSA + mlKEM + compositeMLDSA

    static func entry(for oid: ASN1ObjectIdentifier) -> Entry? {
        all.first { $0.oid == oid }
    }

    static func label(for oid: ASN1ObjectIdentifier) -> String? {
        entry(for: oid)?.label
    }

    static func label(forDotted dotted: String) -> String? {
        all.first { $0.dotted == dotted }?.label
    }

    static func isPostQuantum(_ oid: ASN1ObjectIdentifier) -> Bool {
        entry(for: oid) != nil
    }

    static func isMLDSA(_ oid: ASN1ObjectIdentifier) -> Bool {
        entry(for: oid)?.kind == .mlDSA
    }

    static func isMLDSAKey(pkcs8: Data) -> Bool {
        guard let oid = CertificateDERInspector.pkcs8AlgorithmOID(in: pkcs8) else { return false }
        return isMLDSA(oid)
    }

    static func privateKeyError(forPKCS8 der: Data) -> String? {
        guard let oid = CertificateDERInspector.pkcs8AlgorithmOID(in: der),
              let entry = entry(for: oid)
        else { return nil }
        switch entry.kind {
        case .mlDSA:
            if entry.label == "ML-DSA-65" || entry.label == "ML-DSA-87" {
                if #available(macOS 26, iOS 26, *) {
                    return "This \(entry.label) private key could not be read. CertScribe accepts the RFC 9881 seed form of ML-DSA PKCS#8."
                }
                return "\(entry.label) private keys require macOS 26 / iPadOS 26."
            }
            return "\(entry.label) private keys are not supported. CertScribe can inspect \(entry.label) certificates, and it can generate ML-DSA-65 and ML-DSA-87 keys on macOS 26 / iPadOS 26."
        case .slhDSA:
            return "\(entry.label) private keys are not supported. CertScribe can inspect this algorithm in certificates."
        case .mlKEM:
            return "\(entry.label) private keys are not supported. CertScribe can inspect this algorithm in certificates."
        case .compositeMLDSA:
            return "Composite ML-DSA private keys (\(entry.label)) are not supported. CertScribe can inspect this algorithm in certificates."
        }
    }

    /// Signature-algorithm label. Unknown OIDs keep the dotted form.
    static func signatureLabel(oid: ASN1ObjectIdentifier) -> String {
        if let label = label(for: oid) { return label }
        switch oid {
        case oidValue([1, 2, 840, 10045, 4, 3, 2]):
            return "ECDSA with SHA-256"
        case oidValue([1, 2, 840, 10045, 4, 3, 3]):
            return "ECDSA with SHA-384"
        case oidValue([1, 2, 840, 10045, 4, 3, 4]):
            return "ECDSA with SHA-512"
        case oidValue([1, 2, 840, 113549, 1, 1, 5]):
            return "RSA with SHA-1"
        case oidValue([1, 2, 840, 113549, 1, 1, 11]):
            return "RSA with SHA-256"
        case oidValue([1, 2, 840, 113549, 1, 1, 12]):
            return "RSA with SHA-384"
        case oidValue([1, 2, 840, 113549, 1, 1, 13]):
            return "RSA with SHA-512"
        case oidValue([1, 3, 101, 112]):
            return "Ed25519"
        default:
            return dotted(oid)
        }
    }

    static func publicKeyLabel(oid: ASN1ObjectIdentifier, fallback: String) -> String {
        if let label = label(for: oid) { return label }
        switch oid {
        case oidValue([1, 2, 840, 113549, 1, 1, 1]):
            return fallback.hasPrefix("RSA") ? fallback : "RSA"
        case oidValue([1, 2, 840, 10045, 2, 1]):
            return fallback
        case oidValue([1, 3, 101, 112]):
            return "Ed25519"
        default:
            return fallback.isEmpty ? dotted(oid) : fallback
        }
    }

    static func dotted(_ oid: ASN1ObjectIdentifier) -> String {
        String(describing: oid)
    }

    static func oidValue(_ nodes: [UInt]) -> ASN1ObjectIdentifier {
        try! ASN1ObjectIdentifier(elements: nodes)
    }

    private static func entry(
        _ nodes: [UInt],
        _ dotted: String,
        _ label: String,
        _ kind: Kind
    ) -> Entry {
        Entry(oid: oidValue(nodes), dotted: dotted, label: label, kind: kind)
    }
}

extension CSRKeyAlgorithm {
    /// ML-DSA key generation follows swift-certificates 1.23.1: macOS 26 / iOS 26.
    static var mldsaAvailabilityNote: String {
        "Requires macOS 26 / iPadOS 26"
    }

    var isMLDSA: Bool {
        self == .mldsa65 || self == .mldsa87
    }

    var isAvailableOnThisOS: Bool {
        guard isMLDSA else { return true }
        if #available(macOS 26, iOS 26, *) {
            return true
        }
        return false
    }

    var pickerLabel: String {
        if isMLDSA && !isAvailableOnThisOS {
            return "\(displayName) (\(Self.mldsaAvailabilityNote))"
        }
        return displayName
    }

    /// PKCS#12 export stays off for ML-DSA. Inspector import uses `SecPKCS12Import`,
    /// which is not verified to open ML-DSA identities.
    var supportsPKCS12Export: Bool {
        !isMLDSA
    }
}
