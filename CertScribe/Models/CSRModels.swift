import Foundation

/// Key algorithms offered by the CSR generator. ECDSA P-256 is the default.
enum CSRKeyAlgorithm: String, CaseIterable, Identifiable, Sendable {
    case ecdsaP256
    case ecdsaP384
    case rsa2048
    case rsa4096
    case mldsa65
    case mldsa87

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .ecdsaP256:
            return "ECDSA P-256"
        case .ecdsaP384:
            return "ECDSA P-384"
        case .rsa2048:
            return "RSA 2048"
        case .rsa4096:
            return "RSA 4096"
        case .mldsa65:
            return "ML-DSA-65"
        case .mldsa87:
            return "ML-DSA-87"
        }
    }
}

/// Preferred on-disk encoding when saving a generated CSR.
enum CSROutputFormat: String, CaseIterable, Identifiable, Sendable {
    case pem
    case der

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .pem:
            return "PEM"
        case .der:
            return "DER"
        }
    }

    var fileExtension: String {
        switch self {
        case .pem:
            return "csr"
        case .der:
            return "der"
        }
    }
}

/// How a Subject Alternative Name was classified.
enum SANKind: String, Sendable, Hashable {
    case dns
    case ipv4
    case ipv6
    case email

    var displayName: String {
        switch self {
        case .dns:
            return "DNS"
        case .ipv4:
            return "IPv4"
        case .ipv6:
            return "IPv6"
        case .email:
            return "Email"
        }
    }
}

/// One parsed SAN, ready to embed in a CSR.
struct ClassifiedSAN: Hashable, Sendable, Identifiable {
    var kind: SANKind
    /// Canonical display value (lowercased DNS, dotted IPv4, compressed-style original IPv6 text).
    var value: String
    /// Raw address bytes for IP SANs. Empty for DNS names.
    var addressBytes: [UInt8]

    var id: String { "\(kind.rawValue):\(value)" }

    var summary: String { "\(kind.displayName): \(value)" }
}

/// Subject DN and SAN inputs for CSR generation.
struct CSRRequest: Sendable, Equatable {
    var commonName: String
    var organization: String
    var organizationalUnit: String
    var locality: String
    var stateOrProvince: String
    var country: String
    var emailAddress: String
    var subjectAlternativeNames: String
    var keyAlgorithm: CSRKeyAlgorithm

    init(
        commonName: String = "",
        organization: String = "",
        organizationalUnit: String = "",
        locality: String = "",
        stateOrProvince: String = "",
        country: String = "",
        emailAddress: String = "",
        subjectAlternativeNames: String = "",
        keyAlgorithm: CSRKeyAlgorithm = .ecdsaP256
    ) {
        self.commonName = commonName
        self.organization = organization
        self.organizationalUnit = organizationalUnit
        self.locality = locality
        self.stateOrProvince = stateOrProvince
        self.country = country
        self.emailAddress = emailAddress
        self.subjectAlternativeNames = subjectAlternativeNames
        self.keyAlgorithm = keyAlgorithm
    }
}

/// CSR, matching private key, and summary metadata. The private key stays in memory.
struct GeneratedCSR: Sendable {
    var csrPEM: String
    var csrDER: Data
    var privateKeyPEM: String
    var publicKeySHA256Fingerprint: String
    var subjectDisplay: String
    var keyAlgorithm: CSRKeyAlgorithm
    var subjectAlternativeNames: [ClassifiedSAN]
    var generatedAt: Date
    var commonName: String

    var keyAlgorithmDisplayName: String { keyAlgorithm.displayName }

    var defaultCSRFileName: String {
        "\(CSRGenerator.sanitizedFileName(from: commonName)).csr"
    }

    var defaultDERFileName: String {
        "\(CSRGenerator.sanitizedFileName(from: commonName)).der"
    }

    var defaultPrivateKeyFileName: String {
        "\(CSRGenerator.sanitizedFileName(from: commonName)).key"
    }
}

enum CSRGeneratorError: Error, Equatable, LocalizedError, Sendable {
    case emptyCommonName
    case invalidCountryCode(String)
    case invalidEmailAddress(String)
    case invalidSubjectAlternativeName(String)
    case generationFailed(String)
    case algorithmUnavailable(String)

    var errorDescription: String? {
        switch self {
        case .emptyCommonName:
            return "Common Name is required."
        case .invalidCountryCode(let value):
            return "Country must be a 2-letter ISO code such as US, GB, or CA. “\(value)” is not valid."
        case .invalidEmailAddress(let value):
            return "Email Address “\(value)” is not a valid address."
        case .invalidSubjectAlternativeName(let value):
            return "Subject Alternative Name “\(value)” is not a valid DNS name, IPv4 address, IPv6 address, or email address."
        case .generationFailed(let reason):
            return "Could not generate the certificate signing request. \(reason)"
        case .algorithmUnavailable(let reason):
            return reason
        }
    }
}
