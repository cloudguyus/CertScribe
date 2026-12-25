import Foundation

/// Self-signed leaf, or a test root CA that signs a leaf.
enum TestCertificateMode: String, CaseIterable, Identifiable, Sendable {
    case selfSignedLeaf
    case rootCAAndLeaf

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .selfSignedLeaf:
            return "Self-Signed Leaf"
        case .rootCAAndLeaf:
            return "Test Root CA + Leaf"
        }
    }
}

/// TLS usage encoded in Extended Key Usage and Key Usage.
enum TestCertificateUsageProfile: String, CaseIterable, Identifiable, Sendable {
    case tlsServer
    case tlsClient
    case serverAndClient

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .tlsServer:
            return "TLS Server"
        case .tlsClient:
            return "TLS Client"
        case .serverAndClient:
            return "Server + Client"
        }
    }
}

/// Leaf validity presets. Custom days are validated in `1...3650`.
enum TestCertificateValidityPreset: String, CaseIterable, Identifiable, Sendable {
    case days30
    case days90
    case days365
    case days825
    case custom

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .days30:
            return "30 days"
        case .days90:
            return "90 days"
        case .days365:
            return "365 days"
        case .days825:
            return "825 days"
        case .custom:
            return "Custom"
        }
    }

    var days: Int? {
        switch self {
        case .days30:
            return 30
        case .days90:
            return 90
        case .days365:
            return 365
        case .days825:
            return 825
        case .custom:
            return nil
        }
    }
}

/// Test root CA lifetime. Ten years (3650 days) is the default.
enum TestCertificateCAValidity: String, CaseIterable, Identifiable, Sendable {
    case years5
    case years10

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .years5:
            return "5 years"
        case .years10:
            return "10 years"
        }
    }

    var days: Int {
        switch self {
        case .years5:
            return 1_825
        case .years10:
            return 3_650
        }
    }
}

/// Distinguished-name fields shared by the leaf and the optional test root CA.
struct TestCertificateSubject: Sendable, Equatable {
    var commonName: String
    var organization: String
    var organizationalUnit: String
    var locality: String
    var stateOrProvince: String
    var country: String

    init(
        commonName: String = "",
        organization: String = "",
        organizationalUnit: String = "",
        locality: String = "",
        stateOrProvince: String = "",
        country: String = ""
    ) {
        self.commonName = commonName
        self.organization = organization
        self.organizationalUnit = organizationalUnit
        self.locality = locality
        self.stateOrProvince = stateOrProvince
        self.country = country
    }
}

/// Inputs for generating a development certificate or a test CA chain.
struct TestCertificateRequest: Sendable, Equatable {
    var mode: TestCertificateMode
    var leaf: TestCertificateSubject
    var subjectAlternativeNames: String
    var keyAlgorithm: CSRKeyAlgorithm
    var validityDays: Int
    var usageProfile: TestCertificateUsageProfile
    var root: TestCertificateSubject
    var rootValidityDays: Int

    init(
        mode: TestCertificateMode = .selfSignedLeaf,
        leaf: TestCertificateSubject = TestCertificateSubject(),
        subjectAlternativeNames: String = "",
        keyAlgorithm: CSRKeyAlgorithm = .ecdsaP256,
        validityDays: Int = 365,
        usageProfile: TestCertificateUsageProfile = .tlsServer,
        root: TestCertificateSubject = TestCertificateSubject(commonName: "CertScribe Test Root CA"),
        rootValidityDays: Int = 3_650
    ) {
        self.mode = mode
        self.leaf = leaf
        self.subjectAlternativeNames = subjectAlternativeNames
        self.keyAlgorithm = keyAlgorithm
        self.validityDays = validityDays
        self.usageProfile = usageProfile
        self.root = root
        self.rootValidityDays = rootValidityDays
    }
}

/// Generated certificates and matching private keys. Keys stay in memory.
struct GeneratedTestCertificate: Sendable {
    var mode: TestCertificateMode
    var leafCertificatePEM: String
    var leafCertificateDER: Data
    var leafPrivateKeyPEM: String
    var leafPrivateKeyPKCS8: Data
    var rootCertificatePEM: String?
    var rootCertificateDER: Data?
    var rootPrivateKeyPEM: String?
    var rootPrivateKeyPKCS8: Data?
    var chainPEM: String
    var leafSubjectDisplay: String
    var rootSubjectDisplay: String?
    var leafSerialHex: String
    var rootSerialHex: String?
    var leafNotBefore: Date
    var leafNotAfter: Date
    var rootNotBefore: Date?
    var rootNotAfter: Date?
    var keyAlgorithm: CSRKeyAlgorithm
    var usageProfile: TestCertificateUsageProfile
    var subjectAlternativeNames: [ClassifiedSAN]
    var generatedAt: Date
    var leafCommonName: String
    var rootCommonName: String?

    var keyAlgorithmDisplayName: String { keyAlgorithm.displayName }

    var inspectPEM: String { chainPEM }

    var inspectFileName: String {
        "\(CSRGenerator.sanitizedFileName(from: leafCommonName))-inspect.pem"
    }

    var defaultLeafPEMFileName: String {
        "\(CSRGenerator.sanitizedFileName(from: leafCommonName)).pem"
    }

    var defaultLeafDERFileName: String {
        "\(CSRGenerator.sanitizedFileName(from: leafCommonName)).der"
    }

    var defaultLeafKeyFileName: String {
        "\(CSRGenerator.sanitizedFileName(from: leafCommonName)).key"
    }

    var defaultChainPEMFileName: String {
        "\(CSRGenerator.sanitizedFileName(from: leafCommonName))-chain.pem"
    }

    var defaultRootPEMFileName: String {
        "\(CSRGenerator.sanitizedFileName(from: rootCommonName ?? "certscribe-test-root-ca")).pem"
    }

    var defaultRootDERFileName: String {
        "\(CSRGenerator.sanitizedFileName(from: rootCommonName ?? "certscribe-test-root-ca")).der"
    }

    var defaultRootKeyFileName: String {
        "\(CSRGenerator.sanitizedFileName(from: rootCommonName ?? "certscribe-test-root-ca")).key"
    }

    var defaultPKCS12FileName: String {
        "\(CSRGenerator.sanitizedFileName(from: leafCommonName)).p12"
    }
}

enum TestCertificateGeneratorError: Error, Equatable, LocalizedError, Sendable {
    case emptyCommonName
    case emptyRootCommonName
    case invalidCountryCode(String)
    case invalidRootCountryCode(String)
    case invalidValidityDays(Int)
    case invalidRootValidityDays(Int)
    case invalidSubjectAlternativeName(String)
    case passphraseRequired
    case passphraseMismatch
    case generationFailed(String)
    case algorithmUnavailable(String)
    case pkcs12UnsupportedForMLDSA

    var errorDescription: String? {
        switch self {
        case .emptyCommonName:
            return "Common Name is required."
        case .emptyRootCommonName:
            return "Root CA Common Name is required."
        case .invalidCountryCode(let value):
            return "Country must be a 2-letter ISO code such as US, GB, or CA. “\(value)” is not valid."
        case .invalidRootCountryCode(let value):
            return "Root CA Country must be a 2-letter ISO code such as US, GB, or CA. “\(value)” is not valid."
        case .invalidValidityDays(let value):
            return "Validity must be between 1 and 3650 days. “\(value)” is not valid."
        case .invalidRootValidityDays(let value):
            return "Root CA validity must be between 1 and 3650 days. “\(value)” is not valid."
        case .invalidSubjectAlternativeName(let value):
            return "Subject Alternative Name “\(value)” is not a valid DNS name, IPv4 address, IPv6 address, or email address."
        case .passphraseRequired:
            return "Enter a passphrase for the PKCS#12 file."
        case .passphraseMismatch:
            return "The PKCS#12 passphrases do not match."
        case .generationFailed(let reason):
            return "Could not generate the test certificate. \(reason)"
        case .algorithmUnavailable(let reason):
            return reason
        case .pkcs12UnsupportedForMLDSA:
            return "PKCS#12 export is not available for ML-DSA keys. CertScribe opens PKCS#12 with Apple's importer, which is not verified to import ML-DSA identities. Export PEM, DER, or a PKCS#8 private key instead."
        }
    }
}
