import Foundation
import SwiftASN1
import X509
import XCTest
@testable import CertScribe

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

#if canImport(Security)
import Security
#endif

final class TestCertificateGeneratorTests: XCTestCase {
    func testSelfSignedLeafAcrossKeyAlgorithmsAndUsageProfiles() async throws {
        let sanText = "leaf.example, 127.0.0.1, 2001:db8::1, admin@example.com"
        for algorithm in CSRKeyAlgorithm.allCases where algorithm.isAvailableOnThisOS {
            for profile in TestCertificateUsageProfile.allCases {
                let generated = try await TestCertificateGenerator.generate(
                    TestCertificateRequest(
                        leaf: TestCertificateSubject(commonName: "leaf.example"),
                        subjectAlternativeNames: sanText,
                        keyAlgorithm: algorithm,
                        validityDays: 90,
                        usageProfile: profile
                    )
                )
                XCTAssertEqual(generated.mode, .selfSignedLeaf)
                XCTAssertTrue(generated.leafCertificatePEM.contains("-----BEGIN CERTIFICATE-----"))
                XCTAssertTrue(generated.leafPrivateKeyPEM.contains("-----BEGIN PRIVATE KEY-----"))
                XCTAssertFalse(generated.leafPrivateKeyPEM.contains("RSA PRIVATE KEY"))
                XCTAssertNil(generated.rootCertificatePEM)

                let leaf = try Certificate(derEncoded: Array(generated.leafCertificateDER))
                XCTAssertEqual(leaf.version, .v3)
                XCTAssertEqual(leaf.subject, leaf.issuer)
                XCTAssertTrue(leaf.publicKey.isValidSignature(leaf.signature, for: leaf))
                try assertPositiveSerial(leaf.serialNumber)
                try assertValidityWindow(leaf, days: 90)

                let constraints = try XCTUnwrap(leaf.extensions.basicConstraints)
                XCTAssertEqual(constraints, .notCertificateAuthority)
                XCTAssertTrue(try XCTUnwrap(leaf.extensions[oid: .X509ExtensionID.basicConstraints]).critical)

                let keyUsage = try XCTUnwrap(leaf.extensions.keyUsage)
                XCTAssertTrue(try XCTUnwrap(leaf.extensions[oid: .X509ExtensionID.keyUsage]).critical)
                XCTAssertTrue(keyUsage.digitalSignature)
                let isRSA = algorithm == .rsa2048 || algorithm == .rsa4096
                switch profile {
                case .tlsServer, .serverAndClient:
                    XCTAssertEqual(keyUsage.keyEncipherment, isRSA)
                case .tlsClient:
                    XCTAssertFalse(keyUsage.keyEncipherment)
                }

                let eku = try XCTUnwrap(leaf.extensions.extendedKeyUsage)
                switch profile {
                case .tlsServer:
                    XCTAssertEqual(Array(eku), [.serverAuth])
                case .tlsClient:
                    XCTAssertEqual(Array(eku), [.clientAuth])
                case .serverAndClient:
                    XCTAssertEqual(Array(eku), [.serverAuth, .clientAuth])
                }

                let ski = try XCTUnwrap(leaf.extensions.subjectKeyIdentifier)
                let aki = try XCTUnwrap(leaf.extensions.authorityKeyIdentifier)
                XCTAssertEqual(aki.keyIdentifier, ski.keyIdentifier)

                let sans = try XCTUnwrap(leaf.extensions.subjectAlternativeNames)
                let names = Array(sans)
                XCTAssertEqual(names.count, 4)
                XCTAssertEqual(names[0], .dnsName("leaf.example"))
                XCTAssertEqual(names[1], .ipAddress(ASN1OctetString(contentBytes: ArraySlice([127, 0, 0, 1]))))
                if case .ipAddress(let ipv6) = names[2] {
                    XCTAssertEqual(Array(ipv6.bytes).count, 16)
                } else {
                    XCTFail("Expected an IPv6 SAN")
                }
                XCTAssertEqual(names[3], .rfc822Name("admin@example.com"))

                switch algorithm {
                case .ecdsaP256:
                    XCTAssertEqual(leaf.signatureAlgorithm, .ecdsaWithSHA256)
                    XCTAssertNotNil(P256.Signing.PublicKey(leaf.publicKey))
                case .ecdsaP384:
                    XCTAssertEqual(leaf.signatureAlgorithm, .ecdsaWithSHA384)
                    XCTAssertNotNil(P384.Signing.PublicKey(leaf.publicKey))
                case .rsa2048, .rsa4096:
                    XCTAssertEqual(leaf.signatureAlgorithm, .sha256WithRSAEncryption)
                case .mldsa65:
                    XCTAssertEqual(leaf.signatureAlgorithm, .mldsa65)
                    XCTAssertFalse(keyUsage.keyEncipherment)
                case .mldsa87:
                    XCTAssertEqual(leaf.signatureAlgorithm, .mldsa87)
                    XCTAssertFalse(keyUsage.keyEncipherment)
                }
            }
        }
    }

    func testSelfSignedSerialNumbersAreUniqueAndPositive() async throws {
        let first = try await TestCertificateGenerator.generate(
            TestCertificateRequest(leaf: TestCertificateSubject(commonName: "serial-a.example"))
        )
        let second = try await TestCertificateGenerator.generate(
            TestCertificateRequest(leaf: TestCertificateSubject(commonName: "serial-b.example"))
        )
        let firstCert = try Certificate(derEncoded: Array(first.leafCertificateDER))
        let secondCert = try Certificate(derEncoded: Array(second.leafCertificateDER))
        try assertPositiveSerial(firstCert.serialNumber)
        try assertPositiveSerial(secondCert.serialNumber)
        XCTAssertNotEqual(Array(firstCert.serialNumber.bytes), Array(secondCert.serialNumber.bytes))
        XCTAssertEqual(firstCert.serialNumber.bytes.count, 16)
    }

    func testRootCAAndSignedLeafChain() async throws {
        let generated = try await TestCertificateGenerator.generate(
            TestCertificateRequest(
                mode: .rootCAAndLeaf,
                leaf: TestCertificateSubject(
                    commonName: "chain.example",
                    organization: "CertScribe",
                    country: "us"
                ),
                subjectAlternativeNames: "chain.example, 10.0.0.1, ::1, ops@example.com",
                keyAlgorithm: .ecdsaP256,
                validityDays: 365,
                usageProfile: .serverAndClient,
                root: TestCertificateSubject(commonName: "CertScribe Test Root CA", organization: "CertScribe Lab"),
                rootValidityDays: 3_650
            )
        )

        let rootDER = try XCTUnwrap(generated.rootCertificateDER)
        let root = try Certificate(derEncoded: Array(rootDER))
        let leaf = try Certificate(derEncoded: Array(generated.leafCertificateDER))

        XCTAssertEqual(root.version, .v3)
        XCTAssertEqual(leaf.version, .v3)
        XCTAssertEqual(root.subject, root.issuer)
        XCTAssertEqual(leaf.issuer, root.subject)
        XCTAssertTrue(root.publicKey.isValidSignature(root.signature, for: root))
        XCTAssertTrue(root.publicKey.isValidSignature(leaf.signature, for: leaf))
        try assertPositiveSerial(root.serialNumber)
        try assertPositiveSerial(leaf.serialNumber)

        let rootConstraints = try XCTUnwrap(root.extensions.basicConstraints)
        XCTAssertEqual(rootConstraints, .isCertificateAuthority(maxPathLength: 0))
        XCTAssertTrue(try XCTUnwrap(root.extensions[oid: .X509ExtensionID.basicConstraints]).critical)
        let rootUsage = try XCTUnwrap(root.extensions.keyUsage)
        XCTAssertTrue(rootUsage.keyCertSign)
        XCTAssertTrue(rootUsage.cRLSign)
        XCTAssertTrue(try XCTUnwrap(root.extensions[oid: .X509ExtensionID.keyUsage]).critical)
        let rootSKI = try XCTUnwrap(root.extensions.subjectKeyIdentifier)
        let rootAKI = try XCTUnwrap(root.extensions.authorityKeyIdentifier)
        XCTAssertEqual(rootAKI.keyIdentifier, rootSKI.keyIdentifier)

        let leafConstraints = try XCTUnwrap(leaf.extensions.basicConstraints)
        XCTAssertEqual(leafConstraints, .notCertificateAuthority)
        XCTAssertTrue(try XCTUnwrap(leaf.extensions[oid: .X509ExtensionID.basicConstraints]).critical)
        let leafAKI = try XCTUnwrap(leaf.extensions.authorityKeyIdentifier)
        XCTAssertEqual(leafAKI.keyIdentifier, rootSKI.keyIdentifier)
        XCTAssertLessThanOrEqual(leaf.notValidAfter, root.notValidAfter)

        let chainPEM = generated.chainPEM
        XCTAssertEqual(chainPEM.components(separatedBy: "-----BEGIN CERTIFICATE-----").count - 1, 2)
        let loaded = try CertificateConverter.load(data: Data(chainPEM.utf8), fileName: generated.inspectFileName, password: nil)
        XCTAssertEqual(loaded.certificateDERs, [generated.leafCertificateDER, rootDER])

        #if canImport(Security)
        let inspected = try CertificateLoader.load(data: Data(chainPEM.utf8), fileName: generated.inspectFileName)
        XCTAssertEqual(inspected.map(\.der), [generated.leafCertificateDER, rootDER])
        #endif

        let p12 = try TestCertificateGenerator.exportPKCS12(
            from: generated,
            passphrase: "test-passphrase",
            confirmation: "test-passphrase",
            options: .testing
        )
        let unlocked = try PKCS12Codec.unlock(p12, password: "test-passphrase")
        XCTAssertEqual(unlocked.certificateDERs.first, generated.leafCertificateDER)
        XCTAssertTrue(unlocked.certificateDERs.contains(rootDER))
        let restoredKey = try XCTUnwrap(unlocked.privateKeyPKCS8)
        let parsed = try PrivateKeyParser.parse(restoredKey)
        XCTAssertTrue(try PrivateKeyParser.matches(privateKey: parsed.privateKey, certificateDER: generated.leafCertificateDER))
        let roundTrip = try CertificateConverter.load(data: p12, fileName: "chain.p12", password: "test-passphrase")
        XCTAssertEqual(roundTrip.certificateDERs.first, generated.leafCertificateDER)
        XCTAssertTrue(roundTrip.hasPrivateKey)
    }

    func testLeafValidityIsClampedToRootCA() async throws {
        let generated = try await TestCertificateGenerator.generate(
            TestCertificateRequest(
                mode: .rootCAAndLeaf,
                leaf: TestCertificateSubject(commonName: "clamp.example"),
                validityDays: 3_650,
                rootValidityDays: 1_825
            )
        )
        let root = try Certificate(derEncoded: Array(try XCTUnwrap(generated.rootCertificateDER)))
        let leaf = try Certificate(derEncoded: Array(generated.leafCertificateDER))
        XCTAssertLessThanOrEqual(leaf.notValidAfter, root.notValidAfter)
        XCTAssertEqual(
            leaf.notValidAfter.timeIntervalSince1970,
            root.notValidAfter.timeIntervalSince1970,
            accuracy: 1
        )
    }

    func testFullSubjectFieldsAndEmailSANParser() async throws {
        let generated = try await TestCertificateGenerator.generate(
            TestCertificateRequest(
                leaf: TestCertificateSubject(
                    commonName: "full.example",
                    organization: "CertScribe",
                    organizationalUnit: "Lab",
                    locality: "Austin",
                    stateOrProvince: "Texas",
                    country: "us"
                ),
                subjectAlternativeNames: "Admin@Example.COM"
            )
        )
        let leaf = try Certificate(derEncoded: Array(generated.leafCertificateDER))
        XCTAssertEqual(
            leaf.subject,
            try DistinguishedName {
                CountryName("US")
                StateOrProvinceName("Texas")
                LocalityName("Austin")
                OrganizationName("CertScribe")
                OrganizationalUnitName("Lab")
                CommonName("full.example")
            }
        )
        XCTAssertEqual(generated.subjectAlternativeNames.map(\.kind), [.email])
        XCTAssertEqual(generated.subjectAlternativeNames.first?.value, "admin@example.com")
        let parsed = try SANParser.parse("localhost, 127.0.0.1, ::1, admin@example.com")
        XCTAssertEqual(parsed.map(\.kind), [.dns, .ipv4, .ipv6, .email])
    }

    func testValidationErrors() async {
        await assertGenerationFails(
            TestCertificateRequest(leaf: TestCertificateSubject(commonName: "   ")),
            .emptyCommonName
        )
        await assertGenerationFails(
            TestCertificateRequest(leaf: TestCertificateSubject(commonName: "bad-country.example", country: "USA")),
            .invalidCountryCode("USA")
        )
        await assertGenerationFails(
            TestCertificateRequest(leaf: TestCertificateSubject(commonName: "days.example"), validityDays: 0),
            .invalidValidityDays(0)
        )
        await assertGenerationFails(
            TestCertificateRequest(leaf: TestCertificateSubject(commonName: "days.example"), validityDays: -1),
            .invalidValidityDays(-1)
        )
        await assertGenerationFails(
            TestCertificateRequest(leaf: TestCertificateSubject(commonName: "days.example"), validityDays: 3_651),
            .invalidValidityDays(3_651)
        )
        await assertGenerationFails(
            TestCertificateRequest(
                leaf: TestCertificateSubject(commonName: "bad-san.example"),
                subjectAlternativeNames: "not a host"
            ),
            .invalidSubjectAlternativeName("not a host")
        )
        await assertGenerationFails(
            TestCertificateRequest(
                leaf: TestCertificateSubject(commonName: "bad-email.example"),
                subjectAlternativeNames: "not-an-email@"
            ),
            .invalidSubjectAlternativeName("not-an-email@")
        )
        await assertGenerationFails(
            TestCertificateRequest(
                mode: .rootCAAndLeaf,
                leaf: TestCertificateSubject(commonName: "leaf.example"),
                root: TestCertificateSubject(commonName: "  ")
            ),
            .emptyRootCommonName
        )
        await assertGenerationFails(
            TestCertificateRequest(
                mode: .rootCAAndLeaf,
                leaf: TestCertificateSubject(commonName: "leaf.example"),
                root: TestCertificateSubject(commonName: "CertScribe Test Root CA", country: "USA")
            ),
            .invalidRootCountryCode("USA")
        )
    }

    func testPKCS12PassphraseValidation() async throws {
        let generated = try await TestCertificateGenerator.generate(
            TestCertificateRequest(leaf: TestCertificateSubject(commonName: "p12.example"))
        )
        XCTAssertThrowsError(
            try TestCertificateGenerator.exportPKCS12(from: generated, passphrase: "", confirmation: "")
        ) { error in
            XCTAssertEqual(error as? TestCertificateGeneratorError, .passphraseRequired)
        }
        XCTAssertThrowsError(
            try TestCertificateGenerator.exportPKCS12(from: generated, passphrase: "one", confirmation: "two")
        ) { error in
            XCTAssertEqual(error as? TestCertificateGeneratorError, .passphraseMismatch)
        }
    }

    private func assertPositiveSerial(_ serial: Certificate.SerialNumber) throws {
        let bytes = Array(serial.bytes)
        XCTAssertFalse(bytes.isEmpty)
        XCTAssertLessThanOrEqual(bytes.count, 20)
        XCTAssertEqual(bytes[0] & 0x80, 0)
        XCTAssertTrue(bytes.contains { $0 != 0 })
    }

    private func assertValidityWindow(_ certificate: Certificate, days: Int) throws {
        let span = certificate.notValidAfter.timeIntervalSince(certificate.notValidBefore)
        XCTAssertEqual(span, TimeInterval(days) * 86_400, accuracy: 2)
        XCTAssertLessThan(certificate.notValidBefore, Date().addingTimeInterval(60))
        XCTAssertGreaterThan(certificate.notValidAfter, Date())
    }

    private func assertGenerationFails(_ request: TestCertificateRequest, _ expected: TestCertificateGeneratorError) async {
        do {
            _ = try await TestCertificateGenerator.generate(request)
            XCTFail("Expected \(expected)")
        } catch let error as TestCertificateGeneratorError {
            XCTAssertEqual(error, expected)
        } catch {
            XCTFail("Unexpected error \(error)")
        }
    }
}
