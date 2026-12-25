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

final class CSRGeneratorTests: XCTestCase {
    func testAllKeyAlgorithmsProduceVerifiableCSRs() async throws {
        for algorithm in CSRKeyAlgorithm.allCases where algorithm.isAvailableOnThisOS {
            let generated = try await CSRGenerator.generate(
                CSRRequest(commonName: "algo.example", keyAlgorithm: algorithm)
            )
            XCTAssertEqual(generated.keyAlgorithm, algorithm)
            XCTAssertTrue(generated.csrPEM.contains("-----BEGIN CERTIFICATE REQUEST-----"))
            XCTAssertTrue(generated.privateKeyPEM.contains("-----BEGIN PRIVATE KEY-----"))
            XCTAssertFalse(generated.privateKeyPEM.contains("RSA PRIVATE KEY"))
            XCTAssertFalse(generated.privateKeyPEM.contains("EC PRIVATE KEY"))

            let csr = try CertificateSigningRequest(pemEncoded: generated.csrPEM)
            XCTAssertTrue(csr.publicKey.isValidSignature(csr.signature, for: csr))
            XCTAssertEqual(csr.subject, try DistinguishedName { CommonName("algo.example") })

            switch algorithm {
            case .ecdsaP256:
                XCTAssertEqual(csr.signatureAlgorithm, .ecdsaWithSHA256)
                XCTAssertNotNil(P256.Signing.PublicKey(csr.publicKey))
            case .ecdsaP384:
                XCTAssertEqual(csr.signatureAlgorithm, .ecdsaWithSHA384)
                XCTAssertNotNil(P384.Signing.PublicKey(csr.publicKey))
            case .rsa2048, .rsa4096:
                XCTAssertEqual(csr.signatureAlgorithm, .sha256WithRSAEncryption)
            case .mldsa65:
                XCTAssertEqual(csr.signatureAlgorithm, .mldsa65)
            case .mldsa87:
                XCTAssertEqual(csr.signatureAlgorithm, .mldsa87)
            }
        }
    }

    func testFullSubjectAndMinimalCommonName() async throws {
        let full = try await CSRGenerator.generate(
            CSRRequest(
                commonName: "full.example",
                organization: "CertScribe",
                organizationalUnit: "Lab",
                locality: "Austin",
                stateOrProvince: "Texas",
                country: "us",
                emailAddress: "admin@example.com"
            )
        )
        let fullCSR = try CertificateSigningRequest(pemEncoded: full.csrPEM)
        XCTAssertEqual(
            fullCSR.subject,
            try DistinguishedName {
                CountryName("US")
                StateOrProvinceName("Texas")
                LocalityName("Austin")
                OrganizationName("CertScribe")
                OrganizationalUnitName("Lab")
                CommonName("full.example")
                EmailAddress("admin@example.com")
            }
        )
        XCTAssertTrue(full.subjectDisplay.contains("full.example"))

        let minimal = try await CSRGenerator.generate(CSRRequest(commonName: "  cn-only.example  "))
        let minimalCSR = try CertificateSigningRequest(derEncoded: Array(minimal.csrDER))
        XCTAssertEqual(minimalCSR.subject, try DistinguishedName { CommonName("cn-only.example") })
        XCTAssertNil(try minimalCSR.attributes.extensionRequest)
    }

    func testSubjectAlternativeNamesAreClassifiedAndEncoded() async throws {
        let generated = try await CSRGenerator.generate(
            CSRRequest(
                commonName: "san.example",
                subjectAlternativeNames: """
                san.example, *.example.com
                10.0.0.1
                2001:db8::1, ::ffff:192.0.2.1
                """
            )
        )

        XCTAssertEqual(
            generated.subjectAlternativeNames.map(\.kind),
            [.dns, .dns, .ipv4, .ipv6, .ipv6]
        )
        XCTAssertEqual(generated.subjectAlternativeNames[0].value, "san.example")
        XCTAssertEqual(generated.subjectAlternativeNames[1].value, "*.example.com")
        XCTAssertEqual(generated.subjectAlternativeNames[2].addressBytes, [10, 0, 0, 1])
        XCTAssertEqual(generated.subjectAlternativeNames[3].addressBytes.count, 16)
        XCTAssertEqual(generated.subjectAlternativeNames[4].addressBytes.suffix(4), [192, 0, 2, 1])

        let csr = try CertificateSigningRequest(pemEncoded: generated.csrPEM)
        let extensionRequest = try XCTUnwrap(csr.attributes.extensionRequest)
        let sans = try XCTUnwrap(extensionRequest.extensions.subjectAlternativeNames)
        let names = Array(sans)
        XCTAssertEqual(names.count, 5)
        XCTAssertEqual(names[0], .dnsName("san.example"))
        XCTAssertEqual(names[1], .dnsName("*.example.com"))
        XCTAssertEqual(names[2], .ipAddress(ASN1OctetString(contentBytes: ArraySlice([10, 0, 0, 1]))))
        if case .ipAddress(let ipv6) = names[3] {
            XCTAssertEqual(Array(ipv6.bytes).count, 16)
        } else {
            XCTFail("Expected an IPv6 SAN")
        }
        if case .ipAddress(let mapped) = names[4] {
            XCTAssertEqual(Array(mapped.bytes.suffix(4)), [192, 0, 2, 1])
        } else {
            XCTFail("Expected an IPv4-mapped IPv6 SAN")
        }
    }

    func testPEMAndDERRoundTripAndSignature() async throws {
        let generated = try await CSRGenerator.generate(
            CSRRequest(
                commonName: "roundtrip.example",
                subjectAlternativeNames: "roundtrip.example",
                keyAlgorithm: .ecdsaP256
            )
        )

        let fromPEM = try CertificateSigningRequest(pemEncoded: generated.csrPEM)
        let fromDER = try CertificateSigningRequest(derEncoded: Array(generated.csrDER))
        XCTAssertEqual(fromPEM, fromDER)
        XCTAssertTrue(fromPEM.publicKey.isValidSignature(fromPEM.signature, for: fromPEM))
        XCTAssertTrue(fromDER.publicKey.isValidSignature(fromDER.signature, for: fromDER))
        XCTAssertEqual(generated.publicKeySHA256Fingerprint.split(separator: ":").count, 32)
        XCTAssertEqual(generated.publicKeySHA256Fingerprint, generated.publicKeySHA256Fingerprint.uppercased())
    }

    func testPrivateKeyPKCS8RoundTripMatchesCSR() async throws {
        for algorithm in CSRKeyAlgorithm.allCases where algorithm.isAvailableOnThisOS {
            let generated = try await CSRGenerator.generate(
                CSRRequest(commonName: "key.example", keyAlgorithm: algorithm)
            )
            let csr = try CertificateSigningRequest(pemEncoded: generated.csrPEM)
            let restored = try Certificate.PrivateKey(pemEncoded: generated.privateKeyPEM)
            XCTAssertEqual(restored.publicKey, csr.publicKey)
        }
    }

    func testValidationErrors() async {
        await assertGenerationFails(CSRRequest(commonName: "   "), .emptyCommonName)
        await assertGenerationFails(
            CSRRequest(commonName: "bad-country.example", country: "USA"),
            .invalidCountryCode("USA")
        )
        await assertGenerationFails(
            CSRRequest(commonName: "bad-email.example", emailAddress: "not-an-email"),
            .invalidEmailAddress("not-an-email")
        )
        await assertGenerationFails(
            CSRRequest(commonName: "bad-san.example", subjectAlternativeNames: "not a host"),
            .invalidSubjectAlternativeName("not a host")
        )
        await assertGenerationFails(
            CSRRequest(commonName: "bad-ip.example", subjectAlternativeNames: "999.0.0.1"),
            .invalidSubjectAlternativeName("999.0.0.1")
        )
        await assertGenerationFails(
            CSRRequest(commonName: "bad-ipv6.example", subjectAlternativeNames: "2001:db8:::1"),
            .invalidSubjectAlternativeName("2001:db8:::1")
        )
    }

    func testSANParserIgnoresBlankEntries() throws {
        let parsed = try CSRGenerator.parseSubjectAlternativeNames(" example.com, ,\nwww.example.com\n")
        XCTAssertEqual(parsed.map(\.value), ["example.com", "www.example.com"])
    }

    private func assertGenerationFails(_ request: CSRRequest, _ expected: CSRGeneratorError) async {
        do {
            _ = try await CSRGenerator.generate(request)
            XCTFail("Expected \(expected)")
        } catch let error as CSRGeneratorError {
            XCTAssertEqual(error, expected)
        } catch {
            XCTFail("Unexpected error \(error)")
        }
    }
}
