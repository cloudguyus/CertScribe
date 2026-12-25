import Foundation
import SwiftASN1
import X509
import XCTest
@testable import CertScribe

final class PQCSupportTests: XCTestCase {
    func testMLDSAOIDsHaveFriendlyLabels() {
        XCTAssertEqual(PQCAlgorithm.label(forDotted: "2.16.840.1.101.3.4.3.17"), "ML-DSA-44")
        XCTAssertEqual(PQCAlgorithm.label(forDotted: "2.16.840.1.101.3.4.3.18"), "ML-DSA-65")
        XCTAssertEqual(PQCAlgorithm.label(forDotted: "2.16.840.1.101.3.4.3.19"), "ML-DSA-87")
        XCTAssertEqual(PQCAlgorithm.mlDSA.map(\.dotted), [
            "2.16.840.1.101.3.4.3.17",
            "2.16.840.1.101.3.4.3.18",
            "2.16.840.1.101.3.4.3.19",
        ])
    }

    func testSLHDSAOIDsCoverEveryStandardParameterSet() {
        let expected: [(String, String)] = [
            ("2.16.840.1.101.3.4.3.20", "SLH-DSA-SHA2-128s"),
            ("2.16.840.1.101.3.4.3.21", "SLH-DSA-SHA2-128f"),
            ("2.16.840.1.101.3.4.3.22", "SLH-DSA-SHA2-192s"),
            ("2.16.840.1.101.3.4.3.23", "SLH-DSA-SHA2-192f"),
            ("2.16.840.1.101.3.4.3.24", "SLH-DSA-SHA2-256s"),
            ("2.16.840.1.101.3.4.3.25", "SLH-DSA-SHA2-256f"),
            ("2.16.840.1.101.3.4.3.26", "SLH-DSA-SHAKE-128s"),
            ("2.16.840.1.101.3.4.3.27", "SLH-DSA-SHAKE-128f"),
            ("2.16.840.1.101.3.4.3.28", "SLH-DSA-SHAKE-192s"),
            ("2.16.840.1.101.3.4.3.29", "SLH-DSA-SHAKE-192f"),
            ("2.16.840.1.101.3.4.3.30", "SLH-DSA-SHAKE-256s"),
            ("2.16.840.1.101.3.4.3.31", "SLH-DSA-SHAKE-256f"),
        ]
        XCTAssertEqual(PQCAlgorithm.slhDSA.count, 12)
        for (dotted, label) in expected {
            XCTAssertEqual(PQCAlgorithm.label(forDotted: dotted), label, dotted)
        }
    }

    func testMLKEMOIDsHaveFriendlyLabels() {
        XCTAssertEqual(PQCAlgorithm.label(forDotted: "2.16.840.1.101.3.4.4.1"), "ML-KEM-512")
        XCTAssertEqual(PQCAlgorithm.label(forDotted: "2.16.840.1.101.3.4.4.2"), "ML-KEM-768")
        XCTAssertEqual(PQCAlgorithm.label(forDotted: "2.16.840.1.101.3.4.4.3"), "ML-KEM-1024")
    }

    func testCompositeMLDSAOIDsMatchRFC10073() {
        XCTAssertEqual(PQCAlgorithm.compositeMLDSA.count, 18)
        XCTAssertEqual(PQCAlgorithm.label(forDotted: "1.3.6.1.5.5.7.6.37"), "ML-DSA-44 + RSA-2048 PSS SHA-256")
        XCTAssertEqual(PQCAlgorithm.label(forDotted: "1.3.6.1.5.5.7.6.45"), "ML-DSA-65 + ECDSA P-256 SHA-512")
        XCTAssertEqual(PQCAlgorithm.label(forDotted: "1.3.6.1.5.5.7.6.54"), "ML-DSA-87 + ECDSA P-521 SHA-512")
        for (offset, entry) in PQCAlgorithm.compositeMLDSA.enumerated() {
            XCTAssertEqual(entry.dotted, "1.3.6.1.5.5.7.6.\(37 + offset)")
        }
    }

    func testFieldDecoderLabelsPQCSignatureAndPublicKeyOIDs() throws {
        for entry in PQCAlgorithm.all {
            let der = try PQCFixtures.certificate(algorithm: entry)
            let parsed = try FieldDecoder.decode(der: der, index: 0)
            let signature = parsed.sections.flatMap(\.rows).first { $0.id == "certificate.signatureAlgorithm" }
            let publicKey = parsed.sections.flatMap(\.rows).first { $0.id == "publicKey.algorithm" }
            XCTAssertEqual(signature?.value, entry.label, entry.dotted)
            XCTAssertEqual(publicKey?.value, entry.label, entry.dotted)
            XCTAssertEqual(parsed.summary.commonName, "pqc.example")
            XCTAssertFalse(signature?.value.contains("SignatureAlgorithm") ?? true)
            XCTAssertFalse(publicKey?.value.contains("PublicKey") ?? true)
        }
    }

    func testMLDSAGenerationRoundTripWhenAvailable() async throws {
        guard CSRKeyAlgorithm.mldsa65.isAvailableOnThisOS else {
            throw XCTSkip("ML-DSA generation requires macOS 26 / iPadOS 26")
        }
        for algorithm in [CSRKeyAlgorithm.mldsa65, .mldsa87] {
            let csr = try await CSRGenerator.generate(
                CSRRequest(commonName: "mldsa.example", keyAlgorithm: algorithm)
            )
            XCTAssertTrue(csr.csrPEM.contains("-----BEGIN CERTIFICATE REQUEST-----"))
            XCTAssertTrue(csr.privateKeyPEM.contains("-----BEGIN PRIVATE KEY-----"))
            let parsedCSR = try CertificateSigningRequest(pemEncoded: csr.csrPEM)
            XCTAssertTrue(parsedCSR.publicKey.isValidSignature(parsedCSR.signature, for: parsedCSR))
            let restored = try PrivateKeyParser.parse(Data(csr.privateKeyPEM.utf8))
            XCTAssertEqual(restored.privateKey.publicKey, parsedCSR.publicKey)

            let leaf = try await TestCertificateGenerator.generate(
                TestCertificateRequest(
                    leaf: TestCertificateSubject(commonName: "mldsa.example"),
                    subjectAlternativeNames: "mldsa.example",
                    keyAlgorithm: algorithm,
                    usageProfile: .tlsServer
                )
            )
            let leafCert = try Certificate(derEncoded: Array(leaf.leafCertificateDER))
            XCTAssertTrue(leafCert.publicKey.isValidSignature(leafCert.signature, for: leafCert))
            let usage = try XCTUnwrap(leafCert.extensions.keyUsage)
            XCTAssertTrue(usage.digitalSignature)
            XCTAssertFalse(usage.keyEncipherment)
            let inspected = try FieldDecoder.decode(der: leaf.leafCertificateDER, index: 0)
            let algorithmRow = inspected.sections.flatMap(\.rows).first { $0.id == "publicKey.algorithm" }
            XCTAssertEqual(algorithmRow?.value, algorithm.displayName)
            let loaded = try CertificateConverter.load(
                data: Data(leaf.leafCertificatePEM.utf8),
                fileName: "leaf.pem",
                password: nil
            )
            XCTAssertEqual(loaded.certificateDERs, [leaf.leafCertificateDER])
            let derOut = try CertificateConverter.convert(input: loaded, to: .der)
            XCTAssertEqual(derOut.data, leaf.leafCertificateDER)
            let p7 = try CertificateConverter.convert(input: loaded, to: .pkcs7DER)
            let p7Loaded = try CertificateConverter.load(data: p7.data, fileName: "leaf.p7b", password: nil)
            XCTAssertEqual(p7Loaded.certificateDERs, [leaf.leafCertificateDER])

            XCTAssertThrowsError(
                try TestCertificateGenerator.exportPKCS12(
                    from: leaf,
                    passphrase: "test-passphrase",
                    confirmation: "test-passphrase"
                )
            ) { error in
                XCTAssertEqual(error as? TestCertificateGeneratorError, .pkcs12UnsupportedForMLDSA)
            }

            let chain = try await TestCertificateGenerator.generate(
                TestCertificateRequest(
                    mode: .rootCAAndLeaf,
                    leaf: TestCertificateSubject(commonName: "leaf.mldsa.example"),
                    keyAlgorithm: algorithm,
                    root: TestCertificateSubject(commonName: "CertScribe Test Root CA")
                )
            )
            let root = try Certificate(derEncoded: Array(try XCTUnwrap(chain.rootCertificateDER)))
            let signedLeaf = try Certificate(derEncoded: Array(chain.leafCertificateDER))
            XCTAssertTrue(root.publicKey.isValidSignature(root.signature, for: root))
            XCTAssertTrue(root.publicKey.isValidSignature(signedLeaf.signature, for: signedLeaf))
            let rootUsage = try XCTUnwrap(root.extensions.keyUsage)
            XCTAssertTrue(rootUsage.keyCertSign)
            XCTAssertTrue(rootUsage.cRLSign)
            XCTAssertFalse(rootUsage.keyEncipherment)
            let chainLoaded = try CertificateConverter.load(
                data: Data(chain.chainPEM.utf8),
                fileName: chain.inspectFileName,
                password: nil
            )
            XCTAssertEqual(chainLoaded.certificateDERs.first, chain.leafCertificateDER)
        }
    }

    func testMLDSAIsUnavailableErrorOnOlderOS() async {
        guard !CSRKeyAlgorithm.mldsa65.isAvailableOnThisOS else { return }
        do {
            _ = try await CSRGenerator.generate(CSRRequest(commonName: "old.example", keyAlgorithm: .mldsa65))
            XCTFail("Expected ML-DSA generation to be unavailable")
        } catch let error as CSRGeneratorError {
            XCTAssertEqual(
                error,
                .algorithmUnavailable("ML-DSA-65 \(CSRKeyAlgorithm.mldsaAvailabilityNote).")
            )
        } catch {
            XCTFail("Unexpected error \(error)")
        }
    }

    func testDefaultAlgorithmRemainsECDSAP256() {
        XCTAssertEqual(CSRRequest().keyAlgorithm, .ecdsaP256)
        XCTAssertEqual(TestCertificateRequest().keyAlgorithm, .ecdsaP256)
        XCTAssertEqual(CSRKeyAlgorithm.ecdsaP256.displayName, "ECDSA P-256")
    }
}

enum PQCFixtures {
    static func certificate(algorithm: PQCAlgorithm.Entry) throws -> Data {
        let name = nameDER("pqc.example")
        let validity = DERCoding.sequence([
            utcTime("250101000000Z"),
            utcTime("260101000000Z"),
        ])
        let spki = DERCoding.sequence([
            DERCoding.sequence([DERCoding.objectIdentifier(oidNodes(algorithm.dotted))]),
            bitString([0x01, 0x02, 0x03, 0x04]),
        ])
        let tbs = DERCoding.sequence([
            DERCoding.explicit(0, DERCoding.integer(2)),
            DERCoding.integer(1),
            DERCoding.sequence([DERCoding.objectIdentifier(oidNodes(algorithm.dotted))]),
            name,
            validity,
            name,
            spki,
        ])
        let signatureAlgorithm = DERCoding.sequence([
            DERCoding.objectIdentifier(oidNodes(algorithm.dotted)),
        ])
        return Data(DERCoding.sequence([tbs, signatureAlgorithm, bitString([0xAA, 0xBB])]))
    }

    private static func nameDER(_ commonName: String) -> [UInt8] {
        let cn = DERCoding.sequence([
            DERCoding.objectIdentifier([2, 5, 4, 3]),
            tlv(0x0C, Array(commonName.utf8)),
        ])
        return DERCoding.sequence([DERCoding.set([cn])])
    }

    private static func utcTime(_ text: String) -> [UInt8] {
        tlv(0x17, Array(text.utf8))
    }

    private static func bitString(_ bytes: [UInt8]) -> [UInt8] {
        tlv(0x03, [0x00] + bytes)
    }

    private static func tlv(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
        var out: [UInt8] = [tag]
        if content.count < 0x80 {
            out.append(UInt8(content.count))
        } else {
            out.append(0x81)
            out.append(UInt8(content.count))
        }
        out.append(contentsOf: content)
        return out
    }

    private static func oidNodes(_ dotted: String) -> [UInt] {
        dotted.split(separator: ".").compactMap { UInt($0) }
    }
}
