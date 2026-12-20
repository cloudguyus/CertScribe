import Foundation
import SwiftASN1
import X509
import XCTest
import _CryptoExtras
@testable import CertScribe

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

#if canImport(Security)
import Security
#endif

final class CertificateConverterTests: XCTestCase {
    func testSingleCertificatePEMAndDERRoundTrip() throws {
        let identity = try ConverterFixtures.ecdsaIdentity(commonName: "pem-der.example")
        let pem = PEMCodec.certificateChain([identity.certificateDER])

        let fromPEM = try CertificateConverter.load(data: Data(pem.utf8), fileName: "leaf.pem", password: nil)
        XCTAssertEqual(fromPEM.format, .pem)
        XCTAssertEqual(fromPEM.certificateDERs, [identity.certificateDER])
        XCTAssertEqual(fromPEM.leafCommonName, "pem-der.example")
        XCTAssertFalse(fromPEM.hasPrivateKey)

        let derOut = try CertificateConverter.convert(input: fromPEM, to: .der)
        XCTAssertEqual(derOut.data, identity.certificateDER)
        XCTAssertNil(derOut.note)
        XCTAssertTrue(derOut.fileName.hasSuffix(".der"))

        let fromDER = try CertificateConverter.load(data: identity.certificateDER, fileName: "leaf.der", password: nil)
        XCTAssertEqual(fromDER.format, .der)
        let pemOut = try CertificateConverter.convert(input: fromDER, to: .pem)
        XCTAssertEqual(String(data: pemOut.data, encoding: .utf8), pem)
        XCTAssertTrue(pemOut.fileName.hasSuffix(".pem"))
    }

    func testMultiCertPEMChainNormalizesAndDERKeepsLeafOnly() throws {
        let chain = try ConverterFixtures.ecdsaChain()
        let shuffled = PEMCodec.certificateChain([chain.root.certificateDER, chain.leaf.certificateDER, chain.intermediate.certificateDER])
        let loaded = try CertificateConverter.load(data: Data(shuffled.utf8), fileName: "chain.pem", password: nil)
        XCTAssertEqual(loaded.certificateDERs, [chain.leaf.certificateDER, chain.intermediate.certificateDER, chain.root.certificateDER])
        XCTAssertEqual(loaded.chainCount, 2)

        let pemOut = try CertificateConverter.convert(input: loaded, to: .pem)
        let pemText = try XCTUnwrap(String(data: pemOut.data, encoding: .utf8))
        XCTAssertEqual(pemText.components(separatedBy: "-----BEGIN CERTIFICATE-----").count - 1, 3)
        let reloaded = try CertificateConverter.load(data: pemOut.data, fileName: "normalized.pem", password: nil)
        XCTAssertEqual(reloaded.certificateDERs, loaded.certificateDERs)

        let derOut = try CertificateConverter.convert(input: loaded, to: .der)
        XCTAssertEqual(derOut.data, chain.leaf.certificateDER)
        XCTAssertEqual(derOut.note, CertificateConverter.leafOnlyDERNote)
    }

    func testPKCS7RoundTripSingleAndChainInDERAndPEM() throws {
        let chain = try ConverterFixtures.ecdsaChain()
        let single = try CertificateConverter.load(
            data: chain.leaf.certificateDER,
            fileName: "leaf.der",
            password: nil
        )
        try assertPKCS7RoundTrip(single, expected: [chain.leaf.certificateDER])

        let loadedChain = try CertificateConverter.load(
            data: Data(PEMCodec.certificateChain([
                chain.leaf.certificateDER,
                chain.intermediate.certificateDER,
                chain.root.certificateDER,
            ]).utf8),
            fileName: "chain.pem",
            password: nil
        )
        try assertPKCS7RoundTrip(
            loadedChain,
            expected: [chain.leaf.certificateDER, chain.intermediate.certificateDER, chain.root.certificateDER]
        )
    }

    func testPKCS12RoundTripECDSAAndRSAWithChainAndKeyFormats() throws {
        let ecdsa = try ConverterFixtures.ecdsaChain()
        try assertPKCS12RoundTrip(
            certificates: [ecdsa.leaf.certificateDER, ecdsa.intermediate.certificateDER, ecdsa.root.certificateDER],
            keyData: ecdsa.leaf.pkcs8PEM,
            expectedLeaf: ecdsa.leaf.certificateDER
        )
        try assertPKCS12RoundTrip(
            certificates: [ecdsa.leaf.certificateDER],
            keyData: ecdsa.leaf.sec1PEM,
            expectedLeaf: ecdsa.leaf.certificateDER
        )
        try assertPKCS12RoundTrip(
            certificates: [ecdsa.leaf.certificateDER],
            keyData: ecdsa.leaf.pkcs8DER,
            expectedLeaf: ecdsa.leaf.certificateDER
        )

        let rsa = try ConverterFixtures.rsaIdentity(commonName: "rsa.example")
        try assertPKCS12RoundTrip(
            certificates: [rsa.certificateDER],
            keyData: rsa.pkcs8PEM,
            expectedLeaf: rsa.certificateDER
        )
        try assertPKCS12RoundTrip(
            certificates: [rsa.certificateDER],
            keyData: rsa.pkcs1PEM,
            expectedLeaf: rsa.certificateDER
        )
        try assertPKCS12RoundTrip(
            certificates: [rsa.certificateDER],
            keyData: rsa.pkcs1DER,
            expectedLeaf: rsa.certificateDER
        )
    }

    func testPKCS12PFXExtensionAndCertificateOnlyExportOmitsKey() throws {
        let identity = try ConverterFixtures.ecdsaIdentity(commonName: "pfx.example")
        let input = try CertificateConverter.load(data: identity.certificateDER, fileName: "leaf.der", password: nil)
        let pfx = try CertificateConverter.convert(
            input: input,
            to: .pfx,
            privateKeyData: identity.pkcs8PEM,
            passphrase: "correct horse",
            pkcs12Options: .testing
        )
        XCTAssertTrue(pfx.fileName.hasSuffix(".pfx"))

        let unlocked = try CertificateConverter.load(data: pfx.data, fileName: "leaf.pfx", password: "correct horse")
        XCTAssertTrue(unlocked.hasPrivateKey)
        let pem = try CertificateConverter.convert(input: unlocked, to: .pem)
        let pemText = try XCTUnwrap(String(data: pem.data, encoding: .utf8))
        XCTAssertTrue(pemText.contains("-----BEGIN CERTIFICATE-----"))
        XCTAssertFalse(pemText.contains("PRIVATE KEY"))

        let exported = try CertificateConverter.exportPrivateKeyPKCS8(from: unlocked)
        let keyText = try XCTUnwrap(String(data: exported.data, encoding: .utf8))
        XCTAssertTrue(keyText.contains("-----BEGIN PRIVATE KEY-----"))
        XCTAssertTrue(exported.fileName.hasSuffix(".key"))
        let restored = try Certificate.PrivateKey(pemEncoded: keyText)
        let leaf = try Certificate(derEncoded: [UInt8](identity.certificateDER))
        XCTAssertEqual(restored.publicKey, leaf.publicKey)
    }

    func testWrongPasswordFailsPKCS12Unlock() throws {
        let identity = try ConverterFixtures.ecdsaIdentity(commonName: "password.example")
        let input = try CertificateConverter.load(data: identity.certificateDER, fileName: "leaf.der", password: nil)
        let p12 = try CertificateConverter.convert(
            input: input,
            to: .pkcs12,
            privateKeyData: identity.pkcs8PEM,
            passphrase: "correct-password",
            pkcs12Options: .testing
        )
        XCTAssertThrowsError(try CertificateConverter.load(data: p12.data, fileName: "leaf.p12", password: "wrong-password")) { error in
            XCTAssertEqual(error as? CertificateConverterError, .pkcs12WrongPassword)
            XCTAssertFalse(error.localizedDescription.contains("wrong-password"))
            XCTAssertFalse(error.localizedDescription.contains("correct-password"))
        }
    }

    func testSHA384AndSHA512MACPKCS12FilesUnlock() throws {
        for name in ["leaf-mac-sha384.p12", "leaf-mac-sha512.p12"] {
            let loaded = try CertificateConverter.load(
                data: try converterFixture(name),
                fileName: name,
                password: "test123"
            )
            XCTAssertEqual(loaded.certificateCount, 1, name)
            XCTAssertTrue(loaded.hasPrivateKey, name)
            XCTAssertEqual(loaded.leafCommonName, "CertScribe Test Leaf", name)
            XCTAssertThrowsError(
                try CertificateConverter.load(data: try converterFixture(name), fileName: name, password: "wrong-password")
            ) { error in
                XCTAssertEqual(error as? CertificateConverterError, .pkcs12WrongPassword, name)
            }
        }
    }

    func testMalformedOrUnsupportedMACFailsClosed() throws {
        let valid = try converterFixture("leaf-aes256.p12")
        let malformed = try pfxReplacingMAC(valid, mac: DERCoding.integer(1))
        XCTAssertThrowsError(try CertificateConverter.load(data: malformed, fileName: "malformed-mac.p12", password: "test123")) { error in
            XCTAssertEqual(error as? CertificateConverterError, .malformed("This PKCS#12 file is corrupt or is not a PKCS#12 bundle."))
        }

        let unsupported = try pfxReplacingMAC(
            valid,
            mac: DERCoding.sequence([
                DERCoding.sequence([
                    DERCoding.algorithmIdentifier([1, 2, 3, 4]),
                    DERCoding.octetString([UInt8](repeating: 0x11, count: 32)),
                ]),
                DERCoding.octetString([1, 2, 3, 4, 5, 6, 7, 8]),
                DERCoding.integer(2048),
            ])
        )
        XCTAssertThrowsError(try CertificateConverter.load(data: unsupported, fileName: "unsupported-mac.p12", password: "test123")) { error in
            XCTAssertEqual(error as? CertificateConverterError, .malformed("This PKCS#12 file is corrupt or is not a PKCS#12 bundle."))
        }
    }

    func testMismatchedPrivateKeyIsRejected() throws {
        let leaf = try ConverterFixtures.ecdsaIdentity(commonName: "leaf.example")
        let other = try ConverterFixtures.ecdsaIdentity(commonName: "other.example")
        let input = try CertificateConverter.load(data: leaf.certificateDER, fileName: "leaf.der", password: nil)
        XCTAssertThrowsError(
            try CertificateConverter.convert(
                input: input,
                to: .pkcs12,
                privateKeyData: other.pkcs8PEM,
                passphrase: "passphrase",
                pkcs12Options: .testing
            )
        ) { error in
            XCTAssertEqual(error as? CertificateConverterError, .keyDoesNotMatchCertificate)
        }
    }

    func testMalformedInputsThrowClearErrors() throws {
        XCTAssertThrowsError(try CertificateConverter.inspect(data: Data(), fileName: "empty.pem")) { error in
            XCTAssertEqual(error as? CertificateConverterError, .empty)
        }
        XCTAssertThrowsError(try CertificateConverter.load(data: Data("not a certificate".utf8), fileName: "note.txt", password: nil)) { error in
            XCTAssertEqual(error as? CertificateConverterError, .notACertificate)
        }
        XCTAssertThrowsError(try CertificateConverter.parsePrivateKey(Data("nope".utf8))) { error in
            XCTAssertEqual(error as? CertificateConverterError, .privateKeyUnreadable)
        }
        XCTAssertThrowsError(
            try CertificateConverter.load(data: Data([0x30, 0x03, 0x02, 0x01, 0x01]), fileName: "corrupt.p12", password: "x")
        )
        let identity = try ConverterFixtures.ecdsaIdentity(commonName: "inspect.example")
        let inspected = try CertificateConverter.inspect(data: identity.certificateDER, fileName: "leaf.der")
        XCTAssertFalse(inspected.needsPassword)
        XCTAssertEqual(inspected.certificateDERs, [identity.certificateDER])
    }

    func testOpenSSLFixturePKCS12AndPKCS7CanBeRead() throws {
        let p12 = try converterFixture("leaf-aes256.p12")
        let inspected = try CertificateConverter.inspect(data: p12, fileName: "leaf-aes256.p12")
        XCTAssertTrue(inspected.needsPassword)
        let loaded = try CertificateConverter.load(data: p12, fileName: "leaf-aes256.p12", password: "test123")
        XCTAssertEqual(loaded.certificateCount, 1)
        XCTAssertTrue(loaded.hasPrivateKey)
        XCTAssertEqual(loaded.leafCommonName, "CertScribe Test Leaf")

        let chain = try CertificateConverter.load(
            data: try converterFixture("chain-aes256.p12"),
            fileName: "chain-aes256.p12",
            password: "test123"
        )
        XCTAssertEqual(chain.certificateCount, 3)
        XCTAssertTrue(chain.hasPrivateKey)

        let p7b = try CertificateConverter.load(
            data: try converterFixture("chain.p7b"),
            fileName: "chain.p7b",
            password: nil
        )
        XCTAssertEqual(p7b.format, .pkcs7DER)
        XCTAssertEqual(p7b.certificateCount, 3)

        let p7pem = try CertificateConverter.load(
            data: try converterFixture("chain-pem.p7b"),
            fileName: "chain-pem.p7b",
            password: nil
        )
        XCTAssertEqual(p7pem.format, .pkcs7PEM)
        XCTAssertEqual(p7pem.certificateCount, 3)
    }

    #if canImport(Security)
    func testGeneratedPKCS12ImportsWithSecPKCS12Import() throws {
        let chain = try ConverterFixtures.ecdsaChain()
        let input = try CertificateConverter.load(
            data: Data(PEMCodec.certificateChain([
                chain.leaf.certificateDER,
                chain.intermediate.certificateDER,
                chain.root.certificateDER,
            ]).utf8),
            fileName: "chain.pem",
            password: nil
        )
        let p12 = try CertificateConverter.convert(
            input: input,
            to: .pkcs12,
            privateKeyData: chain.leaf.pkcs8PEM,
            passphrase: "keychain-pass",
            pkcs12Options: .testing
        )

        var items: CFArray?
        let options: [String: Any] = [
            kSecImportExportPassphrase as String: "keychain-pass",
            kSecImportToMemoryOnly as String: kCFBooleanTrue as Any,
        ]
        let status = SecPKCS12Import(p12.data as CFData, options as CFDictionary, &items)
        XCTAssertEqual(status, errSecSuccess)
        let array = try XCTUnwrap(items) as NSArray
        XCTAssertFalse(array.count == 0)
        let first = try XCTUnwrap(array.firstObject as? NSDictionary)
        XCTAssertNotNil(first.object(forKey: kSecImportItemIdentity))
        let chainItems = first.object(forKey: kSecImportItemCertChain) as? NSArray
        XCTAssertGreaterThanOrEqual(chainItems?.count ?? 0, 1)
    }
    #endif

    private func pfxReplacingMAC(_ data: Data, mac: [UInt8]) throws -> Data {
        let root = try DERCoding.parse(data)
        let parts = DERCoding.children(of: root)
        XCTAssertGreaterThanOrEqual(parts.count, 3)
        var rebuilt = parts.dropLast().map { DERCoding.encodedBytes($0) }
        rebuilt.append(mac)
        return Data(DERCoding.sequence(rebuilt))
    }

    private func converterFixture(_ name: String) throws -> Data {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .appendingPathComponent("Fixtures/PKCS")
            .appendingPathComponent(name)
        return try Data(contentsOf: url)
    }

    private func assertPKCS7RoundTrip(_ input: ConverterInput, expected: [Data]) throws {
        let der = try CertificateConverter.convert(input: input, to: .pkcs7DER)
        XCTAssertTrue(der.fileName.hasSuffix(".p7b"))
        let fromDER = try CertificateConverter.load(data: der.data, fileName: "bundle.p7b", password: nil)
        XCTAssertEqual(fromDER.certificateDERs, expected)
        XCTAssertEqual(try PKCS7Reader.certificateDERs(from: der.data).sorted { $0.lexicographicallyPrecedes($1) }, expected.sorted { $0.lexicographicallyPrecedes($1) })

        let pem = try CertificateConverter.convert(input: input, to: .pkcs7PEM)
        let pemText = try XCTUnwrap(String(data: pem.data, encoding: .utf8))
        XCTAssertTrue(pemText.contains("-----BEGIN PKCS7-----"))
        let fromPEM = try CertificateConverter.load(data: pem.data, fileName: "bundle.p7b", password: nil)
        XCTAssertEqual(fromPEM.certificateDERs, expected)
    }

    private func assertPKCS12RoundTrip(certificates: [Data], keyData: Data, expectedLeaf: Data) throws {
        let input = try CertificateConverter.load(
            data: Data(PEMCodec.certificateChain(certificates).utf8),
            fileName: "input.pem",
            password: nil
        )
        let p12 = try CertificateConverter.convert(
            input: input,
            to: .pkcs12,
            privateKeyData: keyData,
            passphrase: "s3cret",
            pkcs12Options: .testing
        )
        XCTAssertTrue(p12.fileName.hasSuffix(".p12"))
        let unlocked = try CertificateConverter.load(data: p12.data, fileName: "out.p12", password: "s3cret")
        XCTAssertEqual(unlocked.certificateDERs.first, expectedLeaf)
        XCTAssertEqual(Set(unlocked.certificateDERs), Set(certificates))
        XCTAssertTrue(unlocked.hasPrivateKey)
        let key = try XCTUnwrap(unlocked.privateKeyPKCS8)
        let restored = try Certificate.PrivateKey(derBytes: [UInt8](key))
        let leaf = try Certificate(derEncoded: [UInt8](expectedLeaf))
        XCTAssertEqual(restored.publicKey, leaf.publicKey)
    }
}

enum ConverterFixtures {
    struct Identity {
        var certificateDER: Data
        var pkcs8PEM: Data
        var pkcs8DER: Data
        var sec1PEM: Data
        var pkcs1PEM: Data
        var pkcs1DER: Data
    }

    struct Chain {
        var leaf: Identity
        var intermediate: Identity
        var root: Identity
    }

    static func ecdsaIdentity(commonName: String) throws -> Identity {
        let key = P256.Signing.PrivateKey()
        let wrapped = Certificate.PrivateKey(key)
        let der = try issue(commonName: commonName, publicKey: wrapped.publicKey, signer: wrapped, issuer: commonName)
        let pkcs8PEM = try wrapped.serializeAsPEM().pemString
        let pkcs8DER = try XCTUnwrap(PEMCodec.blocks(in: pkcs8PEM).first?.der)
        return Identity(
            certificateDER: der,
            pkcs8PEM: Data(normalized(pkcs8PEM).utf8),
            pkcs8DER: pkcs8DER,
            sec1PEM: Data(normalized(key.pemRepresentation).utf8),
            pkcs1PEM: Data(),
            pkcs1DER: Data()
        )
    }

    static func rsaIdentity(commonName: String) throws -> Identity {
        let key = try _RSA.Signing.PrivateKey(keySize: .bits2048)
        let wrapped = Certificate.PrivateKey(key)
        let der = try issue(
            commonName: commonName,
            publicKey: wrapped.publicKey,
            signer: wrapped,
            issuer: commonName,
            algorithm: .sha256WithRSAEncryption
        )
        let pkcs1PEM = key.pemRepresentation
        return Identity(
            certificateDER: der,
            pkcs8PEM: Data(normalized(key.pkcs8PEMRepresentation).utf8),
            pkcs8DER: try XCTUnwrap(PEMCodec.blocks(in: key.pkcs8PEMRepresentation).first?.der),
            sec1PEM: Data(),
            pkcs1PEM: Data(normalized(pkcs1PEM).utf8),
            pkcs1DER: key.derRepresentation
        )
    }

    static func ecdsaChain() throws -> Chain {
        let rootKey = P256.Signing.PrivateKey()
        let intermediateKey = P256.Signing.PrivateKey()
        let leafKey = P256.Signing.PrivateKey()
        let rootWrapped = Certificate.PrivateKey(rootKey)
        let intermediateWrapped = Certificate.PrivateKey(intermediateKey)
        let leafWrapped = Certificate.PrivateKey(leafKey)

        let rootDER = try issue(
            commonName: "Converter Root",
            publicKey: rootWrapped.publicKey,
            signer: rootWrapped,
            issuer: "Converter Root",
            isCA: true
        )
        let intermediateDER = try issue(
            commonName: "Converter Intermediate",
            publicKey: intermediateWrapped.publicKey,
            signer: rootWrapped,
            issuer: "Converter Root",
            isCA: true
        )
        let leafDER = try issue(
            commonName: "Converter Leaf",
            publicKey: leafWrapped.publicKey,
            signer: intermediateWrapped,
            issuer: "Converter Intermediate"
        )
        return Chain(
            leaf: try identity(certificate: leafDER, key: leafKey),
            intermediate: try identity(certificate: intermediateDER, key: intermediateKey),
            root: try identity(certificate: rootDER, key: rootKey)
        )
    }

    private static func identity(certificate: Data, key: P256.Signing.PrivateKey) throws -> Identity {
        let wrapped = Certificate.PrivateKey(key)
        let pkcs8PEM = try wrapped.serializeAsPEM().pemString
        return Identity(
            certificateDER: certificate,
            pkcs8PEM: Data(normalized(pkcs8PEM).utf8),
            pkcs8DER: try XCTUnwrap(PEMCodec.blocks(in: pkcs8PEM).first?.der),
            sec1PEM: Data(normalized(key.pemRepresentation).utf8),
            pkcs1PEM: Data(),
            pkcs1DER: Data()
        )
    }

    private static func issue(
        commonName: String,
        publicKey: Certificate.PublicKey,
        signer: Certificate.PrivateKey,
        issuer: String,
        isCA: Bool = false,
        algorithm: Certificate.SignatureAlgorithm = .ecdsaWithSHA256
    ) throws -> Data {
        let subject = try DistinguishedName { CommonName(commonName) }
        let issuerName = try DistinguishedName { CommonName(issuer) }
        let now = Date()
        let certificate = try Certificate(
            version: .v3,
            serialNumber: Certificate.SerialNumber(),
            publicKey: publicKey,
            notValidBefore: now.addingTimeInterval(-3_600),
            notValidAfter: now.addingTimeInterval(86_400 * 30),
            issuer: issuerName,
            subject: subject,
            signatureAlgorithm: algorithm,
            extensions: try Certificate.Extensions {
                if isCA {
                    Critical(BasicConstraints.isCertificateAuthority(maxPathLength: nil))
                    Critical(KeyUsage(keyCertSign: true, cRLSign: true))
                } else {
                    Critical(BasicConstraints.notCertificateAuthority)
                    Critical(KeyUsage(digitalSignature: true))
                }
            },
            issuerPrivateKey: signer
        )
        var serializer = DER.Serializer()
        try serializer.serialize(certificate)
        return Data(serializer.serializedBytes)
    }

    private static func normalized(_ pem: String) -> String {
        var text = pem.trimmingCharacters(in: .whitespacesAndNewlines)
        if !text.hasSuffix("\n") { text.append("\n") }
        return text
    }
}
