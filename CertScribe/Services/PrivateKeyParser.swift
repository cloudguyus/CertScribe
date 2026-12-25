import Foundation
import SwiftASN1
import X509
import _CryptoExtras

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// Reads PKCS#8, SEC1 EC, and PKCS#1 RSA private keys from PEM or DER and
/// re-exports PKCS#8. No AppKit, UIKit, or Security.
enum PrivateKeyParser {
    struct ParsedKey: Sendable {
        var privateKey: Certificate.PrivateKey
        var pkcs8DER: Data
    }

    static func parse(_ data: Data) throws -> ParsedKey {
        guard !data.isEmpty else { throw CertificateConverterError.privateKeyUnreadable }
        if PEMCodec.looksLikePEM(data) {
            return try parsePEM(data)
        }
        return try parseDER(data)
    }

    static func pkcs8PEM(from pkcs8DER: Data) -> String {
        PEMCodec.pkcs8PrivateKey(pkcs8DER)
    }

    static func matches(privateKey: Certificate.PrivateKey, certificateDER: Data) throws -> Bool {
        if let certificate = try? Certificate(derEncoded: [UInt8](certificateDER)) {
            return privateKey.publicKey == certificate.publicKey
        }
        let fields = try CertificateDERInspector.parse(certificateDER)
        if let oid = CertificateDERInspector.publicKeyAlgorithmOID(in: certificateDER),
           PQCAlgorithm.isPostQuantum(oid)
        {
            throw CertificateConverterError.unsupportedPrivateKey(
                "This certificate's \(PQCAlgorithm.label(for: oid) ?? "post-quantum") key cannot be matched on this OS."
            )
        }
        _ = fields
        throw CertificateConverterError.notACertificate
    }

    private static func parsePEM(_ data: Data) throws -> ParsedKey {
        guard let text = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1) else {
            throw CertificateConverterError.privateKeyUnreadable
        }
        if text.contains("Proc-Type:") && text.contains("ENCRYPTED") {
            throw CertificateConverterError.encryptedPrivateKey
        }
        let blocks = PEMCodec.blocks(in: text)
        guard let block = blocks.first(where: { $0.label.contains("PRIVATE KEY") }) else {
            throw CertificateConverterError.privateKeyUnreadable
        }
        switch block.label {
        case "PRIVATE KEY":
            return try parsePKCS8(block.der)
        case "RSA PRIVATE KEY":
            return try wrapPKCS1(block.der)
        case "EC PRIVATE KEY":
            return try wrapSEC1(block.der)
        default:
            if block.label.contains("ENCRYPTED") {
                throw CertificateConverterError.encryptedPrivateKey
            }
            throw CertificateConverterError.privateKeyUnreadable
        }
    }

    private static func parseDER(_ data: Data) throws -> ParsedKey {
        do {
            return try parsePKCS8(data)
        } catch let error as CertificateConverterError {
            if case .unsupportedPrivateKey = error {
                throw error
            }
        } catch {
            // Fall through to PKCS#1 and SEC1.
        }
        if let parsed = try? wrapPKCS1(data) {
            return parsed
        }
        if let parsed = try? wrapSEC1(data) {
            return parsed
        }
        if let reason = PQCAlgorithm.privateKeyError(forPKCS8: data) {
            throw CertificateConverterError.unsupportedPrivateKey(reason)
        }
        throw CertificateConverterError.privateKeyUnreadable
    }

    private static func parsePKCS8(_ der: Data) throws -> ParsedKey {
        do {
            let key = try Certificate.PrivateKey(derBytes: [UInt8](der))
            let pkcs8 = try normalizePKCS8(original: der, key: key)
            return ParsedKey(privateKey: key, pkcs8DER: pkcs8)
        } catch {
            if let reason = PQCAlgorithm.privateKeyError(forPKCS8: der) {
                throw CertificateConverterError.unsupportedPrivateKey(reason)
            }
            throw CertificateConverterError.privateKeyUnreadable
        }
    }

    private static func wrapPKCS1(_ der: Data) throws -> ParsedKey {
        do {
            let rsa = try _RSA.Signing.PrivateKey(derRepresentation: der)
            let key = Certificate.PrivateKey(rsa)
            let pkcs8 = try pkcs8FromRSA(rsa)
            return ParsedKey(privateKey: key, pkcs8DER: pkcs8)
        } catch {
            throw CertificateConverterError.privateKeyUnreadable
        }
    }

    private static func wrapSEC1(_ der: Data) throws -> ParsedKey {
        if let key = try? P256.Signing.PrivateKey(derRepresentation: der) {
            let wrapped = Certificate.PrivateKey(key)
            return ParsedKey(privateKey: wrapped, pkcs8DER: try pkcs8FromPEM(key.pemRepresentation, fallback: wrapped))
        }
        if let key = try? P384.Signing.PrivateKey(derRepresentation: der) {
            let wrapped = Certificate.PrivateKey(key)
            return ParsedKey(privateKey: wrapped, pkcs8DER: try pkcs8FromPEM(key.pemRepresentation, fallback: wrapped))
        }
        if let key = try? P521.Signing.PrivateKey(derRepresentation: der) {
            let wrapped = Certificate.PrivateKey(key)
            return ParsedKey(privateKey: wrapped, pkcs8DER: try pkcs8FromPEM(key.pemRepresentation, fallback: wrapped))
        }
        throw CertificateConverterError.privateKeyUnreadable
    }

    private static func normalizePKCS8(original: Data, key: Certificate.PrivateKey) throws -> Data {
        if (try? Certificate.PrivateKey(derBytes: [UInt8](original))) != nil,
           looksLikePKCS8(original) {
            return original
        }
        return try pkcs8DER(from: key)
    }

    static func pkcs8DER(from key: Certificate.PrivateKey) throws -> Data {
        let pem = try key.serializeAsPEM()
        if pem.discriminator == "PRIVATE KEY" {
            let blocks = PEMCodec.blocks(in: pem.pemString)
            if let der = blocks.first?.der {
                return der
            }
        }
        if pem.discriminator == "RSA PRIVATE KEY", let block = PEMCodec.blocks(in: pem.pemString).first {
            return try wrapPKCS1(block.der).pkcs8DER
        }
        if pem.discriminator == "EC PRIVATE KEY", let block = PEMCodec.blocks(in: pem.pemString).first {
            return try wrapSEC1(block.der).pkcs8DER
        }
        throw CertificateConverterError.privateKeyUnreadable
    }

    private static func pkcs8FromRSA(_ rsa: _RSA.Signing.PrivateKey) throws -> Data {
        let pem = rsa.pkcs8PEMRepresentation
        guard let der = PEMCodec.blocks(in: pem).first?.der else {
            throw CertificateConverterError.privateKeyUnreadable
        }
        return der
    }

    private static func pkcs8FromPEM(_ pem: String, fallback: Certificate.PrivateKey) throws -> Data {
        if let block = PEMCodec.blocks(in: pem).first, block.label == "PRIVATE KEY" {
            return block.der
        }
        return try pkcs8DER(from: fallback)
    }

    private static func looksLikePKCS8(_ der: Data) -> Bool {
        guard let root = try? DER.parse([UInt8](der)), root.identifier == .sequence else { return false }
        let parts = DERCoding.children(of: root)
        guard parts.count >= 3, parts[0].identifier == .integer, parts[1].identifier == .sequence, parts[2].identifier == .octetString else {
            return false
        }
        return DERCoding.integerValue(parts[0]) == 0
    }
}
