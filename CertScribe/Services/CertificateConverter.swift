import Foundation
import SwiftASN1
import X509

/// Converts certificates among PEM, DER, PKCS#7, and PKCS#12.
/// All work is pure Swift so the same services can run on iPadOS.
enum CertificateConverter {
    static let leafOnlyDERNote = "DER holds only the leaf certificate. Export PEM or PKCS#7 to keep the chain."

    static func inspect(data: Data, fileName: String) throws -> ConverterInput {
        guard !data.isEmpty else { throw CertificateConverterError.empty }
        if isPKCS12(data, fileName: fileName) {
            return ConverterInput(
                format: .pkcs12,
                fileName: fileName,
                certificateDERs: [],
                leafSubject: "",
                leafCommonName: "",
                chainCount: 0,
                hasPrivateKey: false,
                privateKeyPKCS8: nil,
                needsPassword: true
            )
        }
        return try loadCertificates(data: data, fileName: fileName, password: nil)
    }

    static func load(data: Data, fileName: String, password: String?) throws -> ConverterInput {
        guard !data.isEmpty else { throw CertificateConverterError.empty }
        if isPKCS12(data, fileName: fileName) {
            guard let password else { throw CertificateConverterError.pkcs12PasswordRequired }
            let unlocked = try PKCS12Codec.unlock(data, password: password)
            return try summarize(
                format: .pkcs12,
                fileName: fileName,
                ders: unlocked.certificateDERs,
                privateKey: unlocked.privateKeyPKCS8
            )
        }
        return try loadCertificates(data: data, fileName: fileName, password: password)
    }

    static func convert(
        input: ConverterInput,
        to format: ConverterOutputFormat,
        privateKeyData: Data? = nil,
        passphrase: String? = nil,
        pkcs12Options: PKCS12BuildOptions = .default
    ) throws -> ConversionResult {
        guard !input.certificateDERs.isEmpty else {
            throw CertificateConverterError.notACertificate
        }
        let certificates = input.certificateDERs
        let base = input.defaultBaseName

        switch format {
        case .pem:
            let pem = PEMCodec.certificateChain(certificates)
            return ConversionResult(data: Data(pem.utf8), fileName: "\(base).pem", note: nil)
        case .der:
            let note = certificates.count > 1 ? leafOnlyDERNote : nil
            return ConversionResult(data: certificates[0], fileName: "\(base).der", note: note)
        case .pkcs7DER:
            let der = try PKCS7Codec.encode(certificates: certificates)
            return ConversionResult(data: der, fileName: "\(base).p7b", note: nil)
        case .pkcs7PEM:
            let pem = try PKCS7Codec.encodePEM(certificates: certificates)
            return ConversionResult(data: Data(pem.utf8), fileName: "\(base).p7b", note: nil)
        case .pkcs12, .pfx:
            let keyData = try resolvedPrivateKey(input: input, privateKeyData: privateKeyData)
            guard let passphrase, !passphrase.isEmpty else {
                throw CertificateConverterError.passphraseRequired
            }
            try validateKeyMatch(privateKey: keyData.privateKey, certificateDER: certificates[0])
            if PQCAlgorithm.isMLDSAKey(pkcs8: keyData.pkcs8DER) {
                throw CertificateConverterError.pkcs12UnsupportedForMLDSA
            }
            let p12 = try PKCS12Codec.build(
                certificates: certificates,
                privateKeyPKCS8: keyData.pkcs8DER,
                passphrase: passphrase,
                friendlyName: input.leafCommonName,
                options: pkcs12Options
            )
            return ConversionResult(
                data: p12,
                fileName: "\(base).\(format.fileExtension)",
                note: nil
            )
        }
    }

    static func exportPrivateKeyPKCS8(from input: ConverterInput) throws -> ConversionResult {
        guard let pkcs8 = input.privateKeyPKCS8 else {
            throw CertificateConverterError.privateKeyExportUnavailable
        }
        let pem = PrivateKeyParser.pkcs8PEM(from: pkcs8)
        return ConversionResult(
            data: Data(pem.utf8),
            fileName: "\(input.defaultBaseName).key",
            note: "This file contains the unencrypted private key. Keep it secret."
        )
    }

    static func parsePrivateKey(_ data: Data) throws -> PrivateKeyParser.ParsedKey {
        try PrivateKeyParser.parse(data)
    }

    static func keyMatches(privateKeyData: Data, certificateDER: Data) throws -> Bool {
        let parsed = try PrivateKeyParser.parse(privateKeyData)
        return try PrivateKeyParser.matches(privateKey: parsed.privateKey, certificateDER: certificateDER)
    }

    // MARK: - Loading

    private static func loadCertificates(data: Data, fileName: String, password: String?) throws -> ConverterInput {
        if isPKCS7(data, fileName: fileName) {
            let ders = try PKCS7Codec.certificateDERs(from: data)
            let format: CertificateInputFormat = PEMCodec.looksLikePEM(data) ? .pkcs7PEM : .pkcs7DER
            return try summarize(format: format, fileName: fileName, ders: ders, privateKey: nil)
        }
        if PEMCodec.looksLikePEM(data) {
            let ders = try pemCertificates(data, fileName: fileName)
            return try summarize(format: .pem, fileName: fileName, ders: ders, privateKey: nil)
        }
        do {
            let der = try validatedCertificate(data)
            return try summarize(format: .der, fileName: fileName, ders: [der], privateKey: nil)
        } catch {
            throw CertificateConverterError.notACertificate
        }
    }

    private static func pemCertificates(_ data: Data, fileName: String) throws -> [Data] {
        let blocks = PEMCodec.blocks(in: data)
        guard !blocks.isEmpty else { throw CertificateConverterError.notACertificate }
        if blocks.contains(where: { $0.label.contains("PKCS12") || $0.label == "PFX" }) {
            throw CertificateConverterError.pkcs12PasswordRequired
        }
        if blocks.contains(where: { $0.label.contains("PKCS7") || $0.label == "CMS" }) {
            return try PKCS7Codec.certificateDERs(from: data)
        }
        let certificateBlocks = blocks.filter {
            $0.label == "CERTIFICATE" || $0.label == "X509 CERTIFICATE" || $0.label == "TRUSTED CERTIFICATE"
        }
        guard !certificateBlocks.isEmpty else {
            if blocks.contains(where: { $0.label.contains("PRIVATE KEY") }) {
                throw CertificateConverterError.malformed("This file contains a private key. Open a certificate, then add the key when creating PKCS#12.")
            }
            throw CertificateConverterError.notACertificate
        }
        return try certificateBlocks.map { block in
            if block.label == "TRUSTED CERTIFICATE" {
                return try validatedCertificate(leadingCertificateDER(block.der))
            }
            return try validatedCertificate(block.der)
        }
    }

    private static func summarize(
        format: CertificateInputFormat,
        fileName: String,
        ders: [Data],
        privateKey: Data?
    ) throws -> ConverterInput {
        let ordered = (try? CertificateChainOrder.order(ders).map(\.der)) ?? ders
        guard let leafDER = ordered.first else { throw CertificateConverterError.notACertificate }
        let leafFields = try CertificateDERInspector.parse(leafDER)
        let leafCertificate = try? Certificate(derEncoded: [UInt8](leafDER))
        let key = privateKey
        if let key, let parsed = try? Certificate.PrivateKey(derBytes: [UInt8](key)),
           let leafCertificate,
           parsed.publicKey != leafCertificate.publicKey,
           let match = ordered.first(where: { der in
               (try? Certificate(derEncoded: [UInt8](der)))?.publicKey == parsed.publicKey
           }) {
            var rotated = ordered.filter { $0 != match }
            rotated.insert(match, at: 0)
            let matchFields = (try? CertificateDERInspector.parse(match)) ?? leafFields
            return ConverterInput(
                format: format,
                fileName: fileName,
                certificateDERs: rotated,
                leafSubject: String(describing: matchFields.subject),
                leafCommonName: CertificateDERInspector.commonName(of: matchFields.subject),
                chainCount: max(0, rotated.count - 1),
                hasPrivateKey: true,
                privateKeyPKCS8: key,
                needsPassword: false
            )
        }
        return ConverterInput(
            format: format,
            fileName: fileName,
            certificateDERs: ordered,
            leafSubject: String(describing: leafFields.subject),
            leafCommonName: CertificateDERInspector.commonName(of: leafFields.subject),
            chainCount: max(0, ordered.count - 1),
            hasPrivateKey: key != nil,
            privateKeyPKCS8: key,
            needsPassword: false
        )
    }

    private static func resolvedPrivateKey(
        input: ConverterInput,
        privateKeyData: Data?
    ) throws -> PrivateKeyParser.ParsedKey {
        if let privateKeyData, !privateKeyData.isEmpty {
            return try PrivateKeyParser.parse(privateKeyData)
        }
        if let pkcs8 = input.privateKeyPKCS8 {
            return try PrivateKeyParser.parse(pkcs8)
        }
        throw CertificateConverterError.missingPrivateKey
    }

    private static func validateKeyMatch(privateKey: Certificate.PrivateKey, certificateDER: Data) throws {
        guard try PrivateKeyParser.matches(privateKey: privateKey, certificateDER: certificateDER) else {
            throw CertificateConverterError.keyDoesNotMatchCertificate
        }
    }

    private static func isPKCS12(_ data: Data, fileName: String) -> Bool {
        let lowered = fileName.lowercased()
        if lowered.hasSuffix(".p12") || lowered.hasSuffix(".pfx") { return true }
        if let der = PKCS12Codec.pkcs12DER(from: data) {
            return PKCS12Codec.looksLikeBundle(der)
        }
        return PKCS12Codec.looksLikeBundle(data) && !isCertificate(data)
    }

    private static func isPKCS7(_ data: Data, fileName: String) -> Bool {
        let lowered = fileName.lowercased()
        if lowered.hasSuffix(".p7b") || lowered.hasSuffix(".p7c") { return true }
        if PEMCodec.looksLikePEM(data) {
            return PEMCodec.blocks(in: data).contains { $0.label.contains("PKCS7") || $0.label == "CMS" }
        }
        if isCertificate(data) { return false }
        return (try? PKCS7Reader.certificateDERs(from: data)) != nil
    }

    private static func isCertificate(_ data: Data) -> Bool {
        CertificateDERInspector.looksLikeCertificate(data)
    }

    private static func validatedCertificate(_ data: Data) throws -> Data {
        if (try? Certificate(derEncoded: [UInt8](data))) != nil {
            return data
        }
        if CertificateDERInspector.looksLikeCertificate(data) {
            return data
        }
        throw CertificateConverterError.notACertificate
    }

    private static func leadingCertificateDER(_ data: Data) throws -> Data {
        let bytes = [UInt8](data)
        guard bytes.count >= 2, bytes[0] == 0x30 else {
            throw CertificateConverterError.notACertificate
        }
        let lengthOctet = bytes[1]
        if lengthOctet < 0x80 {
            let total = 2 + Int(lengthOctet)
            guard total <= bytes.count else { throw CertificateConverterError.notACertificate }
            return Data(bytes.prefix(total))
        }
        let lengthByteCount = Int(lengthOctet & 0x7F)
        guard (1...4).contains(lengthByteCount) else { throw CertificateConverterError.notACertificate }
        let header = 2 + lengthByteCount
        guard bytes.count >= header, bytes[2] != 0 else { throw CertificateConverterError.notACertificate }
        var contentLength = 0
        for byte in bytes[2..<header] {
            contentLength = (contentLength << 8) | Int(byte)
        }
        guard contentLength >= 0x80, contentLength <= bytes.count - header else {
            throw CertificateConverterError.notACertificate
        }
        return Data(bytes.prefix(header + contentLength))
    }

    static func commonName(of certificate: Certificate) -> String {
        for rdn in certificate.subject {
            for attribute in rdn where attribute.type == .RDNAttributeType.commonName {
                let value = String(describing: attribute.value)
                if !value.isEmpty { return value }
            }
        }
        let text = String(describing: certificate.subject)
        return text.isEmpty ? "Certificate" : text
    }
}
