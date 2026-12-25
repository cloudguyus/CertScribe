import Foundation
import SwiftASN1
import X509

/// Reads X.509 fields from DER without requiring swift-certificates to decode the public key.
///
/// `Certificate` rejects ML-DSA keys on OS versions before macOS 26 / iPadOS 26, and it
/// never accepts ML-DSA-44, SLH-DSA, ML-KEM, or composite keys. Inspection still needs
/// the subject, algorithms, and extensions on those certificates.
enum CertificateDERInspector {
    struct CertificateFields: Sendable {
        var version: Int
        var serialBytes: [UInt8]
        var signatureAlgorithmOID: ASN1ObjectIdentifier
        var issuer: DistinguishedName
        var subject: DistinguishedName
        var notBefore: Date
        var notAfter: Date
        var publicKeyAlgorithmOID: ASN1ObjectIdentifier
        var publicKeyBytes: [UInt8]
        var extensions: Certificate.Extensions
        var signatureBytes: [UInt8]
    }

    static func looksLikeCertificate(_ der: Data) -> Bool {
        (try? parse(der)) != nil
    }

    static func parse(_ der: Data) throws -> CertificateFields {
        let root = try DER.parse([UInt8](der))
        guard root.identifier == .sequence else {
            throw CertificateLoadError.notACertificate(fileName: "certificate")
        }
        let parts = DERCoding.children(of: root)
        guard parts.count == 3 else {
            throw CertificateLoadError.notACertificate(fileName: "certificate")
        }
        let tbs = try parseTBS(parts[0])
        let outerSignatureOID = try algorithmOID(parts[1])
        guard outerSignatureOID == tbs.signatureAlgorithmOID else {
            throw CertificateLoadError.notACertificate(fileName: "certificate")
        }
        let signatureBytes = bitStringBytes(parts[2]) ?? []
        return CertificateFields(
            version: tbs.version,
            serialBytes: tbs.serialBytes,
            signatureAlgorithmOID: tbs.signatureAlgorithmOID,
            issuer: tbs.issuer,
            subject: tbs.subject,
            notBefore: tbs.notBefore,
            notAfter: tbs.notAfter,
            publicKeyAlgorithmOID: tbs.publicKeyAlgorithmOID,
            publicKeyBytes: tbs.publicKeyBytes,
            extensions: tbs.extensions,
            signatureBytes: signatureBytes
        )
    }

    static func signatureAlgorithmOID(in der: Data) -> ASN1ObjectIdentifier? {
        try? parse(der).signatureAlgorithmOID
    }

    static func publicKeyAlgorithmOID(in der: Data) -> ASN1ObjectIdentifier? {
        try? parse(der).publicKeyAlgorithmOID
    }

    static func isPostQuantumCertificate(_ der: Data) -> Bool {
        guard let fields = try? parse(der) else { return false }
        return PQCAlgorithm.isPostQuantum(fields.publicKeyAlgorithmOID)
            || PQCAlgorithm.isPostQuantum(fields.signatureAlgorithmOID)
    }

    static func pkcs8AlgorithmOID(in der: Data) -> ASN1ObjectIdentifier? {
        guard let root = try? DER.parse([UInt8](der)), root.identifier == .sequence else { return nil }
        let parts = DERCoding.children(of: root)
        guard parts.count >= 3, parts[0].identifier == .integer, parts[1].identifier == .sequence else {
            return nil
        }
        return try? algorithmOID(parts[1])
    }

    static func commonName(of name: DistinguishedName) -> String {
        for rdn in name {
            for attribute in rdn where attribute.type == .RDNAttributeType.commonName {
                let value = String(describing: attribute.value)
                if !value.isEmpty { return value }
            }
        }
        let text = String(describing: name)
        return text.isEmpty ? "Certificate" : text
    }

    private struct TBSFields {
        var version: Int
        var serialBytes: [UInt8]
        var signatureAlgorithmOID: ASN1ObjectIdentifier
        var issuer: DistinguishedName
        var subject: DistinguishedName
        var notBefore: Date
        var notAfter: Date
        var publicKeyAlgorithmOID: ASN1ObjectIdentifier
        var publicKeyBytes: [UInt8]
        var extensions: Certificate.Extensions
    }

    private static func parseTBS(_ node: ASN1Node) throws -> TBSFields {
        guard node.identifier == .sequence else {
            throw CertificateLoadError.notACertificate(fileName: "certificate")
        }
        let parts = DERCoding.children(of: node)
        var index = 0
        var version = 1
        if index < parts.count, DERCoding.isContextSpecific(parts[index], tag: 0) {
            if let inner = DERCoding.explicitChild(parts[index]), let value = DERCoding.integerValue(inner) {
                version = value + 1
            }
            index += 1
        }
        guard parts.count >= index + 6 else {
            throw CertificateLoadError.notACertificate(fileName: "certificate")
        }
        let serialBytes = integerBytes(parts[index]) ?? []
        index += 1
        let signatureAlgorithmOID = try algorithmOID(parts[index])
        index += 1
        let issuer = try DistinguishedName(derEncoded: parts[index])
        index += 1
        let validity = try parseValidity(parts[index])
        index += 1
        let subject = try DistinguishedName(derEncoded: parts[index])
        index += 1
        let spki = try parseSPKI(parts[index])
        index += 1

        while index < parts.count, DERCoding.isContextSpecific(parts[index], tag: 1)
            || DERCoding.isContextSpecific(parts[index], tag: 2)
        {
            index += 1
        }

        var extensions = Certificate.Extensions()
        if index < parts.count, DERCoding.isContextSpecific(parts[index], tag: 3) {
            if let sequence = DERCoding.explicitChild(parts[index]) {
                let decoded = try DERCoding.children(of: sequence).map {
                    try Certificate.Extension(derEncoded: $0, withIdentifier: .sequence)
                }
                extensions = try Certificate.Extensions(decoded)
            }
        }

        return TBSFields(
            version: version,
            serialBytes: serialBytes,
            signatureAlgorithmOID: signatureAlgorithmOID,
            issuer: issuer,
            subject: subject,
            notBefore: validity.notBefore,
            notAfter: validity.notAfter,
            publicKeyAlgorithmOID: spki.oid,
            publicKeyBytes: spki.bytes,
            extensions: extensions
        )
    }

    private static func parseValidity(_ node: ASN1Node) throws -> (notBefore: Date, notAfter: Date) {
        let parts = DERCoding.children(of: node)
        guard parts.count >= 2,
              let notBefore = parseTime(parts[0]),
              let notAfter = parseTime(parts[1])
        else {
            throw CertificateLoadError.notACertificate(fileName: "certificate")
        }
        return (notBefore, notAfter)
    }

    private static func parseSPKI(_ node: ASN1Node) throws -> (oid: ASN1ObjectIdentifier, bytes: [UInt8]) {
        let parts = DERCoding.children(of: node)
        guard parts.count >= 2 else {
            throw CertificateLoadError.notACertificate(fileName: "certificate")
        }
        return (try algorithmOID(parts[0]), bitStringBytes(parts[1]) ?? [])
    }

    private static func algorithmOID(_ node: ASN1Node) throws -> ASN1ObjectIdentifier {
        let parts = DERCoding.children(of: node)
        guard let first = parts.first, let oid = DERCoding.objectIdentifier(first) else {
            throw CertificateLoadError.notACertificate(fileName: "certificate")
        }
        return oid
    }

    private static func integerBytes(_ node: ASN1Node) -> [UInt8]? {
        guard node.identifier == .integer, case .primitive(let bytes) = node.content else { return nil }
        return Array(bytes)
    }

    private static func bitStringBytes(_ node: ASN1Node) -> [UInt8]? {
        guard node.identifier == .bitString else { return nil }
        if case .primitive(let bytes) = node.content {
            let array = Array(bytes)
            guard let unused = array.first, unused < 8 else { return nil }
            return Array(array.dropFirst())
        }
        return nil
    }

    private static func parseTime(_ node: ASN1Node) -> Date? {
        guard case .primitive(let bytes) = node.content else { return nil }
        guard let text = String(bytes: Array(bytes), encoding: .ascii) else { return nil }
        if node.identifier == .utcTime {
            return parseUTCTime(text)
        }
        if node.identifier == .generalizedTime {
            return parseGeneralizedTime(text)
        }
        return nil
    }

    /// RFC 5280 UTCTime: YYMMDDHHMMSSZ. Years 50-99 are 1950-1999.
    private static func parseUTCTime(_ text: String) -> Date? {
        guard text.count >= 13, text.hasSuffix("Z") else { return nil }
        let digits = Array(text.dropLast())
        guard digits.count >= 12, digits.allSatisfy(\.isNumber) else { return nil }
        let year2 = Int(String(digits[0...1])) ?? 0
        let year = year2 >= 50 ? 1900 + year2 : 2000 + year2
        return makeDate(
            year: year,
            month: Int(String(digits[2...3])) ?? 0,
            day: Int(String(digits[4...5])) ?? 0,
            hour: Int(String(digits[6...7])) ?? 0,
            minute: Int(String(digits[8...9])) ?? 0,
            second: Int(String(digits[10...11])) ?? 0
        )
    }

    private static func parseGeneralizedTime(_ text: String) -> Date? {
        guard text.count >= 15, text.hasSuffix("Z") else { return nil }
        let digits = Array(text.dropLast())
        guard digits.count >= 14, digits.prefix(14).allSatisfy(\.isNumber) else { return nil }
        return makeDate(
            year: Int(String(digits[0...3])) ?? 0,
            month: Int(String(digits[4...5])) ?? 0,
            day: Int(String(digits[6...7])) ?? 0,
            hour: Int(String(digits[8...9])) ?? 0,
            minute: Int(String(digits[10...11])) ?? 0,
            second: Int(String(digits[12...13])) ?? 0
        )
    }

    private static func makeDate(year: Int, month: Int, day: Int, hour: Int, minute: Int, second: Int) -> Date? {
        var components = DateComponents()
        components.calendar = Calendar(identifier: .gregorian)
        components.timeZone = TimeZone(secondsFromGMT: 0)
        components.year = year
        components.month = month
        components.day = day
        components.hour = hour
        components.minute = minute
        components.second = second
        return components.date
    }
}
