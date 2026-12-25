import Foundation
import SwiftASN1
import X509

/// Builds and reads certs-only PKCS#7 SignedData bundles.
enum PKCS7Codec {
    private static let pkcs7Data: [UInt] = [1, 2, 840, 113549, 1, 7, 1]
    private static let signedData: [UInt] = [1, 2, 840, 113549, 1, 7, 2]

    static func certificateDERs(from data: Data) throws -> [Data] {
        let der: Data
        if PEMCodec.looksLikePEM(data) {
            let blocks = PEMCodec.blocks(in: data).filter { $0.label.contains("PKCS7") || $0.label == "CMS" }
            guard let first = blocks.first else {
                throw CertificateConverterError.malformed("This file is not a PKCS#7 bundle.")
            }
            der = first.der
        } else {
            der = data
        }
        do {
            let ders = try PKCS7Reader.certificateDERs(from: der)
            return try ders.map { try validatedCertificate($0) }
        } catch let error as CertificateLoadError {
            switch error {
            case .pkcs7NotACertificateBundle:
                throw CertificateConverterError.pkcs7NotACertificateBundle
            default:
                throw CertificateConverterError.malformed("This PKCS#7 file is corrupt or is not a PKCS#7 bundle.")
            }
        } catch let error as CertificateConverterError {
            throw error
        } catch {
            throw CertificateConverterError.malformed("This PKCS#7 file is corrupt or is not a PKCS#7 bundle.")
        }
    }

    /// RFC 2315 / RFC 5652 certs-only SignedData:
    /// ContentInfo { signedData, [0] SignedData { version 1, empty digestAlgorithms,
    /// data content, [0] IMPLICIT certificates, empty signerInfos } }.
    static func encode(certificates: [Data]) throws -> Data {
        guard !certificates.isEmpty else {
            throw CertificateConverterError.notACertificate
        }
        let certs = try certificates.map { try validatedCertificate($0) }
        let implicitCertificates = DERCoding.implicitConstructed(0, certs.map { [UInt8]($0) }.flatMap { $0 })
        let signedDataBody = DERCoding.sequence([
            DERCoding.integer(1),
            DERCoding.set([]),
            DERCoding.sequence([DERCoding.objectIdentifier(pkcs7Data)]),
            implicitCertificates,
            DERCoding.set([]),
        ])
        let contentInfo = DERCoding.sequence([
            DERCoding.objectIdentifier(signedData),
            DERCoding.explicit(0, signedDataBody),
        ])
        return Data(contentInfo)
    }

    static func encodePEM(certificates: [Data]) throws -> String {
        PEMCodec.pkcs7(try encode(certificates: certificates))
    }

    private static func validatedCertificate(_ der: Data) throws -> Data {
        if (try? Certificate(derEncoded: [UInt8](der))) != nil {
            return der
        }
        if CertificateDERInspector.looksLikeCertificate(der) {
            return der
        }
        throw CertificateConverterError.notACertificate
    }
}
