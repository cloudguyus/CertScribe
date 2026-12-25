import Foundation
import SwiftASN1
import X509

/// Builds and reads PKCS#12 identity bundles with PBES2 AES-CBC.
/// Inspector import stays in `PKCS12Reader`; this codec is pure Swift.
enum PKCS12Codec {
    struct UnlockedBundle: Sendable {
        var certificateDERs: [Data]
        var privateKeyPKCS8: Data?
    }

    private static let pkcs7Data: [UInt] = [1, 2, 840, 113549, 1, 7, 1]
    private static let pkcs7EncryptedData: [UInt] = [1, 2, 840, 113549, 1, 7, 6]
    private static let pkcs8ShroudedKeyBag: [UInt] = [1, 2, 840, 113549, 1, 12, 10, 1, 2]
    private static let certBag: [UInt] = [1, 2, 840, 113549, 1, 12, 10, 1, 3]
    private static let keyBag: [UInt] = [1, 2, 840, 113549, 1, 12, 10, 1, 1]
    private static let x509Certificate: [UInt] = [1, 2, 840, 113549, 1, 9, 22, 1]
    private static let friendlyName: [UInt] = [1, 2, 840, 113549, 1, 9, 20]
    private static let localKeyID: [UInt] = [1, 2, 840, 113549, 1, 9, 21]
    private static let pbes2: [UInt] = [1, 2, 840, 113549, 1, 5, 13]
    private static let pbkdf2: [UInt] = [1, 2, 840, 113549, 1, 5, 12]
    private static let hmacWithSHA1: [UInt] = [1, 2, 840, 113549, 2, 7]
    private static let hmacWithSHA256: [UInt] = [1, 2, 840, 113549, 2, 9]
    private static let hmacWithSHA384: [UInt] = [1, 2, 840, 113549, 2, 10]
    private static let hmacWithSHA512: [UInt] = [1, 2, 840, 113549, 2, 11]
    private static let aes128CBC: [UInt] = [2, 16, 840, 1, 101, 3, 4, 1, 2]
    private static let aes192CBC: [UInt] = [2, 16, 840, 1, 101, 3, 4, 1, 22]
    private static let aes256CBC: [UInt] = [2, 16, 840, 1, 101, 3, 4, 1, 42]
    private static let sha1: [UInt] = [1, 3, 14, 3, 2, 26]
    private static let sha256: [UInt] = [2, 16, 840, 1, 101, 3, 4, 2, 1]
    private static let sha384: [UInt] = [2, 16, 840, 1, 101, 3, 4, 2, 2]
    private static let sha512: [UInt] = [2, 16, 840, 1, 101, 3, 4, 2, 3]
    private static let pbeSHA1TripleDES3: [UInt] = [1, 2, 840, 113549, 1, 12, 1, 3]
    private static let pbeSHA1TripleDES2: [UInt] = [1, 2, 840, 113549, 1, 12, 1, 4]
    private static let pbeSHA1RC2128: [UInt] = [1, 2, 840, 113549, 1, 12, 1, 5]
    private static let pbeSHA1RC240: [UInt] = [1, 2, 840, 113549, 1, 12, 1, 6]
    private static let maxIterations = 5_000_000

    static func looksLikeBundle(_ data: Data) -> Bool {
        let der = pkcs12DER(from: data) ?? data
        guard let root = try? DER.parse([UInt8](der)),
              root.identifier == .sequence
        else { return false }
        let parts = DERCoding.children(of: root)
        guard let version = parts.first, DERCoding.integerValue(version) == 3, parts.count >= 2 else {
            return false
        }
        return true
    }

    static func pkcs12DER(from data: Data) -> Data? {
        if PEMCodec.looksLikePEM(data) {
            let blocks = PEMCodec.blocks(in: data)
            if let block = blocks.first(where: { $0.label.contains("PKCS12") || $0.label == "PFX" }) {
                return block.der
            }
            return nil
        }
        return looksLikeRawPFX(data) ? data : nil
    }

    static func build(
        certificates: [Data],
        privateKeyPKCS8: Data,
        passphrase: String,
        friendlyName: String?,
        options: PKCS12BuildOptions = .default
    ) throws -> Data {
        guard !certificates.isEmpty else { throw CertificateConverterError.notACertificate }
        guard !passphrase.isEmpty else { throw CertificateConverterError.passphraseRequired }
        guard (1...maxIterations).contains(options.encryptionIterations),
              (1...maxIterations).contains(options.macIterations)
        else {
            throw CertificateConverterError.malformed("PKCS#12 iteration counts are invalid.")
        }

        let leaf = certificates[0]
        let localID = PKCS12Crypto.sha1([UInt8](leaf))
        let name = friendlyName?.trimmingCharacters(in: .whitespacesAndNewlines)
        let keyAttributes = bagAttributes(localKeyID: localID, friendlyName: name)
        let leafAttributes = bagAttributes(localKeyID: localID, friendlyName: name)

        var certBags: [[UInt8]] = [
            certSafeBag(certificate: leaf, attributes: leafAttributes),
        ]
        for certificate in certificates.dropFirst() {
            certBags.append(certSafeBag(certificate: certificate, attributes: nil))
        }
        let certSafeContents = DERCoding.sequence(certBags)
        let encryptedCerts = try encryptPBES2(
            plaintext: certSafeContents,
            passphrase: passphrase,
            iterations: options.encryptionIterations
        )
        let encryptedCertInfo = encryptedDataContentInfo(
            ciphertext: encryptedCerts.ciphertext,
            algorithm: encryptedCerts.algorithm
        )

        let shrouded = try encryptPBES2(
            plaintext: [UInt8](privateKeyPKCS8),
            passphrase: passphrase,
            iterations: options.encryptionIterations
        )
        let shroudedKey = DERCoding.sequence([
            shrouded.algorithm,
            DERCoding.octetString(shrouded.ciphertext),
        ])
        let keySafeBag = DERCoding.sequence([
            DERCoding.objectIdentifier(pkcs8ShroudedKeyBag),
            DERCoding.explicit(0, shroudedKey),
            keyAttributes,
        ])
        let keySafeContents = DERCoding.sequence([keySafeBag])
        let keyContentInfo = dataContentInfo(keySafeContents)

        let authenticatedSafe = DERCoding.sequence([encryptedCertInfo, keyContentInfo])
        let authSafe = dataContentInfo(authenticatedSafe)
        let mac = try makeMAC(
            authenticatedSafe: authenticatedSafe,
            passphrase: passphrase,
            iterations: options.macIterations
        )
        return Data(
            DERCoding.sequence([
                DERCoding.integer(3),
                authSafe,
                mac,
            ])
        )
    }

    static func unlock(_ data: Data, password: String) throws -> UnlockedBundle {
        guard let der = pkcs12DER(from: data) ?? (looksLikeRawPFX(data) ? data : nil) else {
            throw CertificateConverterError.malformed("This PKCS#12 file is corrupt or is not a PKCS#12 bundle.")
        }
        let parsed = try parsePFX(der)
        let macMatched = try verifyMAC(parsed, password: password)

        var certificates: [Data] = []
        var encryptedKeys: [Data] = []

        for content in parsed.contents {
            let safeBytes: [UInt8]
            switch content {
            case .data(let bytes):
                safeBytes = bytes
            case .encrypted(let algorithm, let ciphertext):
                safeBytes = try decrypt(
                    algorithm: algorithm,
                    ciphertext: ciphertext,
                    password: password,
                    macMatched: macMatched
                )
            }
            let bags = try parseSafeContents(safeBytes)
            for bag in bags {
                switch bag {
                case .certificate(let der, _):
                    if !certificates.contains(der) {
                        certificates.append(der)
                    }
                case .privateKey(let encoded, _):
                    encryptedKeys.append(encoded)
                }
            }
        }

        guard !certificates.isEmpty else {
            throw CertificateConverterError.malformed("This PKCS#12 file does not contain a certificate.")
        }

        var privateKey: Data?
        if let encoded = encryptedKeys.first {
            privateKey = try decryptPrivateKey(encoded, password: password, macMatched: macMatched)
        }

        let ordered = orderCertificates(certificates, privateKey: privateKey)
        return UnlockedBundle(certificateDERs: ordered, privateKeyPKCS8: privateKey)
    }

    // MARK: - Build helpers

    private struct EncryptedPayload {
        var algorithm: [UInt8]
        var ciphertext: [UInt8]
    }

    private static func encryptPBES2(plaintext: [UInt8], passphrase: String, iterations: Int) throws -> EncryptedPayload {
        var password = PKCS12Crypto.utf8Password(passphrase)
        let salt = PKCS12Crypto.randomBytes(16)
        let iv = PKCS12Crypto.randomBytes(16)
        defer {
            ByteWipe.wipe(&password)
        }
        var key = try PKCS12Crypto.pbkdf2(
            password: password,
            salt: salt,
            iterations: iterations,
            length: 32,
            hash: .sha256
        )
        defer { ByteWipe.wipe(&key) }
        let ciphertext = try PKCS12Crypto.aesCBCEncrypt(plaintext: plaintext, key: key, iv: iv)
        return EncryptedPayload(
            algorithm: pbes2Algorithm(salt: salt, iterations: iterations, iv: iv),
            ciphertext: ciphertext
        )
    }

    private static func pbes2Algorithm(salt: [UInt8], iterations: Int, iv: [UInt8]) -> [UInt8] {
        let pbkdf2Params = DERCoding.sequence([
            DERCoding.octetString(salt),
            DERCoding.integer(iterations),
            DERCoding.integer(32),
            DERCoding.algorithmIdentifier(hmacWithSHA256),
        ])
        let kdf = DERCoding.sequence([
            DERCoding.objectIdentifier(pbkdf2),
            pbkdf2Params,
        ])
        let encryption = DERCoding.sequence([
            DERCoding.objectIdentifier(aes256CBC),
            DERCoding.octetString(iv),
        ])
        return DERCoding.sequence([
            DERCoding.objectIdentifier(pbes2),
            DERCoding.sequence([kdf, encryption]),
        ])
    }

    private static func dataContentInfo(_ payload: [UInt8]) -> [UInt8] {
        DERCoding.sequence([
            DERCoding.objectIdentifier(pkcs7Data),
            DERCoding.explicit(0, DERCoding.octetString(payload)),
        ])
    }

    private static func encryptedDataContentInfo(ciphertext: [UInt8], algorithm: [UInt8]) -> [UInt8] {
        let encryptedContentInfo = DERCoding.sequence([
            DERCoding.objectIdentifier(pkcs7Data),
            algorithm,
            DERCoding.implicitPrimitive(0, ciphertext),
        ])
        let encryptedData = DERCoding.sequence([
            DERCoding.integer(0),
            encryptedContentInfo,
        ])
        return DERCoding.sequence([
            DERCoding.objectIdentifier(pkcs7EncryptedData),
            DERCoding.explicit(0, encryptedData),
        ])
    }

    private static func certSafeBag(certificate: Data, attributes: [UInt8]?) -> [UInt8] {
        let certBagValue = DERCoding.sequence([
            DERCoding.objectIdentifier(x509Certificate),
            DERCoding.explicit(0, DERCoding.octetString([UInt8](certificate))),
        ])
        var parts = [
            DERCoding.objectIdentifier(certBag),
            DERCoding.explicit(0, certBagValue),
        ]
        if let attributes {
            parts.append(attributes)
        }
        return DERCoding.sequence(parts)
    }

    private static func bagAttributes(localKeyID: [UInt8], friendlyName name: String?) -> [UInt8] {
        var attributes: [[UInt8]] = [
            DERCoding.sequence([
                DERCoding.objectIdentifier(localKeyIDOID()),
                DERCoding.set([DERCoding.octetString(localKeyID)]),
            ]),
        ]
        if let name, !name.isEmpty {
            attributes.append(
                DERCoding.sequence([
                    DERCoding.objectIdentifier(friendlyName),
                    DERCoding.set([DERCoding.bmpString(name)]),
                ])
            )
        }
        return DERCoding.set(attributes, sorted: true)
    }

    private static func localKeyIDOID() -> [UInt] { localKeyID }

    private static func makeMAC(authenticatedSafe: [UInt8], passphrase: String, iterations: Int) throws -> [UInt8] {
        var password = PKCS12Crypto.bmpPassword(passphrase)
        let salt = PKCS12Crypto.randomBytes(8)
        defer { ByteWipe.wipe(&password) }
        var key = PKCS12Crypto.pkcs12KDF(
            password: password,
            salt: salt,
            iterations: iterations,
            length: 32,
            id: 3,
            hash: .sha256
        )
        defer { ByteWipe.wipe(&key) }
        let digest = PKCS12Crypto.hmacSHA256(key: key, data: authenticatedSafe)
        let digestInfo = DERCoding.sequence([
            DERCoding.algorithmIdentifier(sha256),
            DERCoding.octetString(digest),
        ])
        return DERCoding.sequence([
            digestInfo,
            DERCoding.octetString(salt),
            DERCoding.integer(iterations),
        ])
    }

    // MARK: - Parse

    private enum Content {
        case data([UInt8])
        case encrypted(algorithm: ASN1Node, ciphertext: [UInt8])
    }

    private struct ParsedPFX {
        var contents: [Content]
        var macInput: [UInt8]
        var mac: MACData?
    }

    private struct MACData {
        var hash: PKCS12Crypto.Hash
        var digest: [UInt8]
        var salt: [UInt8]
        var iterations: Int
    }

    private enum SafeBag {
        case certificate(Data, localKeyID: [UInt8]?)
        case privateKey(Data, localKeyID: [UInt8]?)
    }

    private static func parsePFX(_ data: Data) throws -> ParsedPFX {
        let root: ASN1Node
        do {
            root = try DER.parse([UInt8](data))
        } catch {
            throw CertificateConverterError.malformed("This PKCS#12 file is corrupt or is not a PKCS#12 bundle.")
        }
        let parts = DERCoding.children(of: root)
        guard parts.count >= 2, DERCoding.integerValue(parts[0]) == 3 else {
            throw CertificateConverterError.malformed("This PKCS#12 file is corrupt or is not a PKCS#12 bundle.")
        }
        guard let authSafe = contentInfoPayload(parts[1]) else {
            throw CertificateConverterError.malformed("This PKCS#12 file is corrupt or is not a PKCS#12 bundle.")
        }
        let authenticatedSafe: ASN1Node
        do {
            authenticatedSafe = try DER.parse(authSafe.bytes)
        } catch {
            throw CertificateConverterError.malformed("This PKCS#12 file is corrupt or is not a PKCS#12 bundle.")
        }
        var contents: [Content] = []
        for item in DERCoding.children(of: authenticatedSafe) {
            contents.append(try parseContentInfo(item))
        }
        let mac: MACData?
        if parts.count >= 3 {
            guard let parsedMAC = parseMAC(parts[2]) else {
                throw CertificateConverterError.malformed("This PKCS#12 file is corrupt or is not a PKCS#12 bundle.")
            }
            mac = parsedMAC
        } else {
            mac = nil
        }
        return ParsedPFX(contents: contents, macInput: authSafe.bytes, mac: mac)
    }

    private static func parseContentInfo(_ node: ASN1Node) throws -> Content {
        let parts = DERCoding.children(of: node)
        guard parts.count >= 2, let oid = DERCoding.objectIdentifier(parts[0]) else {
            throw CertificateConverterError.malformed("This PKCS#12 file is corrupt or is not a PKCS#12 bundle.")
        }
        if oid == oidValue(pkcs7Data) {
            guard let payload = contentInfoPayload(node) else {
                throw CertificateConverterError.malformed("This PKCS#12 file is corrupt or is not a PKCS#12 bundle.")
            }
            return .data(payload.bytes)
        }
        if oid == oidValue(pkcs7EncryptedData) {
            guard let body = DERCoding.explicitChild(parts[1]) else {
                throw CertificateConverterError.malformed("This PKCS#12 file is corrupt or is not a PKCS#12 bundle.")
            }
            let encryptedParts = DERCoding.children(of: body)
            guard encryptedParts.count >= 2 else {
                throw CertificateConverterError.malformed("This PKCS#12 file is corrupt or is not a PKCS#12 bundle.")
            }
            let info = DERCoding.children(of: encryptedParts[1])
            guard info.count >= 3, let ciphertext = DERCoding.octetBytes(info[2]) else {
                throw CertificateConverterError.malformed("This PKCS#12 file is corrupt or is not a PKCS#12 bundle.")
            }
            return .encrypted(algorithm: info[1], ciphertext: ciphertext)
        }
        throw CertificateConverterError.malformed("This PKCS#12 file uses an unsupported content type.")
    }

    private static func contentInfoPayload(_ node: ASN1Node) -> (bytes: [UInt8], oid: ASN1ObjectIdentifier)? {
        let parts = DERCoding.children(of: node)
        guard parts.count >= 2, let oid = DERCoding.objectIdentifier(parts[0]) else { return nil }
        guard let explicit = DERCoding.explicitChild(parts[1]) else { return nil }
        if let bytes = DERCoding.octetBytes(explicit) {
            return (bytes, oid)
        }
        return (DERCoding.encodedBytes(explicit), oid)
    }

    private static func parseMAC(_ node: ASN1Node) -> MACData? {
        let parts = DERCoding.children(of: node)
        guard parts.count >= 2 else { return nil }
        let digestParts = DERCoding.children(of: parts[0])
        guard digestParts.count >= 2,
              let algorithm = DERCoding.objectIdentifier(DERCoding.children(of: digestParts[0]).first ?? digestParts[0]),
              let digest = DERCoding.octetBytes(digestParts[1]),
              let salt = DERCoding.octetBytes(parts[1])
        else { return nil }
        let iterations = parts.count >= 3 ? (DERCoding.integerValue(parts[2]) ?? 1) : 1
        guard let hash = macHash(algorithm) else { return nil }
        return MACData(hash: hash, digest: digest, salt: salt, iterations: iterations)
    }

    @discardableResult
    private static func verifyMAC(_ parsed: ParsedPFX, password: String) throws -> Bool {
        guard let mac = parsed.mac else { return false }
        guard (1...maxIterations).contains(mac.iterations) else {
            throw CertificateConverterError.malformed("This PKCS#12 file is corrupt or is not a PKCS#12 bundle.")
        }
        var encodings = [PKCS12Crypto.bmpPassword(password)]
        if password.isEmpty {
            encodings.append([])
        }
        defer {
            for index in encodings.indices {
                ByteWipe.wipe(&encodings[index])
            }
        }
        for encoding in encodings {
            var key = PKCS12Crypto.pkcs12KDF(
                password: encoding,
                salt: mac.salt,
                iterations: mac.iterations,
                length: mac.hash.length,
                id: 3,
                hash: mac.hash
            )
            defer { ByteWipe.wipe(&key) }
            let computed = PKCS12Crypto.hmac(mac.hash, key: key, data: parsed.macInput)
            if PKCS12Crypto.constantTimeEqual(computed, mac.digest) {
                return true
            }
        }
        throw CertificateConverterError.pkcs12WrongPassword
    }

    private static func decrypt(
        algorithm: ASN1Node,
        ciphertext: [UInt8],
        password: String,
        macMatched: Bool
    ) throws -> [UInt8] {
        let parts = DERCoding.children(of: algorithm)
        guard let oid = parts.first.flatMap(DERCoding.objectIdentifier) else {
            throw CertificateConverterError.malformed("This PKCS#12 file is corrupt or is not a PKCS#12 bundle.")
        }
        if oid == oidValue(pbes2) {
            return try decryptPBES2(algorithm: algorithm, ciphertext: ciphertext, password: password, macMatched: macMatched)
        }
        if oid == oidValue(pbeSHA1TripleDES3) || oid == oidValue(pbeSHA1TripleDES2) {
            throw CertificateConverterError.pkcs12LegacyEncryption
        }
        if oid == oidValue(pbeSHA1RC2128) || oid == oidValue(pbeSHA1RC240) {
            throw CertificateConverterError.pkcs12LegacyEncryption
        }
        throw CertificateConverterError.pkcs12LegacyEncryption
    }

    private static func decryptPBES2(
        algorithm: ASN1Node,
        ciphertext: [UInt8],
        password: String,
        macMatched: Bool
    ) throws -> [UInt8] {
        let parts = DERCoding.children(of: algorithm)
        guard parts.count >= 2 else {
            throw CertificateConverterError.malformed("This PKCS#12 file is corrupt or is not a PKCS#12 bundle.")
        }
        let params = DERCoding.children(of: parts[1])
        guard params.count >= 2 else {
            throw CertificateConverterError.malformed("This PKCS#12 file is corrupt or is not a PKCS#12 bundle.")
        }
        let kdf = DERCoding.children(of: params[0])
        let encryption = DERCoding.children(of: params[1])
        guard kdf.count >= 2,
              DERCoding.objectIdentifier(kdf[0]) == oidValue(pbkdf2),
              let cipherOID = encryption.first.flatMap(DERCoding.objectIdentifier),
              encryption.count >= 2,
              let iv = DERCoding.octetBytes(encryption[1])
        else {
            throw CertificateConverterError.malformed("This PKCS#12 file is corrupt or is not a PKCS#12 bundle.")
        }
        let kdfParams = DERCoding.children(of: kdf[1])
        guard kdfParams.count >= 2,
              let salt = DERCoding.octetBytes(kdfParams[0]),
              let iterations = DERCoding.integerValue(kdfParams[1]),
              (1...maxIterations).contains(iterations)
        else {
            throw CertificateConverterError.malformed("This PKCS#12 file is corrupt or is not a PKCS#12 bundle.")
        }
        var keyLength = cipherKeyLength(cipherOID)
        var prf: PKCS12Crypto.Hash = .sha1
        if kdfParams.count >= 3 {
            if kdfParams[2].identifier == .integer, let specified = DERCoding.integerValue(kdfParams[2]) {
                keyLength = specified
                if kdfParams.count >= 4 {
                    prf = pbkdf2PRF(kdfParams[3]) ?? .sha1
                }
            } else {
                prf = pbkdf2PRF(kdfParams[2]) ?? .sha1
            }
        }
        guard keyLength == cipherKeyLength(cipherOID) else {
            throw CertificateConverterError.malformed("This PKCS#12 file uses an unsupported cipher.")
        }

        var candidates = passwordCandidates(password)
        defer {
            for index in candidates.indices {
                ByteWipe.wipe(&candidates[index])
            }
        }
        var lastError: Error = CertificateConverterError.pkcs12WrongPassword
        for candidate in candidates {
            do {
                var key = try PKCS12Crypto.pbkdf2(
                    password: candidate,
                    salt: salt,
                    iterations: iterations,
                    length: keyLength,
                    hash: prf
                )
                defer { ByteWipe.wipe(&key) }
                return try PKCS12Crypto.aesCBCDecrypt(ciphertext: ciphertext, key: key, iv: iv)
            } catch {
                lastError = error
            }
        }
        if macMatched {
            throw CertificateConverterError.malformed("This PKCS#12 file could not be decrypted.")
        }
        throw lastError
    }

    private static func parseSafeContents(_ bytes: [UInt8]) throws -> [SafeBag] {
        let root: ASN1Node
        do {
            root = try DER.parse(bytes)
        } catch {
            throw CertificateConverterError.malformed("This PKCS#12 file is corrupt or is not a PKCS#12 bundle.")
        }
        var bags: [SafeBag] = []
        for bagNode in DERCoding.children(of: root) {
            bags.append(contentsOf: try parseSafeBag(bagNode))
        }
        return bags
    }

    private static func parseSafeBag(_ node: ASN1Node) throws -> [SafeBag] {
        let parts = DERCoding.children(of: node)
        guard parts.count >= 2, let oid = DERCoding.objectIdentifier(parts[0]),
              let value = DERCoding.explicitChild(parts[1])
        else {
            throw CertificateConverterError.malformed("This PKCS#12 file is corrupt or is not a PKCS#12 bundle.")
        }
        let attributes = parts.count >= 3 ? parseAttributes(parts[2]) : (localKeyID: nil as [UInt8]?, friendlyName: nil as String?)
        if oid == oidValue(certBag) {
            let certParts = DERCoding.children(of: value)
            guard certParts.count >= 2,
                  DERCoding.objectIdentifier(certParts[0]) == oidValue(x509Certificate),
                  let explicit = DERCoding.explicitChild(certParts[1]),
                  let der = DERCoding.octetBytes(explicit)
            else {
                throw CertificateConverterError.malformed("This PKCS#12 file contains an unreadable certificate.")
            }
            guard CertificateDERInspector.looksLikeCertificate(Data(der)) else {
                throw CertificateConverterError.malformed("This PKCS#12 file contains an unreadable certificate.")
            }
            return [.certificate(Data(der), localKeyID: attributes.localKeyID)]
        }
        if oid == oidValue(pkcs8ShroudedKeyBag) {
            return [.privateKey(Data(DERCoding.encodedBytes(value)), localKeyID: attributes.localKeyID)]
        }
        if oid == oidValue(keyBag) {
            return [.privateKey(Data(DERCoding.encodedBytes(value)), localKeyID: attributes.localKeyID)]
        }
        return []
    }

    private static func parseAttributes(_ node: ASN1Node) -> (localKeyID: [UInt8]?, friendlyName: String?) {
        var keyID: [UInt8]?
        var name: String?
        for attribute in DERCoding.children(of: node) {
            let parts = DERCoding.children(of: attribute)
            guard parts.count >= 2, let oid = DERCoding.objectIdentifier(parts[0]) else { continue }
            let values = DERCoding.children(of: parts[1])
            if oid == oidValue(localKeyID), let first = values.first {
                keyID = DERCoding.octetBytes(first)
            }
            if oid == oidValue(friendlyName), let first = values.first {
                name = DERCoding.bmpStringValue(first)
            }
        }
        return (keyID, name)
    }

    private static func orderCertificates(_ certificates: [Data], privateKey: Data?) -> [Data] {
        var ordered = (try? CertificateChainOrder.order(certificates).map(\.der)) ?? certificates
        guard let privateKey,
              let key = try? Certificate.PrivateKey(derBytes: [UInt8](privateKey))
        else { return ordered }
        if let index = ordered.firstIndex(where: { der in
            (try? Certificate(derEncoded: [UInt8](der)))?.publicKey == key.publicKey
        }), index != 0 {
            let leaf = ordered.remove(at: index)
            ordered.insert(leaf, at: 0)
        }
        return ordered
    }

    private static func passwordCandidates(_ password: String) -> [[UInt8]] {
        var values = [PKCS12Crypto.utf8Password(password), PKCS12Crypto.bmpPassword(password)]
        if password.isEmpty {
            values.append([])
        }
        return values
    }

    private static func cipherKeyLength(_ oid: ASN1ObjectIdentifier) -> Int {
        if oid == oidValue(aes128CBC) { return 16 }
        if oid == oidValue(aes192CBC) { return 24 }
        if oid == oidValue(aes256CBC) { return 32 }
        return 0
    }

    private static func pbkdf2PRF(_ node: ASN1Node) -> PKCS12Crypto.Hash? {
        let oid = DERCoding.objectIdentifier(node) ?? DERCoding.children(of: node).first.flatMap(DERCoding.objectIdentifier)
        guard let oid else { return nil }
        if oid == oidValue(hmacWithSHA1) { return .sha1 }
        if oid == oidValue(hmacWithSHA256) { return .sha256 }
        if oid == oidValue(hmacWithSHA384) { return .sha384 }
        if oid == oidValue(hmacWithSHA512) { return .sha512 }
        return nil
    }

    private static func macHash(_ oid: ASN1ObjectIdentifier) -> PKCS12Crypto.Hash? {
        if oid == oidValue(sha1) { return .sha1 }
        if oid == oidValue(sha256) { return .sha256 }
        if oid == oidValue(sha384) { return .sha384 }
        if oid == oidValue(sha512) { return .sha512 }
        return nil
    }

    private static func oidValue(_ nodes: [UInt]) -> ASN1ObjectIdentifier {
        try! ASN1ObjectIdentifier(elements: nodes)
    }

    private static func looksLikeRawPFX(_ data: Data) -> Bool {
        guard let root = try? DER.parse([UInt8](data)), root.identifier == .sequence else { return false }
        let parts = DERCoding.children(of: root)
        return parts.count >= 2 && DERCoding.integerValue(parts[0]) == 3
    }
}

extension PKCS12Codec {
    /// Decrypts shrouded keys after SafeContents has been recovered.
    static func decryptPrivateKey(_ encoded: Data, password: String, macMatched: Bool) throws -> Data {
        let node = try DER.parse([UInt8](encoded))
        // Unencrypted PKCS#8 PrivateKeyInfo is a SEQUENCE of version, algorithm, key.
        let parts = DERCoding.children(of: node)
        if parts.count >= 3, parts[0].identifier == .integer, parts[2].identifier == .octetString {
            try validatePKCS8(encoded)
            return encoded
        }
        guard parts.count >= 2, let ciphertext = DERCoding.octetBytes(parts[1]) else {
            throw CertificateConverterError.privateKeyUnreadable
        }
        let pkcs8 = try decrypt(algorithm: parts[0], ciphertext: ciphertext, password: password, macMatched: macMatched)
        try validatePKCS8(Data(pkcs8))
        return Data(pkcs8)
    }

    private static func validatePKCS8(_ der: Data) throws {
        if (try? Certificate.PrivateKey(derBytes: [UInt8](der))) != nil {
            return
        }
        if CertificateDERInspector.pkcs8AlgorithmOID(in: der) != nil {
            return
        }
        throw CertificateConverterError.privateKeyUnreadable
    }
}
