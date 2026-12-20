import Foundation
import _CryptoExtras

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// PBKDF2, AES-CBC, and the PKCS#12 KDF. Pure Swift, including on Linux.
enum PKCS12Crypto {
    enum Hash: Sendable {
        case sha1
        case sha256
        case sha384
        case sha512

        var length: Int {
            switch self {
            case .sha1: return 20
            case .sha256: return 32
            case .sha384: return 48
            case .sha512: return 64
            }
        }

        /// RFC 7292 Appendix B.2 block size `v`. SHA-384 and SHA-512 use 128.
        var blockSize: Int {
            switch self {
            case .sha1, .sha256: return 64
            case .sha384, .sha512: return 128
            }
        }
    }

    static func randomBytes(_ count: Int) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: count)
        for index in bytes.indices {
            bytes[index] = UInt8.random(in: .min ... .max)
        }
        return bytes
    }

    static func pbkdf2(
        password: [UInt8],
        salt: [UInt8],
        iterations: Int,
        length: Int,
        hash: Hash
    ) throws -> [UInt8] {
        guard iterations > 0, length > 0 else {
            throw CertificateConverterError.malformed("PBKDF2 parameters are invalid.")
        }
        let key = SymmetricKey(data: Data(password))
        var output: [UInt8] = []
        output.reserveCapacity(length)
        var blockIndex: UInt32 = 1
        while output.count < length {
            var block = salt
            block.append(UInt8(blockIndex >> 24))
            block.append(UInt8((blockIndex >> 16) & 0xFF))
            block.append(UInt8((blockIndex >> 8) & 0xFF))
            block.append(UInt8(blockIndex & 0xFF))
            var u = hmac(hash, key: key, data: block)
            var t = u
            if iterations > 1 {
                for _ in 1..<iterations {
                    u = hmac(hash, key: key, data: u)
                    for index in t.indices {
                        t[index] ^= u[index]
                    }
                }
            }
            output.append(contentsOf: t)
            ByteWipe.wipe(&u)
            ByteWipe.wipe(&t)
            blockIndex += 1
        }
        if output.count > length {
            output.removeLast(output.count - length)
        }
        return output
    }

    static func aesCBCEncrypt(plaintext: [UInt8], key: [UInt8], iv: [UInt8]) throws -> [UInt8] {
        do {
            let encrypted = try AES._CBC.encrypt(
                Data(plaintext),
                using: SymmetricKey(data: Data(key)),
                iv: AES._CBC.IV(ivBytes: Data(iv))
            )
            return Array(encrypted)
        } catch {
            throw CertificateConverterError.encryptionFailed
        }
    }

    static func aesCBCDecrypt(ciphertext: [UInt8], key: [UInt8], iv: [UInt8]) throws -> [UInt8] {
        do {
            let decrypted = try AES._CBC.decrypt(
                Data(ciphertext),
                using: SymmetricKey(data: Data(key)),
                iv: AES._CBC.IV(ivBytes: Data(iv))
            )
            return Array(decrypted)
        } catch {
            throw CertificateConverterError.pkcs12WrongPassword
        }
    }

    /// RFC 7292 Appendix B. `id` is 1 for encryption keys, 2 for IVs, and 3 for MAC keys.
    static func pkcs12KDF(
        password: [UInt8],
        salt: [UInt8],
        iterations: Int,
        length: Int,
        id: UInt8,
        hash: Hash
    ) -> [UInt8] {
        let u = hash.length
        let v = hash.blockSize
        let d = [UInt8](repeating: id, count: v)
        let s = expand(salt, block: v)
        var expandedPassword = expand(password, block: v)
        var i = s + expandedPassword
        let blocks = max(1, (length + u - 1) / u)
        var result: [UInt8] = []
        result.reserveCapacity(blocks * u)
        defer {
            ByteWipe.wipe(&expandedPassword)
            ByteWipe.wipe(&i)
        }

        for _ in 0..<blocks {
            var diversified = digest(hash, d + i)
            if iterations > 1 {
                for _ in 1..<iterations {
                    let next = digest(hash, diversified)
                    ByteWipe.wipe(&diversified)
                    diversified = next
                }
            }
            result.append(contentsOf: diversified)

            var b = [UInt8]()
            b.reserveCapacity(v)
            while b.count < v {
                b.append(contentsOf: diversified)
            }
            if b.count > v {
                b.removeLast(b.count - v)
            }
            ByteWipe.wipe(&diversified)
            add(b, to: &i, block: v)
            ByteWipe.wipe(&b)
        }
        if result.count > length {
            result.removeLast(result.count - length)
        }
        return result
    }

    static func hmacSHA256(key: [UInt8], data: [UInt8]) -> [UInt8] {
        hmac(.sha256, key: SymmetricKey(data: Data(key)), data: data)
    }

    static func sha1(_ data: [UInt8]) -> [UInt8] {
        Array(Insecure.SHA1.hash(data: Data(data)))
    }

    static func utf8Password(_ password: String) -> [UInt8] {
        Array(password.utf8)
    }

    /// PKCS#12 BMPString password: UTF-16BE with a trailing NUL.
    static func bmpPassword(_ password: String) -> [UInt8] {
        var bytes: [UInt8] = []
        bytes.reserveCapacity(password.utf16.count * 2 + 2)
        for unit in password.utf16 {
            bytes.append(UInt8(unit >> 8))
            bytes.append(UInt8(truncatingIfNeeded: unit))
        }
        bytes.append(0)
        bytes.append(0)
        return bytes
    }

    static func constantTimeEqual(_ lhs: [UInt8], _ rhs: [UInt8]) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var difference: UInt8 = 0
        for (left, right) in zip(lhs, rhs) {
            difference |= left ^ right
        }
        return difference == 0
    }

    static func hmac(_ hash: Hash, key: [UInt8], data: [UInt8]) -> [UInt8] {
        hmac(hash, key: SymmetricKey(data: Data(key)), data: data)
    }

    private static func hmac(_ hash: Hash, key: SymmetricKey, data: [UInt8]) -> [UInt8] {
        let message = Data(data)
        switch hash {
        case .sha1:
            return Array(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: key))
        case .sha256:
            return Array(HMAC<SHA256>.authenticationCode(for: message, using: key))
        case .sha384:
            return Array(HMAC<SHA384>.authenticationCode(for: message, using: key))
        case .sha512:
            return Array(HMAC<SHA512>.authenticationCode(for: message, using: key))
        }
    }

    private static func digest(_ hash: Hash, _ data: [UInt8]) -> [UInt8] {
        let input = Data(data)
        switch hash {
        case .sha1:
            return Array(Insecure.SHA1.hash(data: input))
        case .sha256:
            return Array(SHA256.hash(data: input))
        case .sha384:
            return Array(SHA384.hash(data: input))
        case .sha512:
            return Array(SHA512.hash(data: input))
        }
    }

    private static func expand(_ bytes: [UInt8], block: Int) -> [UInt8] {
        guard !bytes.isEmpty else { return [] }
        let count = ((bytes.count + block - 1) / block) * block
        var out: [UInt8] = []
        out.reserveCapacity(count)
        while out.count < count {
            out.append(contentsOf: bytes)
        }
        if out.count > count {
            out.removeLast(out.count - count)
        }
        return out
    }

    private static func add(_ block: [UInt8], to value: inout [UInt8], block width: Int) {
        var offset = 0
        while offset < value.count {
            var carry = 1
            var index = width - 1
            while index >= 0 {
                let sum = Int(value[offset + index]) + Int(block[index]) + carry
                value[offset + index] = UInt8(sum & 0xFF)
                carry = sum >> 8
                index -= 1
            }
            offset += width
        }
    }
}
