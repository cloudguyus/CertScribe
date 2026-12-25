import Foundation
import SwiftASN1
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Minimal DER helpers for PKCS#7 and PKCS#12. Conversion stays in-process and
/// does not depend on AppKit, UIKit, or Security.
enum DERCoding {
    static let sequence: UInt8 = 0x30
    static let set: UInt8 = 0x31
    static let integer: UInt8 = 0x02
    static let octetString: UInt8 = 0x04
    static let null: UInt8 = 0x05
    static let oid: UInt8 = 0x06
    static let bmpString: UInt8 = 0x1E
    static let explicit0: UInt8 = 0xA0
    static let implicit0: UInt8 = 0xA0
    static let implicitPrimitive0: UInt8 = 0x80

    static func tlv(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
        var out: [UInt8] = [tag]
        out.append(contentsOf: lengthBytes(content.count))
        out.append(contentsOf: content)
        return out
    }

    static func sequence(_ parts: [[UInt8]]) -> [UInt8] {
        tlv(sequence, parts.flatMap { $0 })
    }

    static func set(_ parts: [[UInt8]], sorted: Bool = false) -> [UInt8] {
        let values = sorted ? parts.sorted { lexicographicallyPrecedes($0, $1) } : parts
        return tlv(set, values.flatMap { $0 })
    }

    static func integer(_ value: Int) -> [UInt8] {
        precondition(value >= 0)
        if value == 0 { return tlv(integer, [0]) }
        var remaining = value
        var bytes: [UInt8] = []
        while remaining > 0 {
            bytes.insert(UInt8(remaining & 0xFF), at: 0)
            remaining >>= 8
        }
        if let first = bytes.first, first & 0x80 != 0 {
            bytes.insert(0, at: 0)
        }
        return tlv(integer, bytes)
    }

    static func octetString(_ bytes: [UInt8]) -> [UInt8] {
        tlv(octetString, bytes)
    }

    static func nullValue() -> [UInt8] {
        [null, 0x00]
    }

    static func objectIdentifier(_ nodes: [UInt]) -> [UInt8] {
        precondition(nodes.count >= 2)
        var body: [UInt8] = [UInt8(nodes[0] * 40 + nodes[1])]
        for node in nodes.dropFirst(2) {
            body.append(contentsOf: base128(node))
        }
        return tlv(oid, body)
    }

    static func bmpString(_ string: String) -> [UInt8] {
        var content: [UInt8] = []
        content.reserveCapacity(string.utf16.count * 2)
        for unit in string.utf16 {
            content.append(UInt8(unit >> 8))
            content.append(UInt8(truncatingIfNeeded: unit))
        }
        return tlv(bmpString, content)
    }

    static func explicit(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
        tlv(0xA0 | tag, content)
    }

    static func implicitConstructed(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
        tlv(0xA0 | tag, content)
    }

    static func implicitPrimitive(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
        tlv(0x80 | tag, content)
    }

    static func algorithmIdentifier(_ oidNodes: [UInt], parameters: [UInt8]? = nullValue()) -> [UInt8] {
        var parts = [objectIdentifier(oidNodes)]
        if let parameters {
            parts.append(parameters)
        }
        return sequence(parts)
    }

    static func parse(_ data: Data) throws -> ASN1Node {
        try DER.parse([UInt8](data))
    }

    static func parse(_ bytes: [UInt8]) throws -> ASN1Node {
        try DER.parse(bytes)
    }

    static func children(of node: ASN1Node) -> [ASN1Node] {
        guard case .constructed(let nodes) = node.content else { return [] }
        return Array(nodes)
    }

    static func encodedBytes(_ node: ASN1Node) -> [UInt8] {
        Array(node.encodedBytes)
    }

    static func octetBytes(_ node: ASN1Node) -> [UInt8]? {
        if node.identifier == .octetString {
            return octetStringBytes(node)
        }
        if node.identifier.tagClass == .contextSpecific, node.identifier.tagNumber == 0 {
            if case .primitive(let bytes) = node.content {
                return Array(bytes)
            }
            if let inner = children(of: node).first {
                return octetBytes(inner)
            }
        }
        return nil
    }

    static func octetStringBytes(_ node: ASN1Node) -> [UInt8]? {
        if case .primitive(let bytes) = node.content, node.identifier == .octetString {
            return Array(bytes)
        }
        // Constructed OCTET STRING: concatenate primitive fragments.
        guard node.identifier == .octetString, case .constructed(let nodes) = node.content else {
            return nil
        }
        var bytes: [UInt8] = []
        for child in nodes {
            guard let part = octetStringBytes(child) else { return nil }
            bytes.append(contentsOf: part)
        }
        return bytes
    }

    static func integerValue(_ node: ASN1Node) -> Int? {
        guard node.identifier == .integer, case .primitive(let bytes) = node.content else { return nil }
        guard !bytes.isEmpty, bytes.count <= 8, let first = bytes.first, first & 0x80 == 0 else { return nil }
        var value = 0
        for byte in bytes {
            value = (value << 8) | Int(byte)
        }
        return value
    }

    static func objectIdentifier(_ node: ASN1Node) -> ASN1ObjectIdentifier? {
        try? ASN1ObjectIdentifier(derEncoded: node)
    }

    static func bmpStringValue(_ node: ASN1Node) -> String? {
        guard node.identifier == .bmpString, case .primitive(let bytes) = node.content else { return nil }
        let array = Array(bytes)
        guard array.count.isMultiple(of: 2) else { return nil }
        var units: [UInt16] = []
        units.reserveCapacity(array.count / 2)
        var index = 0
        while index < array.count {
            units.append((UInt16(array[index]) << 8) | UInt16(array[index + 1]))
            index += 2
        }
        return String(utf16CodeUnits: units, count: units.count)
    }

    static func isContextSpecific(_ node: ASN1Node, tag: UInt) -> Bool {
        node.identifier.tagClass == .contextSpecific && node.identifier.tagNumber == tag
    }

    static func explicitChild(_ node: ASN1Node) -> ASN1Node? {
        children(of: node).first
    }

    static func serialize(_ node: ASN1Node) throws -> Data {
        Data(encodedBytes(node))
    }

    private static func lengthBytes(_ length: Int) -> [UInt8] {
        if length < 0x80 {
            return [UInt8(length)]
        }
        var remaining = length
        var bytes: [UInt8] = []
        while remaining > 0 {
            bytes.insert(UInt8(remaining & 0xFF), at: 0)
            remaining >>= 8
        }
        return [0x80 | UInt8(bytes.count)] + bytes
    }

    private static func base128(_ value: UInt) -> [UInt8] {
        if value < 0x80 { return [UInt8(value)] }
        var remaining = value
        var bytes: [UInt8] = [UInt8(remaining & 0x7F)]
        remaining >>= 7
        while remaining > 0 {
            bytes.insert(UInt8(remaining & 0x7F) | 0x80, at: 0)
            remaining >>= 7
        }
        return bytes
    }

    private static func lexicographicallyPrecedes(_ lhs: [UInt8], _ rhs: [UInt8]) -> Bool {
        let count = min(lhs.count, rhs.count)
        for index in 0..<count {
            if lhs[index] != rhs[index] {
                return lhs[index] < rhs[index]
            }
        }
        return lhs.count < rhs.count
    }
}

enum ByteWipe {
    static func wipe(_ bytes: inout [UInt8]) {
        guard !bytes.isEmpty else { return }
        for index in bytes.indices {
            bytes[index] = 0
        }
    }

    static func wipe(_ data: inout Data) {
        data.withUnsafeMutableBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            memset(base, 0, buffer.count)
        }
        data.removeAll(keepingCapacity: false)
    }
}
