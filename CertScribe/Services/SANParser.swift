import Foundation

/// Parses comma- and newline-separated SAN text into DNS, IPv4, IPv6, or email entries.
enum SANParser {
    static func parse(_ text: String) throws -> [ClassifiedSAN] {
        let entries = split(text)
        var parsed: [ClassifiedSAN] = []
        var seen = Set<String>()
        for entry in entries {
            let san = try classify(entry)
            if seen.insert(san.id).inserted {
                parsed.append(san)
            }
        }
        return parsed
    }

    /// Live preview for the form. Invalid entries are reported without throwing away valid ones.
    static func preview(_ text: String) -> (names: [ClassifiedSAN], error: String?) {
        do {
            return (try parse(text), nil)
        } catch let error as CSRGeneratorError {
            return ([], error.errorDescription)
        } catch {
            return ([], error.localizedDescription)
        }
    }

    static func split(_ text: String) -> [String] {
        text
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
            .split { $0 == "," || $0 == "\n" }
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    static func classify(_ raw: String) throws -> ClassifiedSAN {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty else {
            throw CSRGeneratorError.invalidSubjectAlternativeName(raw)
        }

        if looksLikeIPv4(value) {
            guard let bytes = parseIPv4(value) else {
                throw CSRGeneratorError.invalidSubjectAlternativeName(value)
            }
            return ClassifiedSAN(kind: .ipv4, value: ipv4Display(bytes), addressBytes: bytes)
        }

        if value.contains(":") {
            guard let bytes = parseIPv6(value) else {
                throw CSRGeneratorError.invalidSubjectAlternativeName(value)
            }
            return ClassifiedSAN(kind: .ipv6, value: value.lowercased(), addressBytes: bytes)
        }

        if value.contains("@") {
            guard isValidEmailAddress(value) else {
                throw CSRGeneratorError.invalidSubjectAlternativeName(value)
            }
            return ClassifiedSAN(kind: .email, value: value.lowercased(), addressBytes: [])
        }

        guard isValidDNSName(value) else {
            throw CSRGeneratorError.invalidSubjectAlternativeName(value)
        }
        return ClassifiedSAN(kind: .dns, value: value.lowercased(), addressBytes: [])
    }

    static func isValidEmailAddress(_ value: String) -> Bool {
        guard !value.contains(where: \.isWhitespace) else { return false }
        let parts = value.split(separator: "@", omittingEmptySubsequences: false)
        guard parts.count == 2 else { return false }
        let local = parts[0]
        let domain = parts[1]
        guard !local.isEmpty, !domain.isEmpty, domain.contains(".") else { return false }
        guard !domain.hasPrefix("."), !domain.hasSuffix("."), !domain.contains("..") else { return false }
        return isValidDNSName(String(domain))
    }

    // MARK: - IPv4

    private static func looksLikeIPv4(_ value: String) -> Bool {
        value.contains(".") && !value.contains(":") && value.allSatisfy { $0.isNumber || $0 == "." }
    }

    static func parseIPv4(_ value: String) -> [UInt8]? {
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(4)
        for part in parts {
            guard !part.isEmpty, part.allSatisfy(\.isNumber) else { return nil }
            if part.count > 1 && part.first == "0" { return nil }
            guard let octet = UInt16(part), octet <= 255 else { return nil }
            bytes.append(UInt8(octet))
        }
        return bytes
    }

    private static func ipv4Display(_ bytes: [UInt8]) -> String {
        bytes.map(String.init).joined(separator: ".")
    }

    // MARK: - IPv6

    static func parseIPv6(_ raw: String) -> [UInt8]? {
        var value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if value.hasPrefix("[") && value.hasSuffix("]") {
            value = String(value.dropFirst().dropLast())
        }
        if value.contains("%") { return nil }
        guard !value.isEmpty else { return nil }

        let halves = value.split(separator: "::", omittingEmptySubsequences: false)
        guard halves.count <= 2 else { return nil }

        func parseSide(_ side: Substring, allowIPv4Tail: Bool) -> [UInt16]? {
            if side.isEmpty { return [] }
            let parts = side.split(separator: ":", omittingEmptySubsequences: false)
            var groups: [UInt16] = []
            for (index, part) in parts.enumerated() {
                if part.isEmpty { return nil }
                if part.contains(".") {
                    guard allowIPv4Tail, index == parts.count - 1, let ipv4 = parseIPv4(String(part)) else {
                        return nil
                    }
                    groups.append(UInt16(ipv4[0]) << 8 | UInt16(ipv4[1]))
                    groups.append(UInt16(ipv4[2]) << 8 | UInt16(ipv4[3]))
                } else {
                    guard part.count <= 4, part.allSatisfy(\.isHexDigit), let group = UInt16(part, radix: 16) else {
                        return nil
                    }
                    groups.append(group)
                }
            }
            return groups
        }

        let compressed = halves.count == 2
        guard let head = parseSide(halves[0], allowIPv4Tail: !compressed) else { return nil }
        let tail: [UInt16]
        if compressed {
            guard let parsedTail = parseSide(halves[1], allowIPv4Tail: true) else { return nil }
            tail = parsedTail
        } else {
            tail = []
        }

        let filled = head.count + tail.count
        if compressed {
            guard filled < 8 else { return nil }
        } else {
            guard filled == 8 else { return nil }
        }

        var groups = head
        if compressed {
            groups.append(contentsOf: Array(repeating: 0, count: 8 - filled))
        }
        groups.append(contentsOf: tail)
        guard groups.count == 8 else { return nil }

        var bytes: [UInt8] = []
        bytes.reserveCapacity(16)
        for group in groups {
            bytes.append(UInt8(group >> 8))
            bytes.append(UInt8(group & 0xFF))
        }
        return bytes
    }

    // MARK: - DNS

    static func isValidDNSName(_ raw: String) -> Bool {
        let name = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, name.count <= 253 else { return false }
        if name.contains(" ") || name.contains(":") || name.contains("/") { return false }

        var labels = name.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard !labels.isEmpty, labels.allSatisfy({ !$0.isEmpty }) else { return false }

        if labels[0] == "*" {
            labels.removeFirst()
            guard !labels.isEmpty else { return false }
        }

        for label in labels {
            guard isValidDNSLabel(label) else { return false }
        }
        return true
    }

    private static func isValidDNSLabel(_ label: String) -> Bool {
        guard (1...63).contains(label.count) else { return false }
        guard label.first != "-", label.last != "-" else { return false }
        return label.unicodeScalars.allSatisfy { scalar in
            let value = scalar.value
            return (value >= 48 && value <= 57)
                || (value >= 65 && value <= 90)
                || (value >= 97 && value <= 122)
                || value == 45
        }
    }
}
