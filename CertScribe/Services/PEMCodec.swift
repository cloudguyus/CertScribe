import Foundation

/// PEM armor used by the converter. Inspector loading stays in `CertificateLoader`.
enum PEMCodec {
    struct Block: Equatable, Sendable {
        var label: String
        var der: Data
    }

    static let beginMarker = Data("-----BEGIN ".utf8)

    static func looksLikePEM(_ data: Data) -> Bool {
        data.range(of: beginMarker) != nil
    }

    static func blocks(in data: Data) -> [Block] {
        guard let text = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1) else {
            return []
        }
        return blocks(in: text)
    }

    static func blocks(in text: String) -> [Block] {
        var blocks: [Block] = []
        var label: String?
        var body: [String] = []
        for lineSub in text.split(whereSeparator: \.isNewline) {
            let line = lineSub.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("-----BEGIN "), line.hasSuffix("-----") {
                let start = line.index(line.startIndex, offsetBy: "-----BEGIN ".count)
                let end = line.index(line.endIndex, offsetBy: -"-----".count)
                label = String(line[start..<end]).uppercased()
                body = []
            } else if line.hasPrefix("-----END "), label != nil {
                let joined = body.joined()
                if let decoded = Data(base64Encoded: joined, options: [.ignoreUnknownCharacters]) {
                    blocks.append(Block(label: label ?? "", der: decoded))
                }
                label = nil
                body = []
            } else if label != nil, !line.hasPrefix("Proc-Type:"), !line.hasPrefix("DEK-Info:") {
                body.append(line)
            }
        }
        return blocks
    }

    static func encode(label: String, der: Data) -> String {
        let body = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN \(label)-----\n\(body)\n-----END \(label)-----\n"
    }

    static func certificateChain(_ ders: [Data]) -> String {
        ders.map { PEMEncoding.certificate(from: $0) }.joined()
    }

    static func pkcs7(_ der: Data) -> String {
        encode(label: "PKCS7", der: der)
    }

    static func pkcs8PrivateKey(_ der: Data) -> String {
        encode(label: "PRIVATE KEY", der: der)
    }
}
