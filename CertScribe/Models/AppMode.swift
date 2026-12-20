import Foundation

/// Top-level tools in the main window.
enum AppMode: String, CaseIterable, Identifiable, Sendable {
    case inspect
    case createCSR
    case convert
    case testCert

    var id: String { rawValue }

    var title: String {
        switch self {
        case .inspect:
            return "Inspect"
        case .createCSR:
            return "Create CSR"
        case .convert:
            return "Convert"
        case .testCert:
            return "Test Cert"
        }
    }
}
