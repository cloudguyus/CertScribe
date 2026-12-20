import Foundation

/// Top-level tools in the main window. Test Cert lands in a later PR.
enum AppMode: String, CaseIterable, Identifiable, Sendable {
    case inspect
    case createCSR
    case convert

    var id: String { rawValue }

    var title: String {
        switch self {
        case .inspect:
            return "Inspect"
        case .createCSR:
            return "Create CSR"
        case .convert:
            return "Convert"
        }
    }
}
