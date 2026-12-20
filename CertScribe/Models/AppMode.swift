import Foundation

/// Top-level tools in the main window. Convert and Test Cert land in later PRs.
enum AppMode: String, CaseIterable, Identifiable, Sendable {
    case inspect
    case createCSR

    var id: String { rawValue }

    var title: String {
        switch self {
        case .inspect:
            return "Inspect"
        case .createCSR:
            return "Create CSR"
        }
    }
}
