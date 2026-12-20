import Foundation
import Observation
import SwiftUI
import UniformTypeIdentifiers

/// Form state for Create CSR. Generation runs off the main actor.
@MainActor
@Observable
final class CSRGeneratorModel {
    var commonName = ""
    var organization = ""
    var organizationalUnit = ""
    var locality = ""
    var stateOrProvince = ""
    var country = ""
    var emailAddress = ""
    var subjectAlternativeNames = ""
    var keyAlgorithm: CSRKeyAlgorithm = .ecdsaP256
    var outputFormat: CSROutputFormat = .pem

    private(set) var result: GeneratedCSR?
    private(set) var isGenerating = false
    var errorMessage: String?
    var hasSavedPrivateKey = false
    var showsCopiedConfirmation = false
    var showsUnsavedKeyPrompt = false
    var pendingDestructiveAction: PendingAction?

    var showsCSRExporter = false
    var showsKeyExporter = false

    enum PendingAction {
        case clear
        case regenerate
    }

    var request: CSRRequest {
        CSRRequest(
            commonName: commonName,
            organization: organization,
            organizationalUnit: organizationalUnit,
            locality: locality,
            stateOrProvince: stateOrProvince,
            country: country,
            emailAddress: emailAddress,
            subjectAlternativeNames: subjectAlternativeNames,
            keyAlgorithm: keyAlgorithm
        )
    }

    var liveValidationMessage: String? {
        let trimmedCN = commonName.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            _ = try CSRGenerator.validate(request)
            return nil
        } catch let error as CSRGeneratorError {
            if case .emptyCommonName = error, trimmedCN.isEmpty {
                return nil
            }
            return error.errorDescription
        } catch {
            return error.localizedDescription
        }
    }

    var parsedSANs: [ClassifiedSAN] {
        SANParser.preview(subjectAlternativeNames).names
    }

    var sanPreviewError: String? {
        let text = subjectAlternativeNames.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return nil }
        return SANParser.preview(subjectAlternativeNames).error
    }

    var canGenerate: Bool {
        !isGenerating && (try? CSRGenerator.validate(request)) != nil
    }

    var unsavedPrivateKey: Bool {
        result != nil && !hasSavedPrivateKey
    }

    var csrExportDocument: CSRExportDocument {
        guard let result else { return CSRExportDocument(data: Data()) }
        switch outputFormat {
        case .pem:
            return CSRExportDocument(data: Data(result.csrPEM.utf8))
        case .der:
            return CSRExportDocument(data: result.csrDER)
        }
    }

    var csrExportFilename: String {
        guard let result else { return "certificate.\(outputFormat.fileExtension)" }
        switch outputFormat {
        case .pem:
            return result.defaultCSRFileName
        case .der:
            return result.defaultDERFileName
        }
    }

    var csrExportType: UTType {
        switch outputFormat {
        case .pem:
            return UTType(filenameExtension: "csr") ?? .data
        case .der:
            return UTType(filenameExtension: "der") ?? .data
        }
    }

    var keyExportDocument: CSRExportDocument {
        CSRExportDocument(data: Data((result?.privateKeyPEM ?? "").utf8))
    }

    var keyExportFilename: String {
        result?.defaultPrivateKeyFileName ?? "certificate.key"
    }

    var keyExportType: UTType {
        UTType(filenameExtension: "key") ?? .data
    }

    func generate() {
        guard !isGenerating else { return }
        if unsavedPrivateKey {
            pendingDestructiveAction = .regenerate
            showsUnsavedKeyPrompt = true
            return
        }
        startGeneration()
    }

    func clear() {
        if unsavedPrivateKey {
            pendingDestructiveAction = .clear
            showsUnsavedKeyPrompt = true
            return
        }
        resetForm()
    }

    func confirmDestructiveAction() {
        let action = pendingDestructiveAction
        pendingDestructiveAction = nil
        showsUnsavedKeyPrompt = false
        switch action {
        case .clear:
            resetForm()
        case .regenerate:
            startGeneration()
        case nil:
            break
        }
    }

    func cancelDestructiveAction() {
        pendingDestructiveAction = nil
        showsUnsavedKeyPrompt = false
    }

    func copyCSR() {
        guard let pem = result?.csrPEM else { return }
        PasteboardWriter.copy(pem)
        showsCopiedConfirmation = true
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(1.6))
            showsCopiedConfirmation = false
        }
    }

    func markCSRExported(_ result: Result<URL, Error>) {
        if case .failure(let error) = result {
            errorMessage = error.localizedDescription
        }
    }

    func markPrivateKeyExported(_ result: Result<URL, Error>) {
        switch result {
        case .success:
            hasSavedPrivateKey = true
        case .failure(let error):
            errorMessage = error.localizedDescription
        }
    }

    private func startGeneration() {
        errorMessage = nil
        isGenerating = true
        let request = self.request
        Task {
            do {
                let generated = try await CSRGenerator.generate(request)
                result = generated
                hasSavedPrivateKey = false
            } catch {
                errorMessage = error.localizedDescription
            }
            isGenerating = false
        }
    }

    private func resetForm() {
        commonName = ""
        organization = ""
        organizationalUnit = ""
        locality = ""
        stateOrProvince = ""
        country = ""
        emailAddress = ""
        subjectAlternativeNames = ""
        keyAlgorithm = .ecdsaP256
        outputFormat = .pem
        result = nil
        errorMessage = nil
        hasSavedPrivateKey = false
        showsCopiedConfirmation = false
    }
}

struct CSRExportDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.data, .plainText] }

    var data: Data

    init(data: Data) {
        self.data = data
    }

    init(configuration: ReadConfiguration) throws {
        data = configuration.file.regularFileContents ?? Data()
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}
