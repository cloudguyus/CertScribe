import Foundation
import Observation
import SwiftUI

/// Form state for Test Cert. Generation, signing, and PKCS#12 bundling run off the main actor.
@MainActor
@Observable
final class TestCertificateModel {
    var mode: TestCertificateMode = .selfSignedLeaf
    var commonName = ""
    var organization = ""
    var organizationalUnit = ""
    var locality = ""
    var stateOrProvince = ""
    var country = ""
    var subjectAlternativeNames = ""
    var keyAlgorithm: CSRKeyAlgorithm = .ecdsaP256
    var validityPreset: TestCertificateValidityPreset = .days365
    var customValidityDays = "365"
    var usageProfile: TestCertificateUsageProfile = .tlsServer
    var rootCommonName = TestCertificateGenerator.defaultRootCommonName
    var rootOrganization = ""
    var rootOrganizationalUnit = ""
    var rootLocality = ""
    var rootStateOrProvince = ""
    var rootCountry = ""
    var rootValidity: TestCertificateCAValidity = .years10
    var pkcs12Passphrase = ""
    var pkcs12PassphraseConfirm = ""

    private(set) var result: GeneratedTestCertificate?
    private(set) var isGenerating = false
    private(set) var isExportingPKCS12 = false
    var errorMessage: String?
    var hasSavedLeafPrivateKey = false
    var hasSavedRootPrivateKey = false
    var hasSavedPKCS12 = false
    var showsCopiedConfirmation = false
    var showsUnsavedKeyPrompt = false
    var pendingDestructiveAction: PendingAction?

    var showsExporter = false
    var pendingExport: ExportKind?

    private var exportPayload: Data?

    enum PendingAction {
        case clear
        case regenerate
    }

    enum ExportKind {
        case leafPEM
        case leafDER
        case chainPEM
        case rootPEM
        case rootDER
        case leafPrivateKey
        case rootPrivateKey
        case pkcs12
    }

    var request: TestCertificateRequest {
        TestCertificateRequest(
            mode: mode,
            leaf: TestCertificateSubject(
                commonName: commonName,
                organization: organization,
                organizationalUnit: organizationalUnit,
                locality: locality,
                stateOrProvince: stateOrProvince,
                country: country
            ),
            subjectAlternativeNames: subjectAlternativeNames,
            keyAlgorithm: keyAlgorithm,
            validityDays: resolvedValidityDays ?? 0,
            usageProfile: usageProfile,
            root: TestCertificateSubject(
                commonName: rootCommonName,
                organization: rootOrganization,
                organizationalUnit: rootOrganizationalUnit,
                locality: rootLocality,
                stateOrProvince: rootStateOrProvince,
                country: rootCountry
            ),
            rootValidityDays: rootValidity.days
        )
    }

    var resolvedValidityDays: Int? {
        if let days = validityPreset.days {
            return days
        }
        return Int(customValidityDays.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    var liveValidationMessage: String? {
        let trimmedCN = commonName.trimmingCharacters(in: .whitespacesAndNewlines)
        if validityPreset == .custom, resolvedValidityDays == nil {
            let raw = customValidityDays.trimmingCharacters(in: .whitespacesAndNewlines)
            if raw.isEmpty { return nil }
            return "Validity must be a whole number of days between 1 and 3650."
        }
        do {
            _ = try TestCertificateGenerator.validate(request)
            return nil
        } catch let error as TestCertificateGeneratorError {
            if case .emptyCommonName = error, trimmedCN.isEmpty {
                return nil
            }
            if case .emptyRootCommonName = error,
               rootCommonName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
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
        !isGenerating
            && keyAlgorithm.isAvailableOnThisOS
            && (try? TestCertificateGenerator.validate(request)) != nil
    }

    var canExportPKCS12: Bool {
        result != nil
            && result?.keyAlgorithm.supportsPKCS12Export == true
            && !isGenerating
            && !isExportingPKCS12
            && !pkcs12Passphrase.isEmpty
            && pkcs12Passphrase == pkcs12PassphraseConfirm
    }

    var passphraseMismatchMessage: String? {
        if !pkcs12PassphraseConfirm.isEmpty, pkcs12Passphrase != pkcs12PassphraseConfirm {
            return TestCertificateGeneratorError.passphraseMismatch.localizedDescription
        }
        return nil
    }

    var unsavedPrivateKey: Bool {
        guard result != nil else { return false }
        let leafCovered = hasSavedLeafPrivateKey || hasSavedPKCS12
        if !leafCovered { return true }
        if result?.mode == .rootCAAndLeaf, !hasSavedRootPrivateKey { return true }
        return false
    }

    var exportDocument: CSRExportDocument {
        CSRExportDocument(data: exportPayload ?? Data())
    }

    var exportFilename: String {
        guard let result else { return "certificate.pem" }
        switch pendingExport {
        case .leafPEM:
            return result.defaultLeafPEMFileName
        case .leafDER:
            return result.defaultLeafDERFileName
        case .chainPEM:
            return result.defaultChainPEMFileName
        case .rootPEM:
            return result.defaultRootPEMFileName
        case .rootDER:
            return result.defaultRootDERFileName
        case .leafPrivateKey:
            return result.defaultLeafKeyFileName
        case .rootPrivateKey:
            return result.defaultRootKeyFileName
        case .pkcs12:
            return result.defaultPKCS12FileName
        case nil:
            return result.defaultLeafPEMFileName
        }
    }

    func applyLocalhostPreset() {
        commonName = "localhost"
        subjectAlternativeNames = "localhost, 127.0.0.1, ::1"
        usageProfile = .tlsServer
    }

    func beginExport(_ kind: ExportKind) {
        guard let result else { return }
        switch kind {
        case .leafPEM:
            exportPayload = Data(result.leafCertificatePEM.utf8)
        case .leafDER:
            exportPayload = result.leafCertificateDER
        case .chainPEM:
            exportPayload = Data(result.chainPEM.utf8)
        case .rootPEM:
            guard let pem = result.rootCertificatePEM else { return }
            exportPayload = Data(pem.utf8)
        case .rootDER:
            guard let der = result.rootCertificateDER else { return }
            exportPayload = der
        case .leafPrivateKey:
            exportPayload = Data(result.leafPrivateKeyPEM.utf8)
        case .rootPrivateKey:
            guard let pem = result.rootPrivateKeyPEM else { return }
            exportPayload = Data(pem.utf8)
        case .pkcs12:
            return
        }
        pendingExport = kind
        showsExporter = true
    }

    func exportPKCS12() {
        guard let result else { return }
        if pkcs12Passphrase.isEmpty {
            errorMessage = TestCertificateGeneratorError.passphraseRequired.localizedDescription
            return
        }
        if pkcs12Passphrase != pkcs12PassphraseConfirm {
            errorMessage = TestCertificateGeneratorError.passphraseMismatch.localizedDescription
            return
        }
        errorMessage = nil
        isExportingPKCS12 = true
        let passphrase = pkcs12Passphrase
        let confirmation = pkcs12PassphraseConfirm
        Task {
            do {
                let data = try await Task.detached(priority: .userInitiated) {
                    try TestCertificateGenerator.exportPKCS12(
                        from: result,
                        passphrase: passphrase,
                        confirmation: confirmation
                    )
                }.value
                exportPayload = data
                pendingExport = .pkcs12
                showsExporter = true
            } catch {
                errorMessage = error.localizedDescription
            }
            isExportingPKCS12 = false
        }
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

    func copyLeafPEM() {
        guard let pem = result?.leafCertificatePEM else { return }
        PasteboardWriter.copy(pem)
        showsCopiedConfirmation = true
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(1.6))
            showsCopiedConfirmation = false
        }
    }

    func finishExport(_ result: Result<URL, Error>) {
        let kind = pendingExport
        pendingExport = nil
        showsExporter = false
        exportPayload = nil
        switch result {
        case .success:
            switch kind {
            case .leafPrivateKey:
                hasSavedLeafPrivateKey = true
            case .rootPrivateKey:
                hasSavedRootPrivateKey = true
            case .pkcs12:
                hasSavedPKCS12 = true
                pkcs12Passphrase = ""
                pkcs12PassphraseConfirm = ""
            default:
                break
            }
        case .failure(let error):
            if Self.isCancellation(error) { return }
            errorMessage = error.localizedDescription
        }
    }

    private static func isCancellation(_ error: Error) -> Bool {
        if error is CancellationError { return true }
        if let cocoa = error as? CocoaError, cocoa.code == .userCancelled { return true }
        let nsError = error as NSError
        return nsError.domain == NSCocoaErrorDomain && nsError.code == NSUserCancelledError
    }

    private func startGeneration() {
        errorMessage = nil
        isGenerating = true
        let request = self.request
        Task {
            do {
                let generated = try await TestCertificateGenerator.generate(request)
                result = generated
                hasSavedLeafPrivateKey = false
                hasSavedRootPrivateKey = false
                hasSavedPKCS12 = false
                pkcs12Passphrase = ""
                pkcs12PassphraseConfirm = ""
            } catch {
                errorMessage = error.localizedDescription
            }
            isGenerating = false
        }
    }

    private func resetForm() {
        mode = .selfSignedLeaf
        commonName = ""
        organization = ""
        organizationalUnit = ""
        locality = ""
        stateOrProvince = ""
        country = ""
        subjectAlternativeNames = ""
        keyAlgorithm = .ecdsaP256
        validityPreset = .days365
        customValidityDays = "365"
        usageProfile = .tlsServer
        rootCommonName = TestCertificateGenerator.defaultRootCommonName
        rootOrganization = ""
        rootOrganizationalUnit = ""
        rootLocality = ""
        rootStateOrProvince = ""
        rootCountry = ""
        rootValidity = .years10
        pkcs12Passphrase = ""
        pkcs12PassphraseConfirm = ""
        result = nil
        errorMessage = nil
        hasSavedLeafPrivateKey = false
        hasSavedRootPrivateKey = false
        hasSavedPKCS12 = false
        showsCopiedConfirmation = false
        exportPayload = nil
        pendingExport = nil
        showsExporter = false
    }
}
