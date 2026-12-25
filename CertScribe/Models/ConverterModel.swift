import Foundation
import Observation
import UniformTypeIdentifiers
import X509

/// Form state for Convert. Parsing, key matching, and conversion run off the main actor.
@MainActor
@Observable
final class ConverterModel {
    var outputFormat: ConverterOutputFormat = .pem {
        didSet { refreshKeyMatch() }
    }
    var pkcs12Password = ""
    var exportPassphrase = ""
    var exportPassphraseConfirm = ""

    private(set) var input: ConverterInput?
    private(set) var pendingFileName: String?
    private(set) var privateKeyFileName: String?
    private(set) var privateKeySummary: String?
    private(set) var isWorking = false
    var errorMessage: String?
    var noteMessage: String?
    var keyMatchMessage: String?

    var showsImporter = false
    var showsExporter = false
    var showsPrivateKeyExportConfirm = false
    var pendingImport: ImportKind?
    var pendingExport: ExportKind?

    private var pendingCertificateData: Data?
    private var pendingCertificateName: String?
    private var privateKeyData: Data?
    private var exportPayload: ConversionResult?

    enum ImportKind {
        case certificate
        case privateKey
    }

    enum ExportKind {
        case converted
        case privateKey
    }

    var needsPKCS12Password: Bool {
        pendingCertificateData != nil && input == nil
    }

    var canConvert: Bool {
        guard let input, !input.certificateDERs.isEmpty, !isWorking else { return false }
        if outputFormat.isPKCS12 {
            let hasKey = privateKeyData != nil || input.privateKeyPKCS8 != nil
            let mldsa = (privateKeyData ?? input.privateKeyPKCS8).map(PQCAlgorithm.isMLDSAKey(pkcs8:)) ?? false
            return hasKey
                && !mldsa
                && !exportPassphrase.isEmpty
                && exportPassphrase == exportPassphraseConfirm
                && keyMatchMessage == nil
        }
        return true
    }

    var showsLeafOnlyDERNote: Bool {
        outputFormat == .der && (input?.certificateDERs.count ?? 0) > 1
    }

    var exportDocument: CSRExportDocument {
        CSRExportDocument(data: exportPayload?.data ?? Data())
    }

    var exportFilename: String {
        exportPayload?.fileName ?? "certificate.\(outputFormat.fileExtension)"
    }

    func beginCertificateImport() {
        pendingImport = .certificate
        showsImporter = true
    }

    func beginPrivateKeyImport() {
        pendingImport = .privateKey
        showsImporter = true
    }

    func finishImport(_ result: Result<[URL], Error>) {
        let kind = pendingImport
        pendingImport = nil
        showsImporter = false
        switch result {
        case .success(let urls):
            guard let url = urls.first else { return }
            switch kind {
            case .privateKey:
                loadPrivateKey(url: url)
            case .certificate, nil:
                loadCertificate(url: url)
            }
        case .failure(let error):
            if error is CancellationError { return }
            if let cocoa = error as? CocoaError, cocoa.code == .userCancelled { return }
            errorMessage = error.localizedDescription
        }
    }

    func loadCertificate(url: URL) {
        loadFile(url: url) { data, name in
            self.ingestCertificate(data: data, fileName: name)
        }
    }

    func loadPrivateKey(url: URL) {
        loadFile(url: url) { data, name in
            self.ingestPrivateKey(data: data, fileName: name)
        }
    }

    func ingestCertificate(data: Data, fileName: String) {
        errorMessage = nil
        noteMessage = nil
        isWorking = true
        pendingCertificateData = data
        pendingCertificateName = fileName
        pendingFileName = fileName
        input = nil
        pkcs12Password = ""
        Task {
            do {
                let inspected = try await Task.detached(priority: .userInitiated) {
                    try CertificateConverter.inspect(data: data, fileName: fileName)
                }.value
                if inspected.needsPassword {
                    input = nil
                    isWorking = false
                    return
                }
                input = inspected
                pendingCertificateData = nil
                refreshKeyMatch()
            } catch {
                clearCertificate()
                errorMessage = error.localizedDescription
            }
            isWorking = false
        }
    }

    func unlockPKCS12() {
        guard let data = pendingCertificateData, let fileName = pendingCertificateName else { return }
        errorMessage = nil
        isWorking = true
        let password = pkcs12Password
        Task {
            do {
                let loaded = try await Task.detached(priority: .userInitiated) {
                    try CertificateConverter.load(data: data, fileName: fileName, password: password)
                }.value
                input = loaded
                pendingCertificateData = nil
                pkcs12Password = ""
                refreshKeyMatch()
            } catch {
                errorMessage = error.localizedDescription
            }
            isWorking = false
        }
    }

    func ingestPrivateKey(data: Data, fileName: String) {
        errorMessage = nil
        isWorking = true
        Task {
            do {
                let parsed = try await Task.detached(priority: .userInitiated) {
                    try CertificateConverter.parsePrivateKey(data)
                }.value
                privateKeyData = data
                privateKeyFileName = fileName
                privateKeySummary = keySummary(parsed.privateKey)
                refreshKeyMatch()
            } catch {
                privateKeyData = nil
                privateKeyFileName = nil
                privateKeySummary = nil
                keyMatchMessage = nil
                errorMessage = error.localizedDescription
            }
            isWorking = false
        }
    }

    func convertAndExport() {
        guard let input else { return }
        if outputFormat.isPKCS12 {
            if let key = privateKeyData ?? input.privateKeyPKCS8, PQCAlgorithm.isMLDSAKey(pkcs8: key) {
                errorMessage = CertificateConverterError.pkcs12UnsupportedForMLDSA.localizedDescription
                return
            }
            if exportPassphrase.isEmpty {
                errorMessage = CertificateConverterError.passphraseRequired.localizedDescription
                return
            }
            if exportPassphrase != exportPassphraseConfirm {
                errorMessage = CertificateConverterError.passphraseMismatch.localizedDescription
                return
            }
        }
        errorMessage = nil
        noteMessage = nil
        isWorking = true
        let format = outputFormat
        let keyData = privateKeyData
        let passphrase = exportPassphrase
        Task {
            do {
                let result = try await Task.detached(priority: .userInitiated) {
                    try CertificateConverter.convert(
                        input: input,
                        to: format,
                        privateKeyData: keyData,
                        passphrase: passphrase
                    )
                }.value
                exportPayload = result
                pendingExport = .converted
                noteMessage = result.note
                showsExporter = true
            } catch {
                errorMessage = error.localizedDescription
            }
            isWorking = false
        }
    }

    func beginPrivateKeyExport() {
        showsPrivateKeyExportConfirm = true
    }

    func confirmPrivateKeyExport() {
        showsPrivateKeyExportConfirm = false
        guard let input else { return }
        errorMessage = nil
        isWorking = true
        Task {
            do {
                let result = try await Task.detached(priority: .userInitiated) {
                    try CertificateConverter.exportPrivateKeyPKCS8(from: input)
                }.value
                exportPayload = result
                pendingExport = .privateKey
                showsExporter = true
            } catch {
                errorMessage = error.localizedDescription
            }
            isWorking = false
        }
    }

    func finishExport(_ result: Result<URL, Error>) {
        pendingExport = nil
        showsExporter = false
        exportPayload = nil
        switch result {
        case .success:
            break
        case .failure(let error):
            if Self.isCancellation(error) { return }
            errorMessage = error.localizedDescription
        }
    }

    func clear() {
        clearCertificate()
        privateKeyData = nil
        privateKeyFileName = nil
        privateKeySummary = nil
        keyMatchMessage = nil
        outputFormat = .pem
        exportPassphrase = ""
        exportPassphraseConfirm = ""
        errorMessage = nil
        noteMessage = nil
    }

    func passphraseMismatchMessage() -> String? {
        guard outputFormat.isPKCS12 else { return nil }
        if !exportPassphraseConfirm.isEmpty, exportPassphrase != exportPassphraseConfirm {
            return CertificateConverterError.passphraseMismatch.localizedDescription
        }
        return nil
    }

    private func refreshKeyMatch() {
        keyMatchMessage = nil
        guard outputFormat.isPKCS12 || privateKeyData != nil else { return }
        guard let leaf = input?.certificateDERs.first else { return }
        let keyData = privateKeyData ?? input?.privateKeyPKCS8
        guard let keyData else { return }
        do {
            if try CertificateConverter.keyMatches(privateKeyData: keyData, certificateDER: leaf) {
                keyMatchMessage = nil
            } else {
                keyMatchMessage = CertificateConverterError.keyDoesNotMatchCertificate.localizedDescription
            }
        } catch {
            keyMatchMessage = error.localizedDescription
        }
    }

    private func clearCertificate() {
        input = nil
        pendingCertificateData = nil
        pendingCertificateName = nil
        pendingFileName = nil
        pkcs12Password = ""
        isWorking = false
    }

    private func loadFile(url: URL, ingest: (Data, String) -> Void) {
        do {
            let data = try SecurityScopedFile.read(url)
            ingest(data, url.lastPathComponent)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func keySummary(_ key: Certificate.PrivateKey) -> String {
        // Presence and a short type label only. Key bytes are not described.
        let description = String(describing: type(of: key.publicKey))
        if description.contains("RSA") { return "RSA private key loaded" }
        return "Private key loaded"
    }

    private static func isCancellation(_ error: Error) -> Bool {
        if error is CancellationError { return true }
        if let cocoa = error as? CocoaError, cocoa.code == .userCancelled { return true }
        let nsError = error as NSError
        return nsError.domain == NSCocoaErrorDomain && nsError.code == NSUserCancelledError
    }
}
