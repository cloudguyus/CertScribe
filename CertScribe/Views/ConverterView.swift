import SwiftUI
import UniformTypeIdentifiers

struct ConverterView: View {
    @Bindable var model: ConverterModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                inputSection
                if model.needsPKCS12Password {
                    passwordSection
                }
                if model.input != nil {
                    outputSection
                    if model.outputFormat.isPKCS12 {
                        pkcs12Section
                    }
                    actionRow
                }
                if let message = model.errorMessage ?? model.keyMatchMessage ?? model.passphraseMismatchMessage() {
                    Text(message)
                        .font(.callout)
                        .foregroundStyle(.red)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let note = model.noteMessage {
                    Text(note)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(24)
            .frame(maxWidth: 860, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .navigationTitle("Convert")
        .fileImporter(
            isPresented: $model.showsCertificateImporter,
            allowedContentTypes: [.data],
            allowsMultipleSelection: false
        ) { result in
            handleImport(result, key: false)
        }
        .fileImporter(
            isPresented: $model.showsPrivateKeyImporter,
            allowedContentTypes: [.data],
            allowsMultipleSelection: false
        ) { result in
            handleImport(result, key: true)
        }
        .fileExporter(
            isPresented: $model.showsExporter,
            document: model.exportDocument,
            contentType: .data,
            defaultFilename: model.exportFilename
        ) { result in
            model.finishExport(result)
        }
        .confirmationDialog(
            "Export the private key?",
            isPresented: $model.showsPrivateKeyExportConfirm,
            titleVisibility: .visible
        ) {
            Button("Export Private Key", role: .destructive) {
                model.confirmPrivateKeyExport()
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("The PKCS#8 file contains the unencrypted private key. CertScribe never stores or transmits it. Save it only to a location you control.")
        }
    }

    private var inputSection: some View {
        GroupBox("Certificate Input") {
            VStack(alignment: .leading, spacing: 12) {
                dropZone(
                    title: model.pendingFileName ?? "Drop a certificate, PKCS#7, or PKCS#12 file",
                    subtitle: "PEM, DER, .p7b, .p7c, .p12, or .pfx"
                ) { url in
                    model.loadCertificate(url: url)
                }
                HStack {
                    Button("Choose File…") {
                        model.beginCertificateImport()
                    }
                    if model.isWorking {
                        ProgressView()
                            .controlSize(.small)
                    }
                }
                if let input = model.input {
                    summary(input)
                }
            }
            .padding(.top, 4)
        }
    }

    private var passwordSection: some View {
        GroupBox("PKCS#12 Password") {
            VStack(alignment: .leading, spacing: 8) {
                Text("The password unlocks the bundle in memory and is then discarded. It is not saved, logged, or added to Keychain.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                SecureField("Password", text: $model.pkcs12Password)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit { model.unlockPKCS12() }
                Button("Unlock") {
                    model.unlockPKCS12()
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.isWorking)
            }
            .padding(.top, 4)
        }
    }

    private var outputSection: some View {
        GroupBox("Target Format") {
            VStack(alignment: .leading, spacing: 12) {
                Picker("Convert To", selection: $model.outputFormat) {
                    ForEach(ConverterOutputFormat.allCases) { format in
                        Text(format.displayName).tag(format)
                    }
                }
                if model.showsLeafOnlyDERNote {
                    Text(CertificateConverter.leafOnlyDERNote)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if model.input?.hasPrivateKey == true {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("This PKCS#12 file contains a private key. Certificate export does not include it.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                        Button("Export Private Key (PKCS#8 PEM)…") {
                            model.beginPrivateKeyExport()
                        }
                    }
                }
            }
            .padding(.top, 4)
        }
    }

    private var pkcs12Section: some View {
        GroupBox("Private Key & Passphrase") {
            VStack(alignment: .leading, spacing: 12) {
                if model.input?.hasPrivateKey == true, model.privateKeyFileName == nil {
                    Text("The unlocked PKCS#12 private key will be reused unless you choose a different key.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                dropZone(
                    title: model.privateKeyFileName ?? "Drop a private key",
                    subtitle: "PKCS#8, SEC1 EC, or PKCS#1 RSA. PEM or DER."
                ) { url in
                    model.loadPrivateKey(url: url)
                }
                Button("Choose Private Key…") {
                    model.beginPrivateKeyImport()
                }
                if let summary = model.privateKeySummary {
                    Text(summary)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                SecureField("Passphrase", text: $model.exportPassphrase)
                    .textFieldStyle(.roundedBorder)
                SecureField("Confirm Passphrase", text: $model.exportPassphraseConfirm)
                    .textFieldStyle(.roundedBorder)
                Text("PKCS#12 files are encrypted with AES-256. The passphrase is used for this export and is not saved.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(.top, 4)
        }
    }

    private var actionRow: some View {
        HStack(spacing: 12) {
            Button("Convert & Save…") {
                model.convertAndExport()
            }
            .buttonStyle(.borderedProminent)
            .disabled(!model.canConvert)
            .keyboardShortcut(.defaultAction)

            Button("Clear") {
                model.clear()
            }
            .disabled(model.isWorking)
        }
    }

    private func summary(_ input: ConverterInput) -> some View {
        Grid(alignment: .topLeading, horizontalSpacing: 12, verticalSpacing: 6) {
            summaryRow("Format", input.format.displayName)
            summaryRow("Certificates", "\(input.certificateCount)")
            summaryRow("Leaf Subject", input.leafSubject)
            summaryRow("Chain", input.chainCount == 0 ? "Leaf only" : "\(input.chainCount) intermediate/CA certificate\(input.chainCount == 1 ? "" : "s")")
            summaryRow("Private Key", input.hasPrivateKey ? "Present" : "Not in this file")
        }
    }

    private func summaryRow(_ label: String, _ value: String) -> some View {
        GridRow(alignment: .firstTextBaseline) {
            Text(label)
                .foregroundStyle(.secondary)
                .gridColumnAlignment(.trailing)
            Text(value)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func dropZone(title: String, subtitle: String, onDrop: @escaping (URL) -> Void) -> some View {
        VStack(spacing: 6) {
            Text(title)
                .font(.headline)
            Text(subtitle)
                .font(.callout)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, minHeight: 88)
        .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .strokeBorder(.quaternary, style: StrokeStyle(lineWidth: 1, dash: [6]))
        )
        .dropDestination(for: URL.self) { urls, _ in
            guard let url = urls.first else { return false }
            onDrop(url)
            return true
        }
    }

    private func handleImport(_ result: Result<[URL], Error>, key: Bool) {
        switch result {
        case .success(let urls):
            guard let url = urls.first else { return }
            if key {
                model.loadPrivateKey(url: url)
            } else {
                model.loadCertificate(url: url)
            }
        case .failure(let error):
            if error is CancellationError { return }
            if let cocoa = error as? CocoaError, cocoa.code == .userCancelled { return }
            model.errorMessage = error.localizedDescription
        }
    }
}
