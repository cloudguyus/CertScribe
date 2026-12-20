import SwiftUI

struct ContentView: View {
    @Bindable var model: InspectorModel
    @State private var mode: AppMode = .inspect
    @State private var csrModel = CSRGeneratorModel()
    @State private var converterModel = ConverterModel()

    var body: some View {
        Group {
            switch mode {
            case .inspect:
                inspectContent
            case .createCSR:
                CSRGeneratorView(model: csrModel)
                    .toolbar { csrToolbar }
            case .convert:
                ConverterView(model: converterModel)
                    .toolbar { converterToolbar }
            }
        }
        .frame(minWidth: 880, minHeight: 520)
        .toolbar {
            ToolbarItem(placement: .principal) {
                Picker("Mode", selection: $mode) {
                    ForEach(AppMode.allCases) { item in
                        Text(item.title).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .frame(minWidth: 280, idealWidth: 340, maxWidth: 420)
                .help("Switch between inspecting a certificate, creating a CSR, and converting a certificate")
            }
        }
        .dropDestination(for: URL.self) { urls, _ in
            guard mode == .inspect, let url = urls.first else { return false }
            model.load(url: url)
            return true
        }
        .alert(
            "Can't open certificate",
            isPresented: Binding(
                get: { model.errorMessage != nil },
                set: { if !$0 { model.errorMessage = nil } }
            )
        ) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(model.errorMessage ?? "")
        }
        .onOpenURL { url in
            mode = .inspect
            model.load(url: url)
        }
        .onChange(of: model.openGeneration) { _, _ in
            mode = .inspect
        }
        .sheet(isPresented: $model.showsPasswordPrompt, onDismiss: {
            model.cancelPasswordPrompt()
        }) {
            PKCS12PasswordSheet(
                fileName: model.passwordPromptFileName ?? "PKCS#12",
                errorMessage: model.passwordPromptError,
                onOpen: { model.submitPKCS12Password($0) },
                onCancel: { model.cancelPasswordPrompt() }
            )
        }
    }

    @ViewBuilder
    private var inspectContent: some View {
        if model.certificates.isEmpty {
            emptyState
                .navigationTitle("CertScribe")
                .toolbar { InspectorToolbar(model: model) }
        } else {
            InspectorView(model: model)
        }
    }

    private var emptyState: some View {
        VStack(spacing: 16) {
            Image(systemName: "checkmark.seal")
                .font(.system(size: 52))
                .foregroundStyle(.secondary)
            Text("Drop a certificate")
                .font(.title2)
            Text("PEM, DER, PKCS#12, or PKCS#7. A PKCS#12 password is requested and then discarded. The file stays in memory.")
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            Button("Open…") {
                model.openPanel()
            }
            .keyboardShortcut("o")
            .buttonStyle(.borderedProminent)
        }
        .padding(40)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    @ToolbarContentBuilder
    private var csrToolbar: some ToolbarContent {
        ToolbarItemGroup(placement: .primaryAction) {
            Button("Open", systemImage: "folder") {
                mode = .inspect
                model.openPanel()
            }
            .help("Open a certificate, PKCS#12, or PKCS#7 file")
        }
    }

    @ToolbarContentBuilder
    private var converterToolbar: some ToolbarContent {
        ToolbarItemGroup(placement: .primaryAction) {
            Button("Open", systemImage: "folder") {
                converterModel.beginCertificateImport()
            }
            .help("Open a certificate, PKCS#12, or PKCS#7 file to convert")
        }
    }
}

/// Open and Copy stay at the trailing edge of the detail toolbar, clear of the title.
@MainActor
struct InspectorToolbar: ToolbarContent {
    @Bindable var model: InspectorModel

    var body: some ToolbarContent {
        ToolbarItemGroup(placement: .primaryAction) {
            Button("Open", systemImage: "folder") {
                model.openPanel()
            }
            .help("Open a certificate, PKCS#12, or PKCS#7 file")

            Button("Copy", systemImage: "doc.on.doc") {
                if model.showsRaw {
                    model.copySelectedField()
                } else {
                    model.copyPEM()
                }
            }
            .keyboardShortcut("c")
            .disabled(model.showsRaw ? model.selectedField == nil : model.certificates.isEmpty)
            .help(model.showsRaw ? "Copy the selected field" : "Copy this certificate as -----BEGIN CERTIFICATE----- text")
        }
    }
}
