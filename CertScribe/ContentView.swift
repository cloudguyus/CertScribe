import SwiftUI
#if os(iOS)
import UniformTypeIdentifiers
#endif

struct ContentView: View {
    @Bindable var model: InspectorModel
    @State private var mode: AppMode = .inspect
    @State private var csrModel = CSRGeneratorModel()
    @State private var converterModel = ConverterModel()
    @State private var testCertModel = TestCertificateModel()
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #if os(iOS)
    @State private var presentedSheet: InspectorSheet?
    #endif

    var body: some View {
        #if os(iOS)
        NavigationStack {
            rootContent
        }
        #else
        rootContent
        #endif
    }

    private var rootContent: some View {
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
            case .testCert:
                TestCertificateView(model: testCertModel, onInspect: inspectGeneratedCertificate)
                    .toolbar { testCertToolbar }
            }
        }
        #if os(macOS)
        .frame(minWidth: 880, minHeight: 520)
        #endif
        .toolbar {
            ToolbarItem(placement: .principal) {
                modePicker
            }
            #if os(iOS)
            ToolbarItem(placement: .topBarLeading) {
                Menu {
                    Button("About CertScribe") {
                        presentedSheet = .about
                    }
                    Button("Open Source Notices") {
                        presentedSheet = .notices
                    }
                } label: {
                    Image(systemName: "info.circle")
                }
                .help("About CertScribe and open source notices")
            }
            #endif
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
        #if os(iOS)
        .fileImporter(
            isPresented: $model.showsFileImporter,
            allowedContentTypes: [.data],
            allowsMultipleSelection: false
        ) { result in
            model.finishImport(result)
        }
        #endif
        #if os(iOS)
        .sheet(item: $presentedSheet) { sheet in
            switch sheet {
            case .password:
                passwordSheet
            case .about:
                AboutView()
            case .notices:
                NoticesView()
            }
        }
        .onChange(of: model.showsPasswordPrompt) { _, showing in
            if showing {
                presentedSheet = .password
            } else if presentedSheet == .password {
                presentedSheet = nil
            }
        }
        .onChange(of: presentedSheet) { _, sheet in
            if sheet != .password, model.showsPasswordPrompt {
                model.cancelPasswordPrompt()
            }
        }
        #else
        .sheet(isPresented: $model.showsPasswordPrompt, onDismiss: {
            model.cancelPasswordPrompt()
        }) {
            passwordSheet
        }
        #endif
    }

    private var passwordSheet: some View {
        PKCS12PasswordSheet(
            fileName: model.passwordPromptFileName ?? "PKCS#12",
            errorMessage: model.passwordPromptError,
            onOpen: { model.submitPKCS12Password($0) },
            onCancel: { model.cancelPasswordPrompt() }
        )
    }

    @ViewBuilder
    private var modePicker: some View {
        let picker = Picker("Mode", selection: $mode) {
            ForEach(AppMode.allCases) { item in
                Text(item.title).tag(item)
            }
        }
        .help("Switch between inspecting a certificate, creating a CSR, converting a certificate, and generating a test certificate")

        if horizontalSizeClass == .compact {
            picker.pickerStyle(.menu)
        } else {
            picker
                .pickerStyle(.segmented)
                #if os(macOS)
                .frame(minWidth: 360, idealWidth: 440, maxWidth: 520)
                #else
                .frame(maxWidth: 520)
                #endif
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
            Text("Drop a certificate or use Open")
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

    @ToolbarContentBuilder
    private var testCertToolbar: some ToolbarContent {
        ToolbarItemGroup(placement: .primaryAction) {
            Button("Open", systemImage: "folder") {
                mode = .inspect
                model.openPanel()
            }
            .help("Open a certificate, PKCS#12, or PKCS#7 file")
        }
    }

    private func inspectGeneratedCertificate() {
        guard let result = testCertModel.result else { return }
        model.load(data: Data(result.inspectPEM.utf8), fileName: result.inspectFileName)
        mode = .inspect
    }
}

/// Open, Copy, and Clear stay at the trailing edge of the detail toolbar, clear of the title.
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

            if model.canClear {
                Button("Clear", systemImage: "xmark.circle") {
                    model.clear()
                }
                .help("Clear the inspector and return to the empty drop area")
            }
        }
    }
}

#if os(iOS)
private enum InspectorSheet: String, Identifiable {
    case password
    case about
    case notices

    var id: String { rawValue }
}
#endif
