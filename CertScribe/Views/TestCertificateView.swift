import SwiftUI

struct TestCertificateView: View {
    @Bindable var model: TestCertificateModel
    var onInspect: () -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                banner
                presetRow
                modeSection
                subjectSection
                if model.mode == .rootCAAndLeaf {
                    rootSection
                }
                sanSection
                keySection
                actionRow
                if let message = model.errorMessage ?? model.liveValidationMessage ?? model.passphraseMismatchMessage {
                    Text(message)
                        .font(.callout)
                        .foregroundStyle(.red)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let result = model.result {
                    resultPanel(result)
                }
            }
            .padding(24)
            .frame(maxWidth: 860, alignment: .leading)
            .frame(maxWidth: .infinity)
            .padding(.bottom, 12)
        }
        .navigationTitle("Test Cert")
        .fileExporter(
            isPresented: $model.showsExporter,
            document: model.exportDocument,
            contentType: .data,
            defaultFilename: model.exportFilename
        ) { result in
            model.finishExport(result)
        }
        .confirmationDialog(
            "A private key has not been saved",
            isPresented: $model.showsUnsavedKeyPrompt,
            titleVisibility: .visible
        ) {
            Button(model.pendingDestructiveAction == .clear ? "Clear Without Saving" : "Generate Without Saving", role: .destructive) {
                model.confirmDestructiveAction()
            }
            Button("Cancel", role: .cancel) {
                model.cancelDestructiveAction()
            }
        } message: {
            Text("Private keys exist only in memory. Save the leaf key, the PKCS#12 file, and the root CA key when one was generated, or they cannot be recovered.")
        }
    }

    private var banner: some View {
        Label("For development & testing only. These certificates are not publicly trusted.", systemImage: "exclamationmark.triangle")
            .font(.callout)
            .foregroundStyle(.orange)
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
    }

    private var presetRow: some View {
        HStack {
            Button("localhost / 127.0.0.1") {
                model.applyLocalhostPreset()
            }
            .help("Fill Common Name localhost and SANs localhost, 127.0.0.1, ::1")
            Spacer()
        }
    }

    private var modeSection: some View {
        GroupBox("Certificate Type") {
            Picker("Mode", selection: $model.mode) {
                ForEach(TestCertificateMode.allCases) { mode in
                    Text(mode.displayName).tag(mode)
                }
            }
            .pickerStyle(.segmented)
            .padding(.top, 4)
        }
    }

    private var subjectSection: some View {
        GroupBox("Leaf Subject") {
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 10) {
                labeledField("Common Name", text: $model.commonName, prompt: "localhost", required: true)
                labeledField("Organization", text: $model.organization, prompt: "Optional")
                labeledField("Organizational Unit", text: $model.organizationalUnit, prompt: "Optional")
                labeledField("Locality", text: $model.locality, prompt: "City")
                labeledField("State / Province", text: $model.stateOrProvince, prompt: "Optional")
                labeledField("Country", text: $model.country, prompt: "US")
            }
            .padding(.top, 4)
        }
    }

    private var rootSection: some View {
        GroupBox("Test Root CA") {
            VStack(alignment: .leading, spacing: 12) {
                Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 10) {
                    labeledField("Common Name", text: $model.rootCommonName, prompt: "CertScribe Test Root CA", required: true)
                    labeledField("Organization", text: $model.rootOrganization, prompt: "Optional")
                    labeledField("Organizational Unit", text: $model.rootOrganizationalUnit, prompt: "Optional")
                    labeledField("Locality", text: $model.rootLocality, prompt: "City")
                    labeledField("State / Province", text: $model.rootStateOrProvince, prompt: "Optional")
                    labeledField("Country", text: $model.rootCountry, prompt: "US")
                }
                Picker("Root CA Validity", selection: $model.rootValidity) {
                    ForEach(TestCertificateCAValidity.allCases) { validity in
                        Text(validity.displayName).tag(validity)
                    }
                }
                .pickerStyle(.segmented)
                .frame(maxWidth: 280)
            }
            .padding(.top, 4)
        }
    }

    private var sanSection: some View {
        GroupBox("Subject Alternative Names") {
            VStack(alignment: .leading, spacing: 8) {
                Text("Separate names with commas or new lines. DNS names, IPv4, IPv6, and email addresses are accepted.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                TextEditor(text: $model.subjectAlternativeNames)
                    .font(.body.monospaced())
                    .frame(minHeight: 88)
                    .overlay(alignment: .topLeading) {
                        if model.subjectAlternativeNames.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            Text("localhost, 127.0.0.1, ::1, admin@example.com")
                                .foregroundStyle(.tertiary)
                                .padding(.top, 8)
                                .padding(.leading, 5)
                                .allowsHitTesting(false)
                        }
                    }
                if let error = model.sanPreviewError {
                    Text(error)
                        .font(.callout)
                        .foregroundStyle(.red)
                } else if !model.parsedSANs.isEmpty {
                    FlexibleSANChips(names: model.parsedSANs)
                }
            }
            .padding(.top, 4)
        }
    }

    private var keySection: some View {
        GroupBox("Key, Validity & Usage") {
            VStack(alignment: .leading, spacing: 12) {
                Picker("Key Algorithm", selection: $model.keyAlgorithm) {
                    ForEach(CSRKeyAlgorithm.allCases) { algorithm in
                        Text(algorithm.pickerLabel).tag(algorithm)
                    }
                }
                if model.keyAlgorithm.isMLDSA && !model.keyAlgorithm.isAvailableOnThisOS {
                    Text("ML-DSA key generation \(CSRKeyAlgorithm.mldsaAvailabilityNote). ECDSA and RSA remain available.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Picker("Validity", selection: $model.validityPreset) {
                    ForEach(TestCertificateValidityPreset.allCases) { preset in
                        Text(preset.displayName).tag(preset)
                    }
                }
                if model.validityPreset == .custom {
                    TextField("Days (1–3650)", text: $model.customValidityDays)
                        .textFieldStyle(.roundedBorder)
                        .frame(maxWidth: 180)
                }
                Picker("Usage Profile", selection: $model.usageProfile) {
                    ForEach(TestCertificateUsageProfile.allCases) { profile in
                        Text(profile.displayName).tag(profile)
                    }
                }
            }
            .padding(.top, 4)
        }
    }

    private var actionRow: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 12) {
                generateAndClearButtons
                generatingStatus
            }
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 12) {
                    generateAndClearButtons
                }
                generatingStatus
            }
        }
    }

    @ViewBuilder
    private var generateAndClearButtons: some View {
        Button("Generate Certificate") {
            model.generate()
        }
        .buttonStyle(.borderedProminent)
        .disabled(!model.canGenerate)
        .keyboardShortcut(.defaultAction)

        Button("Clear") {
            model.clear()
        }
        .disabled(model.isGenerating)
    }

    @ViewBuilder
    private var generatingStatus: some View {
        if model.isGenerating {
            ProgressView()
                .controlSize(.small)
            Text(model.keyAlgorithm == .rsa4096 ? "Generating RSA 4096 key…" : "Generating…")
                .foregroundStyle(.secondary)
        }
    }

    private func resultPanel(_ result: GeneratedTestCertificate) -> some View {
        GroupBox("Result") {
            VStack(alignment: .leading, spacing: 12) {
                Grid(alignment: .topLeading, horizontalSpacing: 12, verticalSpacing: 6) {
                    summaryRow("Leaf Subject", result.leafSubjectDisplay)
                    if let root = result.rootSubjectDisplay {
                        summaryRow("Root CA", root)
                    }
                    summaryRow("Algorithm", result.keyAlgorithmDisplayName)
                    summaryRow("Usage", result.usageProfile.displayName)
                    summaryRow(
                        "SANs",
                        result.subjectAlternativeNames.isEmpty
                            ? "None"
                            : result.subjectAlternativeNames.map(\.summary).joined(separator: ", ")
                    )
                    summaryRow("Leaf Serial", result.leafSerialHex, monospaced: true)
                    summaryRow(
                        "Leaf Validity",
                        "\(result.leafNotBefore.formatted(date: .abbreviated, time: .shortened)) – \(result.leafNotAfter.formatted(date: .abbreviated, time: .shortened))"
                    )
                    summaryRow("Generated", result.generatedAt.formatted(date: .abbreviated, time: .standard))
                }

                Text("Leaf Certificate")
                    .font(.headline)
                ScrollView {
                    Text(result.leafCertificatePEM)
                        .font(.system(.body, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(minHeight: 160, maxHeight: 240)
                .padding(8)
                .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 6))

                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 12) {
                        leafResultButtons
                    }
                    VStack(alignment: .leading, spacing: 8) {
                        leafResultButtons
                    }
                }

                exportButtons(result)
                pkcs12Section
                saveStatus(result)

                Text("Private keys and PKCS#12 passphrases exist only in memory. CertScribe never stores, logs, or transmits them.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(.top, 4)
        }
    }

    @ViewBuilder
    private var leafResultButtons: some View {
        Button(model.showsCopiedConfirmation ? "Copied" : "Copy Leaf PEM") {
            model.copyLeafPEM()
        }
        Button("Inspect in CertScribe") {
            onInspect()
        }
        .buttonStyle(.borderedProminent)
    }

    private func exportButtons(_ result: GeneratedTestCertificate) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            wrappingButtons {
                Button("Save Leaf PEM…") { model.beginExport(.leafPEM) }
                Button("Save Leaf DER…") { model.beginExport(.leafDER) }
                if result.mode == .rootCAAndLeaf {
                    Button("Save Chain PEM…") { model.beginExport(.chainPEM) }
                }
            }
            if result.mode == .rootCAAndLeaf {
                wrappingButtons {
                    Button("Save Root CA PEM…") { model.beginExport(.rootPEM) }
                    Button("Save Root CA DER…") { model.beginExport(.rootDER) }
                }
            }
            wrappingButtons {
                Button("Save Leaf Private Key…") { model.beginExport(.leafPrivateKey) }
                if result.mode == .rootCAAndLeaf {
                    Button("Save Root CA Private Key…") { model.beginExport(.rootPrivateKey) }
                }
            }
        }
    }

    private func wrappingButtons<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 12) {
                content()
            }
            VStack(alignment: .leading, spacing: 8) {
                content()
            }
        }
    }

    private var pkcs12Section: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("PKCS#12")
                .font(.headline)
            if model.result?.keyAlgorithm.supportsPKCS12Export == false {
                Text(TestCertificateGeneratorError.pkcs12UnsupportedForMLDSA.localizedDescription)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Text("The PKCS#12 file includes the leaf certificate, the leaf private key, and the root CA certificate when one was generated.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                SecureField("Passphrase", text: $model.pkcs12Passphrase)
                    .textFieldStyle(.roundedBorder)
                SecureField("Confirm Passphrase", text: $model.pkcs12PassphraseConfirm)
                    .textFieldStyle(.roundedBorder)
                Button("Export PKCS#12…") {
                    model.exportPKCS12()
                }
                .disabled(!model.canExportPKCS12)
            }
            if model.isExportingPKCS12 {
                ProgressView()
                    .controlSize(.small)
            }
        }
    }

    private func saveStatus(_ result: GeneratedTestCertificate) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            statusLabel(
                saved: model.hasSavedLeafPrivateKey || model.hasSavedPKCS12,
                unsaved: "Leaf private key not saved yet",
                savedText: model.hasSavedPKCS12 && !model.hasSavedLeafPrivateKey
                    ? "Leaf private key saved in PKCS#12"
                    : "Leaf private key saved"
            )
            if result.mode == .rootCAAndLeaf {
                statusLabel(
                    saved: model.hasSavedRootPrivateKey,
                    unsaved: "Root CA private key not saved yet",
                    savedText: "Root CA private key saved"
                )
            }
        }
    }

    private func statusLabel(saved: Bool, unsaved: String, savedText: String) -> some View {
        Label(saved ? savedText : unsaved, systemImage: saved ? "checkmark.circle" : "exclamationmark.triangle")
            .font(.callout)
            .foregroundStyle(saved ? Color.secondary : Color.orange)
    }

    private func labeledField(
        _ title: String,
        text: Binding<String>,
        prompt: String,
        required: Bool = false
    ) -> some View {
        GridRow {
            Text(required ? "\(title) *" : title)
                .foregroundStyle(.secondary)
                .gridColumnAlignment(.trailing)
            TextField(prompt, text: text)
                .textFieldStyle(.roundedBorder)
        }
    }

    private func summaryRow(_ label: String, _ value: String, monospaced: Bool = false) -> some View {
        GridRow(alignment: .firstTextBaseline) {
            Text(label)
                .foregroundStyle(.secondary)
                .gridColumnAlignment(.trailing)
            Text(value)
                .font(monospaced ? .body.monospaced() : .body)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

private struct FlexibleSANChips: View {
    var names: [ClassifiedSAN]

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            ForEach(names) { san in
                Text(san.summary)
                    .font(.caption)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(.quaternary, in: Capsule())
            }
        }
    }
}
