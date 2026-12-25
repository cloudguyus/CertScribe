import SwiftUI

struct CSRGeneratorView: View {
    @Bindable var model: CSRGeneratorModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                subjectSection
                sanSection
                keySection
                actionRow
                if let message = model.errorMessage ?? model.liveValidationMessage {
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
        .navigationTitle("Create CSR")
        .fileExporter(
            isPresented: $model.showsExporter,
            document: model.exportDocument,
            contentType: .data,
            defaultFilename: model.exportFilename
        ) { result in
            model.finishExport(result)
        }
        .confirmationDialog(
            "The private key has not been saved",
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
            Text("The private key exists only in memory. Save it before clearing or generating another request, or it cannot be recovered.")
        }
    }

    private var subjectSection: some View {
        GroupBox("Subject") {
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 10) {
                labeledField("Common Name", text: $model.commonName, prompt: "example.com", required: true)
                labeledField("Organization", text: $model.organization, prompt: "Optional")
                labeledField("Organizational Unit", text: $model.organizationalUnit, prompt: "Optional")
                labeledField("Locality", text: $model.locality, prompt: "City")
                labeledField("State / Province", text: $model.stateOrProvince, prompt: "Optional")
                labeledField("Country", text: $model.country, prompt: "US")
                labeledField("Email Address", text: $model.emailAddress, prompt: "admin@example.com")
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
                            Text("example.com, www.example.com, 10.0.0.1")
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
        GroupBox("Key & Output") {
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
                Picker("Save CSR As", selection: $model.outputFormat) {
                    ForEach(CSROutputFormat.allCases) { format in
                        Text(format.displayName).tag(format)
                    }
                }
                .pickerStyle(.segmented)
                .frame(maxWidth: 220)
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
        Button("Generate CSR") {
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

    private func resultPanel(_ result: GeneratedCSR) -> some View {
        GroupBox("Result") {
            VStack(alignment: .leading, spacing: 12) {
                Grid(alignment: .topLeading, horizontalSpacing: 12, verticalSpacing: 6) {
                    summaryRow("Subject", result.subjectDisplay)
                    summaryRow("Algorithm", result.keyAlgorithmDisplayName)
                    summaryRow(
                        "SANs",
                        result.subjectAlternativeNames.isEmpty
                            ? "None"
                            : result.subjectAlternativeNames.map(\.summary).joined(separator: ", ")
                    )
                    summaryRow("Public Key SHA-256", result.publicKeySHA256Fingerprint, monospaced: true)
                    summaryRow("Generated", result.generatedAt.formatted(date: .abbreviated, time: .standard))
                }

                Text("Certificate Signing Request")
                    .font(.headline)
                ScrollView {
                    Text(result.csrPEM)
                        .font(.system(.body, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(minHeight: 160, maxHeight: 240)
                .padding(8)
                .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 6))

                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 12) {
                        csrResultButtons
                    }
                    VStack(alignment: .leading, spacing: 8) {
                        csrResultButtons
                    }
                }

                if model.unsavedPrivateKey {
                    Label("Private key not saved yet", systemImage: "exclamationmark.triangle")
                        .font(.callout)
                        .foregroundStyle(.orange)
                } else {
                    Label("Private key saved", systemImage: "checkmark.circle")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }

                Text("The private key exists only in memory. CertScribe never stores or transmits it.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(.top, 4)
        }
    }

    @ViewBuilder
    private var csrResultButtons: some View {
        Button(model.showsCopiedConfirmation ? "Copied" : "Copy CSR") {
            model.copyCSR()
        }
        Button("Save CSR…") {
            model.beginCSRExport()
        }
        Button("Save Private Key…") {
            model.beginPrivateKeyExport()
        }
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
