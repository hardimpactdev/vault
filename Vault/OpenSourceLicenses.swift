import SwiftUI
import DesignKit

struct OpenSourceLicensesRow: View {
    @State private var presented = false

    var body: some View {
        KitGroup {
            KitActionRow("Open Source Licenses", icon: .info) { presented = true }
        }
        .sheet(isPresented: $presented) { OpenSourceLicenses() }
    }
}

struct OpenSourceLicenses: View {
    @Environment(\.dismiss) private var dismiss

    private enum Document: String, CaseIterable {
        case notices = "Notices"
        case license = "GPL v3"
        case source = "Source"

        var filename: String {
            switch self {
            case .notices: "THIRD_PARTY_NOTICES.md"
            case .license: "LICENSE"
            case .source: "GPL-SOURCE-OFFER.md"
            }
        }

        func paragraphs() -> [String] {
            guard let url = Bundle.main.url(forResource: filename, withExtension: nil),
                  let text = try? String(contentsOf: url, encoding: .utf8) else {
                return ["Could not load \(filename)."]
            }
            guard self != .license else { return text.components(separatedBy: "\n\n") }
            var inCode = false
            var lines: [String] = []
            for line in text.components(separatedBy: "\n") {
                if line.hasPrefix("```") {
                    inCode.toggle()
                } else if inCode || line.hasPrefix("- ") || line.hasPrefix("  ") || line.isEmpty {
                    lines.append(line)
                } else if let last = lines.last, !last.isEmpty && !last.hasPrefix("#") {
                    lines[lines.count - 1] += " " + line
                } else {
                    lines.append(line)
                }
            }
            return lines.joined(separator: "\n").components(separatedBy: "\n\n")
        }
    }

    @State private var document = Document.notices

    var body: some View {
        #if os(macOS)
        KitSheet("Open Source Licenses") {
            introduction
            contents
        } actions: {
            Button("Done") { dismiss() }.buttonStyle(.kitSecondary).keyboardShortcut(.cancelAction)
        }
        .frame(width: 560, height: 540)
        .kitAppearance()
        #else
        NavigationStack {
            VStack(alignment: .leading, spacing: 12) {
                introduction
                ScrollView { contents }.id(document)
            }
            .padding(Kit.columnMargin)
            .background(Color.kitContent)
            .navigationTitle("Open Source Licenses")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
        }
        #endif
    }

    @ViewBuilder private var introduction: some View {
        Text("Vault is free software under the GNU General Public License, version 3. It comes without warranty.")
        Link("View source on GitHub", destination: URL(string: "https://github.com/hardimpactdev/vault")!)
        Picker("Document", selection: $document) {
            ForEach(Document.allCases, id: \.self) { Text($0.rawValue).tag($0) }
        }
        .pickerStyle(.segmented)
        .labelsHidden()
    }

    private var contents: some View {
        let paragraphs = document.paragraphs()
        return LazyVStack(alignment: .leading, spacing: 12) {
            ForEach(paragraphs.indices, id: \.self) { index in
                let paragraph = paragraphs[index]
                if paragraph.hasPrefix("#") {
                    Text(String(paragraph.drop(while: { $0 == "#" || $0 == " " }))).font(.headline)
                } else {
                    Text(verbatim: paragraph)
                }
            }
        }
        .textSelection(.enabled)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}
