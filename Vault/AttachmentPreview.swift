import SwiftUI
import ImageIO
import CoreGraphics
import VaultCore

struct AttachmentPreview: View {
    let vault: VaultSession
    let item: VaultItem
    let attachment: VaultAttachment
    #if VAULT_STUDIO
    var studioData: Data? = nil
    #endif
    #if VAULT_STUDIO
    @StudioDismiss private var dismiss
    #else
    @Environment(\.dismiss) private var dismiss
    #endif
    @Environment(\.scenePhase) private var scenePhase
    @State private var text: String?
    @State private var image: PlatformImage?
    @State private var pdf: CGPDFDocument?
    @State private var page = 1
    @State private var error: String?
    @State private var loading = true

    private func clear() { text = nil; image = nil; pdf = nil }

    private func renderPage(_ document: CGPDFDocument, number: Int) -> PlatformImage? {
        guard let page = document.page(at: number) else { return nil }
        let box = page.getBoxRect(.mediaBox)
        guard box.width.isFinite, box.height.isFinite, box.width > 0, box.height > 0 else { return nil }
        let scale = min(1_200 / box.width, 1_600 / box.height)
        let size = CGSize(width: box.width * scale, height: box.height * scale)
        guard let context = CGContext(data: nil, width: Int(size.width), height: Int(size.height),
            bitsPerComponent: 8, bytesPerRow: 0, space: CGColorSpaceCreateDeviceRGB(),
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else { return nil }
        context.setFillColor(CGColor(gray: 1, alpha: 1))
        context.fill(CGRect(origin: .zero, size: size))
        context.concatenate(page.getDrawingTransform(.mediaBox, rect: CGRect(origin: .zero, size: size), rotate: 0, preserveAspectRatio: true))
        context.drawPDFPage(page)
        return context.makeImage().map(PlatformImage.make)
    }

    private func decode(_ data: Data) throws {
        let ext = (attachment.name as NSString).pathExtension.lowercased()
        if ext == "pdf" {
            guard let provider = CGDataProvider(data: data as CFData), let document = CGPDFDocument(provider),
                  !document.isEncrypted, document.numberOfPages > 0,
                  let first = renderPage(document, number: 1) else {
                throw VaultError.message("This PDF cannot be displayed. Password-protected PDFs are not supported yet.")
            }
            pdf = document; image = first
        } else if ["png", "jpg", "jpeg", "heic", "gif", "webp"].contains(ext) {
            guard let source = CGImageSourceCreateWithData(data as CFData, [kCGImageSourceShouldCache: false] as CFDictionary),
                  let thumbnail = CGImageSourceCreateThumbnailAtIndex(source, 0, [
                    kCGImageSourceCreateThumbnailFromImageAlways: true,
                    kCGImageSourceCreateThumbnailWithTransform: true,
                    kCGImageSourceThumbnailMaxPixelSize: 1_600,
                    kCGImageSourceShouldCache: false
                  ] as CFDictionary) else { throw VaultError.message("This image cannot be displayed.") }
            image = PlatformImage.make(thumbnail)
        } else if ["txt", "md", "csv", "json", "log", "yaml", "yml", "xml"].contains(ext),
                  data.count <= 1_024 * 1_024, let value = String(data: data, encoding: .utf8) {
            text = value
        } else {
            throw VaultError.message("Preview supports PDFs, images, and UTF-8 text up to 1 MB. Other file types cannot be opened yet without exporting a decrypted file.")
        }
    }

    var body: some View {
        NavigationStack {
            Group {
                if loading { ProgressView("Opening attachment…") }
                else if let error { ContentUnavailableView("Cannot open attachment", systemImage: "doc", description: Text(error)) }
                else if let text { ScrollView { Text(verbatim: text).font(.body.monospaced()).frame(maxWidth: .infinity, alignment: .leading).padding() } }
                else if let image {
                    VStack {
                        ScrollView { Image(platformImage: image).resizable().scaledToFit().padding() }
                        if let pdf {
                            HStack {
                                Button("Previous") { page -= 1; self.image = renderPage(pdf, number: page) }.disabled(page <= 1)
                                Spacer()
                                Text("\(page) / \(pdf.numberOfPages)")
                                Spacer()
                                Button("Next") { page += 1; self.image = renderPage(pdf, number: page) }.disabled(page >= pdf.numberOfPages)
                            }.padding()
                        }
                    }
                }
            }
            .navigationTitle(attachment.name).inlineTitle()
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { clear(); dismiss() }.keyboardShortcut(.cancelAction) } }
        }
        .task {
            defer { loading = false }
            do {
                #if VAULT_STUDIO
                if let studioData { try decode(studioData); return }
                #endif
                let data = try await vault.readAttachment(itemID: item.id, attachmentID: attachment.id)
                try Task.checkCancellation()
                guard vault.canReveal(item), scenePhase == .active else { return }
                try decode(data)
            } catch is CancellationError { }
            catch { self.error = (error as? VaultError)?.localizedDescription ?? "The attachment could not be opened." }
        }
        .onChange(of: vault.canReveal(item)) { _, allowed in if !allowed { clear(); dismiss() } }
        .onChange(of: scenePhase) { _, phase in if phase == .background { clear(); dismiss() } }
        .onDisappear { clear() }
        .overlay { if scenePhase != .active { Rectangle().fill(.background).ignoresSafeArea() } }
        .privacySensitive()
    }
}
