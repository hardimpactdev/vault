import SwiftUI
import VisionKit
import AVFoundation
import VaultCore

struct OTPScanner: View {
    let onScan: (String) -> Void
    @State private var error: String?
    #if VAULT_STUDIO
    @StudioDismiss private var dismiss
    #else
    @Environment(\.dismiss) private var dismiss
    #endif
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        NavigationStack {
            ScannerCamera { code in
                guard scenePhase == .active else { return }
                onScan(code)
                dismiss()
            } failed: { error = $0 }
            .ignoresSafeArea(edges: .bottom)
            .safeAreaInset(edge: .bottom) {
                Text(error ?? "Point the camera at the website’s authenticator QR code.")
                    .font(.callout).padding().frame(maxWidth: .infinity).background(.regularMaterial)
            }
            .navigationTitle("Scan verification code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
        }
        .privacySensitive()
        .overlay { if scenePhase != .active { Rectangle().fill(.background).ignoresSafeArea() } }
        .onChange(of: scenePhase) { _, phase in if phase == .background { dismiss() } }
    }
}

private struct ScannerCamera: UIViewControllerRepresentable {
    let scanned: (String) -> Void
    let failed: (String) -> Void

    func makeUIViewController(context: Context) -> ScannerHost {
        ScannerHost(scanned: scanned, failed: failed)
    }
    func updateUIViewController(_ controller: ScannerHost, context: Context) { controller.startIfReady() }
    static func dismantleUIViewController(_ controller: ScannerHost, coordinator: ()) {
        controller.scanner.stopScanning()
        controller.scanner.delegate = nil
    }
}

private final class ScannerHost: UIViewController, DataScannerViewControllerDelegate {
    let scanner = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])],
        qualityLevel: .balanced, recognizesMultipleItems: false, isHighFrameRateTrackingEnabled: false,
        isPinchToZoomEnabled: true, isGuidanceEnabled: true, isHighlightingEnabled: true)
    let scanned: (String) -> Void
    let failed: (String) -> Void
    private var completed = false
    private var visible = false

    init(scanned: @escaping (String) -> Void, failed: @escaping (String) -> Void) {
        self.scanned = scanned; self.failed = failed
        super.init(nibName: nil, bundle: nil)
    }
    required init?(coder: NSCoder) { fatalError("init(coder:) is not supported") }

    override func viewDidLoad() {
        super.viewDidLoad()
        addChild(scanner)
        scanner.view.frame = view.bounds
        scanner.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(scanner.view)
        scanner.didMove(toParent: self)
        scanner.delegate = self
        NotificationCenter.default.addObserver(self, selector: #selector(startIfReady),
            name: UIApplication.didBecomeActiveNotification, object: nil)
        NotificationCenter.default.addObserver(self, selector: #selector(pauseScanning),
            name: UIApplication.willResignActiveNotification, object: nil)
    }
    deinit { NotificationCenter.default.removeObserver(self) }
    @objc func startIfReady() {
        #if VAULT_STUDIO
        failed("Camera scanning is unavailable. You can enter the setup key instead.")
        return
        #else
        guard visible, viewIfLoaded?.window != nil, !completed, !scanner.isScanning,
              UIApplication.shared.applicationState == .active else { return }
        do { try scanner.startScanning() }
        catch { failed("Camera scanning is unavailable. Close scanning and try again, or enter the setup key.") }
        #endif
    }
    @objc private func pauseScanning() { scanner.stopScanning() }
    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        visible = true
        startIfReady()
    }
    override func viewWillDisappear(_ animated: Bool) {
        visible = false
        scanner.stopScanning()
        super.viewWillDisappear(animated)
    }
    func dataScanner(_ dataScanner: DataScannerViewController, didAdd addedItems: [RecognizedItem], allItems: [RecognizedItem]) {
        accept(addedItems)
    }
    func dataScanner(_ dataScanner: DataScannerViewController, didUpdate updatedItems: [RecognizedItem], allItems: [RecognizedItem]) {
        accept(updatedItems)
    }
    func dataScanner(_ dataScanner: DataScannerViewController, becameUnavailableWithError error: DataScannerViewController.ScanningUnavailable) {
        failed("Camera scanning is unavailable. You can enter the setup key instead.")
    }
    private func accept(_ items: [RecognizedItem]) {
        guard !completed, UIApplication.shared.applicationState == .active else { return }
        for item in items {
            guard case let .barcode(barcode) = item, let value = barcode.payloadStringValue else { continue }
            // Treat QR content only as input. Never open its URL or log the payload.
            guard let url = URL(string: value), let setup = try? OTPSetup(url: url) else {
                failed("This is not a supported authenticator QR code. Scan a TOTP setup code.")
                continue
            }
            completed = true
            scanner.stopScanning()
            scanned(setup.uri)
            return
        }
    }
}
