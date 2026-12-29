#if os(iOS)
import AVFoundation
import PhotosUI
import SwiftUI
import Vision
import VisionKit

enum PortableImportSource: String, Identifiable {
    case qr = "扫描二维码", link = "从链接导入", clipboard = "从剪贴板导入", starter = "使用入门模板"
    var id: Self { self }
}

struct PortableImport: View {
    let store: ClashNextStore
    let source: PortableImportSource
    let added: () -> Void
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @Environment(\.colorScheme) private var scheme
    @State private var address = ""
    @State private var name = ""
    @State private var showHost = false
    @State private var profile: Data?
    @State private var message = ""
    @State private var scanning = false
    @State private var photo: PhotosPickerItem?
    @State private var reading = false
    @State private var busy = false
    @State private var link = false

    private static let starter = """
    mode: rule
    allow-lan: false
    proxies: []
    proxy-groups: []
    rules:
      - DOMAIN-SUFFIX,doubleclick.net,REJECT
      - DOMAIN-SUFFIX,googlesyndication.com,REJECT
      - DOMAIN-SUFFIX,googleadservices.com,REJECT
      - DOMAIN-SUFFIX,adservice.google.com,REJECT
      - DOMAIN-SUFFIX,ads.yahoo.com,REJECT
      - MATCH,DIRECT
    """

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        VStack(alignment: .leading, spacing: 14) {
            PortableSectionTitle(en: "IMPORT", title: source.rawValue, section: .profiles)
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if source == .starter {
                        Text("此模板没有代理节点。连接后，规则模式会拦截以下广告域名及其子域名，其余流量全部直连。")
                            .font(InstrumentType.text(.subheadline).bold())
                        Text(verbatim: Self.starter).font(.footnote.monospaced()).textSelection(.enabled)
                        importButton(Data(Self.starter.utf8), name: "入门模板.yaml")
                    } else if link || source == .link {
                        addressForm
                    } else if let profile {
                        let format = ProfileFormat.infer(from: URL(fileURLWithPath: source.rawValue), data: profile)
                        Text("配置文本 │ \(format.label) │ \(profile.count) 字节").font(InstrumentType.text(.headline))
                        Text("只导入可信来源的配置。将先在本机校验，替换现有配置前可以查看差异。")
                        importButton(profile, name: source == .qr ? "二维码配置" : "剪贴板配置")
                    } else if source == .qr {
                        scanner
                    } else if !message.isEmpty {
                        Button("重新读取剪贴板") { receive(UIPasteboard.general.string) }
                            .buttonStyle(PortablePillStyle())
                    }
                    if !message.isEmpty {
                        Text(message).font(InstrumentType.text(.callout)).accessibilityIdentifier("profile-import-feedback")
                    }
                    if busy || reading { ProgressView(busy ? "正在校验并导入…" : "正在识别二维码…") }
                }.frame(maxWidth: .infinity, alignment: .leading).disabled(busy)
            }
            Button("取消") { dismiss() }.buttonStyle(PortablePillStyle(expands: true))
                .disabled(busy).keyboardShortcut(.cancelAction)
        }
        .padding(16).background(palette.canvas).privacySensitive().opacity(phase == .active ? 1 : 0)
        .interactiveDismissDisabled(busy)
        .task {
            switch source {
            case .clipboard: receive(UIPasteboard.general.string)
            case .qr: await startCamera()
            case .link, .starter: break
            }
        }
        .onChange(of: phase) { _, next in
            if next == .background { clear(); dismiss() }
        }
        .onDisappear { clear() }
    }

    private func clear() {
        scanning = false
        address = ""
        name = ""
        showHost = false
        profile = nil
        photo = nil
    }

    private var addressForm: some View {
        let library = store.subscriptions
        return VStack(alignment: .leading, spacing: 12) {
            Text("订阅或配置文件的链接").font(InstrumentType.text(.headline))
            SecureField("https://", text: $address)
                .font(.body.monospaced())
                .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                .instrumentField().accessibilityLabel("HTTPS 配置地址").accessibilityIdentifier("profile-import-address")
                .onChange(of: address) { _, _ in showHost = false }
            if let host = try? SubscriptionDownload.address(address).host {
                Button(showHost ? "隐藏来源主机" : "查看来源主机") { showHost.toggle() }
                    .buttonStyle(PortablePillStyle(small: true))
                if showHost { LabeledContent("来源主机") { Text.endpoint(host) } }
            }
            TextField("订阅名称（可选）", text: $name).autocorrectionDisabled().instrumentField()
                .accessibilityIdentifier("profile-import-name")
            Text("名称将保存在本机，请勿包含账号或密钥。").font(InstrumentType.text(.footnote))
            Text("只接受 HTTPS。地址保存在本机钥匙串；钥匙串不可用时仅在本次前台保留。添加后在订阅页手动刷新并审阅，不会自动连接。")
                .font(InstrumentType.text(.footnote)).foregroundStyle(InstrumentSecondaryInk())
            Button("导入订阅") {
                let text = address
                let title = name
                busy = true
                Task {
                    let accepted = await library.add(text, name: title)
                    busy = false
                    if accepted { clear(); added(); dismiss() }
                    else { message = library.notice }
                }
            }.buttonStyle(PortablePillStyle(primary: true, expands: true))
                .disabled(address.isEmpty || !library.canManage || store.isCheckingProfile)
                .accessibilityIdentifier("profile-import-add")
            if !library.loaded {
                Text(library.notice).font(InstrumentType.text(.footnote))
                Button("重新载入") { library.reload() }.buttonStyle(PortablePillStyle(small: true))
            }
        }
    }

    @ViewBuilder private func importButton(_ bytes: Data, name: String) -> some View {
        Text("仅导入，不会自动连接。").font(InstrumentType.text(.footnote)).foregroundStyle(InstrumentSecondaryInk())
        if !store.canImportProfile { Text("请先完成当前操作，并断开系统隧道、关闭按需连接。") }
        Button("确认导入") {
            busy = true
            Task {
                await store.importProfileBytes(bytes, sourceName: name)
                busy = false
                if let error = store.errorBanner { message = error }
                else { dismiss() }
            }
        }.buttonStyle(PortablePillStyle(primary: true, expands: true)).disabled(!store.canImportProfile)
            .accessibilityIdentifier("profile-import-confirm")
    }

    private func receive(_ text: String?) {
        scanning = false
        guard let text, !text.isEmpty else {
            message = source == .qr ? "没有识别到文本二维码。" : "无法读取剪贴板文本。请复制 HTTPS 链接或配置文本，再允许粘贴。"
            return
        }
        guard text.utf8.count <= SubscriptionDownload.limit else { message = SubscriptionProblem.size.message; return }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { message = "未找到链接或配置文本。"; return }
        message = ""
        if !trimmed.contains(where: \.isNewline), let separator = trimmed.range(of: "://"),
           trimmed[..<separator.lowerBound].allSatisfy({ $0.isLetter || $0.isNumber || "+-.".contains($0) }) {
            link = true
            if (try? SubscriptionDownload.address(trimmed)) != nil { address = trimmed }
            else { message = SubscriptionProblem.address.message }
        } else {
            profile = Data(text.utf8)
        }
    }

    private var scanner: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("扫描 HTTPS 订阅链接或配置文本。识别后需确认才会导入。")
            if scanning {
                PortableQRScanner { result in
                    guard scanning, !reading else { return }
                    if let result { receive(result) }
                    else { scanning = false; message = "相机暂不可用。请重新扫描或从照片识别。" }
                }.frame(height: 300)
            } else {
                Button("重新扫描") { Task { await startCamera() } }.buttonStyle(PortablePillStyle())
            }
            PhotosPicker(selection: $photo, matching: .images) { Text("从照片识别二维码") }
                .buttonStyle(PortablePillStyle()).disabled(reading)
                .task(id: photo) {
                    guard let photo else { return }
                    reading = true
                    scanning = false
                    defer { reading = false; self.photo = nil }
                    guard let data = try? await photo.loadTransferable(type: Data.self), !Task.isCancelled else {
                        message = "未能读取照片，请选择其他照片。"
                        return
                    }
                    let result = await Task.detached(priority: .userInitiated) {
                        let request = VNDetectBarcodesRequest()
                        request.symbologies = [.qr]
                        try? VNImageRequestHandler(data: data, options: [:]).perform([request])
                        return request.results?.compactMap(\.payloadStringValue)
                    }.value
                    guard !Task.isCancelled else { return }
                    guard let result, result.count == 1 else { message = "请选择只含一个清晰二维码的照片。"; return }
                    receive(result.first)
                }
        }.font(InstrumentType.text(.subheadline))
    }

    private func startCamera() async {
        guard DataScannerViewController.isSupported else {
            message = "此设备不支持相机扫码，可从照片识别。"
            return
        }
        guard await AVCaptureDevice.requestAccess(for: .video) else {
            message = "请在系统设置中允许访问相机，或从照片识别。"
            return
        }
        guard !Task.isCancelled, DataScannerViewController.isAvailable else {
            message = "相机暂不可用，可从照片识别。"
            return
        }
        message = ""
        scanning = true
    }
}

private struct PortableQRScanner: UIViewControllerRepresentable {
    let complete: @MainActor (String?) -> Void

    @MainActor final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        let complete: @MainActor (String?) -> Void
        init(complete: @escaping @MainActor (String?) -> Void) { self.complete = complete }

        func dataScanner(_ scanner: DataScannerViewController, didAdd addedItems: [RecognizedItem], allItems: [RecognizedItem]) {
            guard let item = addedItems.first, case .barcode(let code) = item, let value = code.payloadStringValue else { return }
            scanner.stopScanning()
            complete(value)
        }

        func dataScanner(_ scanner: DataScannerViewController, becameUnavailableWithError error: DataScannerViewController.ScanningUnavailable) {
            complete(nil)
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator(complete: complete) }

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])], recognizesMultipleItems: false)
        scanner.delegate = context.coordinator
        Task { @MainActor [weak scanner] in
            guard let scanner, scanner.delegate != nil else { return }
            do { try scanner.startScanning() } catch { complete(nil) }
        }
        return scanner
    }

    func updateUIViewController(_ scanner: DataScannerViewController, context: Context) {}
    static func dismantleUIViewController(_ scanner: DataScannerViewController, coordinator: Coordinator) {
        scanner.delegate = nil
        scanner.stopScanning()
    }
}
#endif
