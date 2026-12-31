import SwiftUI

@MainActor @Observable
final class LocalCertificateModel {
    let vault: LocalCertificateVault
    private(set) var state: LocalCertificateState?
    private(set) var review: LocalCertificateReview?
    private(set) var task: Task<Void, Never>?

    init(vault: LocalCertificateVault = .shared) { self.vault = vault }

    func refresh() { start(nil) }

    func beginReview() {
        guard review == nil, let change = state?.change else { return }
        review = LocalCertificateReview(change: change)
    }

    func cancelReview() { review = nil }

    func confirm(_ displayed: LocalCertificateReview) {
        guard review == displayed else { return }
        guard displayed.valid(at: .now) else {
            review = nil
            state = .expired
            return
        }
        start(displayed)
    }

    func reset() {
        task?.cancel()
        task = nil
        state = nil
        review = nil
    }

    private func start(_ displayed: LocalCertificateReview?) {
        guard task == nil else { return }
        review = nil
        state = nil
        task = Task {
            let result = await vault.perform(displayed)
            guard !Task.isCancelled else { return }
            state = result
            task = nil
        }
    }
}

@MainActor
struct LocalCertificatePlane: View {
    @State private var model = LocalCertificateModel()
    @Environment(\.scenePhase) private var phase

    var body: some View {
        InstrumentPlane {
            InstrumentHeading(eyebrow: "LOCAL CERTIFICATE", section: .mitm, title: "本机证书")
            Text("证书仅保存在本机，不会安装到系统或启用流量解密。撤销不会移除系统中已有的信任。")
                .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
            if model.task != nil {
                Text("正在处理。停止等待不会回滚已提交的操作，请刷新核对。")
                Button("停止等待") { model.reset() }.buttonStyle(InstrumentButtonStyle())
            } else {
                // Keep actions anchored as fingerprint and protection details appear below them.
                InstrumentActionRow {
                    Button("刷新状态") { model.refresh() }
                        .accessibilityIdentifier(model.vault.temporaryRoot == nil ? "local-ca-refresh" : "local-ca-test-refresh")
                    if let change = model.state?.change {
                        switch change {
                        case .create:
                            Button("创建本机证书") { model.beginReview() }.accessibilityIdentifier("local-ca-create")
                        case .revoke:
                            Button("撤销本机证书", role: .destructive) { model.beginReview() }.accessibilityIdentifier("local-ca-revoke")
                        }
                    }
                }.buttonStyle(InstrumentButtonStyle())
                if let state = model.state { details(state) }
            }
        }
        .sheet(item: Binding(get: { model.review }, set: { if $0 == nil { model.cancelReview() } })) { review in
            ScrollView {
                InstrumentPlane {
                    InstrumentHeading(eyebrow: "LOCAL CERTIFICATE", section: .mitm, title: "确认本机证书操作")
                    confirmation(review)
                }.padding()
            }
            #if os(macOS)
            .frame(width: 460, height: 360)
            #endif
        }
        .onDisappear { model.reset() }
        .onChange(of: phase) { _, phase in if phase != .active { model.reset() } }
    }

    @ViewBuilder private func details(_ state: LocalCertificateState) -> some View {
        switch state {
        case .uninitialized: Text("尚未创建本机证书。")
        case .ready(let hash, let protected, let valid, let unconfirmed):
            LabeledContent("私钥保护", value: protected ? "已保护" : "未保护")
                .accessibilityIdentifier("local-ca-protection")
            LabeledContent("证书身份", value: valid ? "校验通过" : "校验失败")
            if unconfirmed || !protected || !valid {
                Label(unconfirmed ? "创建未确认。请勿信任此证书，请核对当前指纹后撤销。" : "请勿信任此证书。建议核对指纹后撤销。",
                      systemImage: "exclamationmark.triangle").bold()
                    .accessibilityIdentifier("local-ca-warning")
            }
            fingerprint(hash, title: "SHA-256 指纹")
        case .revoked(let hash):
            Text("本机证书已撤销。").accessibilityIdentifier("local-ca-revoked")
            if let hash { fingerprint(hash, title: "上次撤销的 SHA-256 指纹") }
            else { Text("缺少上次撤销的指纹，无法重新创建。") }
        case .conflict: Text("证书状态已变化。请刷新并重新核对指纹。")
        case .expired: Text("确认已过期，未执行更改。请刷新状态并重新核对。")
        case .busy: Text("证书正在使用中，请稍后刷新。")
        case .unavailable: Text("无法确认本机证书状态，请稍后刷新。")
        }
    }

    private func fingerprint(_ hash: String, title: String, identifier: String = "local-ca-fingerprint") -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
            Text(verbatim: hash).font(.body.monospaced()).fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier(identifier)
        }
    }

    @ViewBuilder private func confirmation(_ review: LocalCertificateReview) -> some View {
        InstrumentRule()
        Text("本次确认 60 秒内有效。离开应用后需重新核对。")
            .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
            .accessibilityIdentifier("local-ca-review-window")
        switch review.change {
        case .create(let previous):
            if let previous { fingerprint(previous, title: "上次撤销的 SHA-256 指纹", identifier: "local-ca-review-fingerprint") }
            Text("确认在本机生成新证书和私钥？不会安装证书，也不会启用流量解密。")
        case .revoke(let hash):
            fingerprint(hash, title: "即将撤销的 SHA-256 指纹", identifier: "local-ca-review-fingerprint")
            Text("请核对上方完整指纹。确认撤销该证书？此操作无法撤回，也不会移除系统信任。")
        }
        InstrumentActionRow {
            Button("取消", role: .cancel) { model.cancelReview() }.accessibilityIdentifier("local-ca-cancel")
            switch review.change {
            case .create:
                Button("确认创建") { model.confirm(review) }.accessibilityIdentifier("local-ca-confirm-create")
            case .revoke:
                Button("确认撤销", role: .destructive) { model.confirm(review) }.accessibilityIdentifier("local-ca-confirm-revoke")
            }
        }.buttonStyle(InstrumentButtonStyle())
    }
}
