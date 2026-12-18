import CNProfile
import CryptoKit
import Foundation
import SwiftUI

struct ProfileSyncRequest: Encodable, Sendable {
    enum Action: String, Encodable, Sendable { case status, push, pull }
    var action = Action.status
    var provider = "webdav"
    var endpoint = ""
    var username = ""
    var secret = ""
    var password = ""
    var region = ""
    var bucket = ""
    var key = ""
    var path_style = false

    var ready: Bool {
        guard let url = URLComponents(string: endpoint), url.scheme == "https", !(url.host ?? "").isEmpty,
              url.user == nil, url.password == nil, url.query == nil, url.fragment == nil,
              !username.isEmpty, !secret.isEmpty, !password.isEmpty else { return false }
        if provider == "webdav" { return url.path.count > 1 }
        return provider == "s3" && (url.path.isEmpty || url.path == "/") && !region.isEmpty
            && !bucket.isEmpty && !key.isEmpty && !key.contains("?") && !key.contains("#")
    }

    func slot(profile: String) throws -> String {
        let identity = [profile, provider, endpoint, username] + (provider == "s3" ? [region, bucket, key, String(path_style)] : [])
        return SHA256.hash(data: try JSONEncoder().encode(identity)).map { String(format: "%02x", $0) }.joined()
    }
}

enum ProfileSync {
    enum Failure: Error { case invalid }
    enum Status: String, Decodable, Sendable {
        case unchanged, localChanged = "local_changed", remoteChanged = "remote_changed", conflict, pushed, pulled
        var label: String {
            switch self {
            case .unchanged: "无变化"
            case .localChanged: "本地有变化"
            case .remoteChanged: "远端有变化"
            case .conflict: "版本冲突，未覆盖配置。"
            case .pushed: "已推送"
            case .pulled: "已拉取，待审阅。"
            }
        }
    }
    struct Review: Sendable {
        let profile: InspectedProfile
        let diff: ProfileDiffV2?
        let selectionSourceID: String
        let baseline: URL
        let previous: Data?
        let next: Data

        func commit() throws {
            guard try ProfileSync.readBaseline(baseline) == previous else { throw Failure.invalid }
            try next.write(to: baseline, options: .atomic)
        }
    }
    private static func readBaseline(_ url: URL) throws -> Data? {
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        guard attrs[.type] as? FileAttributeType == .typeRegular,
              let size = attrs[.size] as? NSNumber, size.intValue <= 65536 else { throw Failure.invalid }
        return try Data(contentsOf: url)
    }

    private static func privateDirectory(_ url: URL) throws {
        let fm = FileManager.default
        try fm.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let attrs = try fm.attributesOfItem(atPath: url.path)
        guard attrs[.type] as? FileAttributeType == .typeDirectory,
              attrs[.posixPermissions] as? Int == 0o700 else { throw Failure.invalid }
    }

    static func run(_ request: ProfileSyncRequest, profileID: String, base: InspectedProfile?) throws -> (Status, Review?) {
        struct Response: Decodable { let status: Status }
        guard request.ready, request.action != .push || base != nil else { throw Failure.invalid }
        let payload = try JSONEncoder().encode(request)
        guard payload.count <= 65536 else { throw Failure.invalid }
        let fm = FileManager.default
        let support = try fm.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        var root = support.appendingPathComponent("ClashNext.ProfileSync", isDirectory: true)
        try privateDirectory(root)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try root.setResourceValues(values)
        let directory = root.appendingPathComponent(try request.slot(profile: profileID), isDirectory: true)
        try privateDirectory(directory)
        let baseline = directory.appendingPathComponent("profile.yaml.sync.json")
        let previous = try readBaseline(baseline)
        // Keep Rust's plaintext, backups and tentative ETag isolated until review.
        let stage = directory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try privateDirectory(stage)
        defer { try? fm.removeItem(at: stage) }
        let file = stage.appendingPathComponent("profile.yaml")
        let state = stage.appendingPathComponent("profile.yaml.sync.json")
        try previous?.write(to: state, options: .withoutOverwriting)
        if previous != nil || request.action == .push {
            try base?.bytes.write(to: file, options: .withoutOverwriting)
        }
        let ptr = Array(stage.path.utf8).withUnsafeBufferPointer { dir in
            payload.withUnsafeBytes { raw in
                cn_profile_sync_json(dir.baseAddress, dir.count, raw.bindMemory(to: UInt8.self).baseAddress, raw.count)
            }
        }
        guard let ptr else { throw Failure.invalid }
        defer { cn_json_free(ptr) }
        let count = strnlen(ptr, 1024)
        guard count < 1024 else { throw Failure.invalid }
        let status = try JSONDecoder().decode(Response.self, from: Data(bytes: ptr, count: count)).status
        if status == .conflict || request.action == .status { return (status, nil) }
        guard let next = try readBaseline(state) else { throw Failure.invalid }
        if request.action == .push {
            guard status == .pushed || status == .unchanged, try readBaseline(baseline) == previous else { throw Failure.invalid }
            try next.write(to: baseline, options: .atomic)
            return (status, nil)
        }
        guard status == .pulled else { throw Failure.invalid }
        let bytes = try ProfileInspector.readFile(at: file).0
        let profile = try ProfileInspector.inspectBytes(bytes, sourceName: "同步 · profile.yaml", format: .clash, cnrbOutputURL: nil)
        let diff = try base.map {
            try ProfileInspector.diffProfiles(oldData: $0.bytes, oldFormat: .clash, newData: bytes, newFormat: .clash)
        }
        return (status, Review(profile: profile, diff: diff, selectionSourceID: try request.slot(profile: "remote"),
                               baseline: baseline, previous: previous, next: next))
    }
}

@MainActor
struct ProfileSyncPlane: View {
    let store: ClashNextStore
    @State private var request = ProfileSyncRequest()
    @State private var expanded = false
    @State private var confirmPush = false

    var body: some View {
        InstrumentPlane {
            InstrumentHeading(eyebrow: "MANUAL SYNC", title: "配置同步")
            DisclosureGroup("WebDAV / S3", isExpanded: $expanded) {
                VStack(alignment: .leading, spacing: 10) {
                    Picker("存储服务", selection: $request.provider) {
                        Text("WebDAV").tag("webdav")
                        Text("S3").tag("s3")
                    }.pickerStyle(.segmented)
                    TextField(request.provider == "s3" ? "HTTPS 服务地址" : "HTTPS 文件地址", text: $request.endpoint)
                    if request.provider == "s3" {
                        TextField("区域", text: $request.region)
                        TextField("存储桶", text: $request.bucket)
                        TextField("对象键", text: $request.key)
                        Toggle("路径式寻址", isOn: $request.path_style).toggleStyle(InstrumentToggleStyle())
                    }
                    SecureField(request.provider == "s3" ? "Access Key ID" : "用户名", text: $request.username)
                    SecureField(request.provider == "s3" ? "Secret Access Key" : "服务密码", text: $request.secret)
                    SecureField("同步加密口令", text: $request.password)
                    InstrumentActionRow {
                        Button("状态") { perform(.status) }
                        Button("推送") { confirmPush = true }.disabled(store.currentProfile == nil)
                        Button("拉取") { perform(.pull) }
                    }
                    .buttonStyle(InstrumentButtonStyle())
                    .disabled(!request.ready || !store.canSyncProfile)
                }
                .privacySensitive().autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .disabled(store.isCheckingProfile || store.syncReview != nil)
            }
            .accessibilityIdentifier("manual-profile-sync")
            if let message = store.syncMessage { Text(message).font(.caption) }
            if let review = store.syncReview {
                InstrumentRule()
                Text("远端配置 · 离线审阅").font(.headline)
                if let diff = review.diff {
                    Text("节点 +\(diff.nodes?.added.count ?? 0) / −\(diff.nodes?.removed.count ?? 0) · 规则 \(diff.rules?.old_count ?? 0) → \(diff.rules?.new_count ?? 0)")
                }
                ScrollView([.vertical, .horizontal]) {
                    Text(verbatim: String(decoding: review.profile.bytes, as: UTF8.self)).font(.caption.monospaced()).privacySensitive()
                }.frame(height: 180)
                InstrumentActionRow {
                    Button("离线应用") { Task { await store.acceptSyncReview() } }.disabled(!store.canAcceptSyncReview)
                    Button("放弃") { store.discardSyncReview() }
                }.buttonStyle(InstrumentButtonStyle()).disabled(store.isCheckingProfile)
            } else if !store.canSyncProfile && !store.isCheckingProfile {
                Text("仅限离线、无待处理编辑的 Clash 配置。示例配置不可同步。") .font(.caption)
            }
        }
        .confirmationDialog("推送当前配置到远端？", isPresented: $confirmPush, titleVisibility: .visible) {
            Button("推送") { perform(.push) }
            Button("取消", role: .cancel) {}
        }
        .onChange(of: request.provider) { _, _ in clearCredentials() }
        .onDisappear { clearCredentials() }
    }

    private func clearCredentials() {
        request.username = ""
        request.password = ""
        request.secret = ""
    }

    private func perform(_ action: ProfileSyncRequest.Action) {
        var snapshot = request
        snapshot.action = action
        Task { [snapshot] in await store.syncProfile(snapshot) }
    }
}
