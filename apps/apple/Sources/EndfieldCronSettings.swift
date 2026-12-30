#if CN_NATIVE_SCRIPTS
import CNProfile
import Combine
import Foundation
import Observation
import SwiftUI
import UserNotifications

#if os(macOS)
import AppKit
#else
import UIKit
#endif

struct EndfieldCronTick: Sendable {
    let source: String
    let schedule: String
    let allowedGet: String?
    let date: Date
    let lastAttempt: Int64?
    let store: [String: String]
}

struct EndfieldCronNotice: Decodable, Equatable, Sendable {
    let title: String
    let subtitle: String
    let body: String

    // Ignore options and bound UTF-8 without splitting a Unicode scalar.
    var bounded: Self {
        Self(title: Self.limit(title, bytes: 128), subtitle: Self.limit(subtitle, bytes: 128),
             body: Self.limit(body, bytes: 512))
    }

    private static func limit(_ value: String, bytes: Int) -> String {
        var result = ""
        var remaining = bytes
        for scalar in value.unicodeScalars {
            remaining -= String(scalar).utf8.count
            guard remaining >= 0 else { break }
            result.unicodeScalars.append(scalar)
        }
        return result
    }
}

struct EndfieldCronReply: Decodable, Sendable {
    enum Status: String, Decodable, Sendable {
        case notDue = "not_due", alreadyAttempted = "already_attempted", completed
        case scriptError = "script_error", invalidRequest = "invalid_request"
        case invalidPolicy = "invalid_policy"
    }

    struct Effects: Decodable, Sendable {
        let writes: [String: String]
        let notifications: [EndfieldCronNotice]
    }

    let status: Status
    let attemptedMinute: Int64?
    let effects: Effects?
    var reason: String? = nil

    private enum CodingKeys: String, CodingKey {
        case status, effects, reason
        case attemptedMinute = "attempted_minute"
    }
}

private enum EndfieldCronFFI {
    private struct Request: Encodable {
        struct Input: Encodable { let store: [String: String] }
        let schedule: String
        let now: String
        let lastAttempt: Int64?
        let input: Input

        private enum CodingKeys: String, CodingKey {
            case schedule, now, input
            case lastAttempt = "last_attempt"
        }

        func encode(to encoder: Encoder) throws {
            var container = encoder.container(keyedBy: CodingKeys.self)
            try container.encode(schedule, forKey: .schedule)
            try container.encode(now, forKey: .now)
            try container.encode(lastAttempt, forKey: .lastAttempt)
            try container.encode(input, forKey: .input)
        }
    }

    static func run(_ tick: EndfieldCronTick) -> EndfieldCronReply? {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        formatter.timeZone = .autoupdatingCurrent
        let request = Request(schedule: tick.schedule, now: formatter.string(from: tick.date),
                              lastAttempt: tick.lastAttempt, input: .init(store: tick.store))
        guard let bytes = try? JSONEncoder().encode(request), bytes.count <= 256 * 1024 else { return nil }
        let source = Data(tick.source.utf8)
        let result: UnsafeMutablePointer<CChar>? = source.withUnsafeBytes { (sourceBytes: UnsafeRawBufferPointer) in
            bytes.withUnsafeBytes { (requestBytes: UnsafeRawBufferPointer) in
                guard !Task.isCancelled else { return nil }
                if let allowed = tick.allowedGet {
                    return Data(allowed.utf8).withUnsafeBytes { (url: UnsafeRawBufferPointer) in
                        cn_script_cron_get_tick_json(sourceBytes.bindMemory(to: UInt8.self).baseAddress, sourceBytes.count,
                                                     requestBytes.bindMemory(to: UInt8.self).baseAddress, requestBytes.count,
                                                     url.bindMemory(to: UInt8.self).baseAddress, url.count)
                    }
                }
                return cn_script_cron_tick_json(sourceBytes.bindMemory(to: UInt8.self).baseAddress, sourceBytes.count,
                                                requestBytes.bindMemory(to: UInt8.self).baseAddress, requestBytes.count)
            }
        }
        guard let result else { return nil }
        defer { cn_json_free(result) }
        return try? JSONDecoder().decode(EndfieldCronReply.self, from: Data(String(cString: result).utf8))
    }
}

@MainActor
@Observable
final class EndfieldCronHost {
    static let shared = EndfieldCronHost { EndfieldCronFFI.run($0) }

    enum Status: String {
        case waiting = "正在等待匹配的分钟"
        case completed = "上一次执行已完成"
        case scriptError = "上一次脚本执行失败"
        case timedOut = "脚本执行超时，本次写入和通知已丢弃"
        case sizeLimit = "脚本数据超出大小限制，本次写入和通知已丢弃"
        case invalidData = "脚本输入或结果格式无效，本次未提交"
        case storageError = "脚本存储不可用，本次未提交"
        case invalidRequest = "无法运行：请检查五字段 cron"
        case bridgeError = "无法运行：脚本宿主返回异常"
        case invalidPolicy = "地址无效，请填写完整的公网 IPv4 HTTPS 地址。"
        case storeLimit = "存储超出会话上限，已丢弃本次写入和通知"

        var halted: Bool { self == .invalidRequest || self == .invalidPolicy || self == .bridgeError }
    }

    struct Job {
        let id = UUID()
        let owner: UUID
        let source: String
        let schedule: String
        let allowedGet: String?
        var lastChecked: Int64?
        var lastAttempt: Int64?
        var store: [String: String] = [:]
        var status: Status = .waiting
    }

    private let run: @Sendable (EndfieldCronTick) async -> EndfieldCronReply?
    @ObservationIgnored private var worker: Task<EndfieldCronReply?, Never>?
    private(set) var job: Job?

    init(run: @escaping @Sendable (EndfieldCronTick) async -> EndfieldCronReply?) {
        self.run = run
    }

    static func validSource(_ source: String) -> Bool {
        source.utf8.count <= 256 * 1024 && source.contains { !$0.isWhitespace }
    }

    static func normalizedSchedule(_ schedule: String) -> String? {
        guard schedule.utf8.count <= 1024 else { return nil }
        let fields = schedule.split(whereSeparator: \.isWhitespace)
        return fields.count == 5 ? fields.joined(separator: " ") : nil
    }

    @discardableResult
    func start(owner: UUID, source: String, schedule: String, allowedGet: String? = nil) -> UUID? {
        guard job == nil, Self.validSource(source), let schedule = Self.normalizedSchedule(schedule) else { return nil }
        if let allowedGet, allowedGet.isEmpty || allowedGet.utf8.count > 8192 { return nil }
        let next = Job(owner: owner, source: source, schedule: schedule, allowedGet: allowedGet)
        job = next
        return next.id
    }

    func stop(owner: UUID) {
        guard job?.owner == owner else { return }
        job = nil
        // The blocking ABI cannot be interrupted after entry. Keep the worker slot
        // occupied until it returns, even if a replacement is started in the meantime.
        worker?.cancel()
    }

    func tick(id: UUID, now: Date, foreground: @MainActor () -> Bool, notificationsEnabled: @MainActor () -> Bool,
              deliver: @MainActor (EndfieldCronNotice) -> Void) async {
        guard !Task.isCancelled, foreground(), worker == nil,
              var current = job, current.id == id, !current.status.halted else { return }
        let minute = Int64(floor(now.timeIntervalSince1970 / 60))
        guard current.lastChecked.map({ minute > $0 }) ?? true else { return }
        current.lastChecked = minute
        job = current

        let input = EndfieldCronTick(source: current.source, schedule: current.schedule, allowedGet: current.allowedGet, date: now,
                                    lastAttempt: current.lastAttempt, store: current.store)
        let task = Task.detached(priority: .utility) { [run] in await run(input) }
        worker = task
        let reply = await task.value
        worker = nil
        guard !Task.isCancelled, foreground(), job?.id == id else { return }
        guard let reply else {
            job?.status = .bridgeError
            return
        }

        switch reply.status {
        case .notDue, .alreadyAttempted:
            break
        case .invalidPolicy:
            job?.status = .invalidPolicy
        case .invalidRequest:
            job?.status = .invalidRequest
        case .scriptError, .completed:
            guard reply.attemptedMinute == minute else {
                job?.status = .bridgeError
                return
            }
            current.lastAttempt = minute
            if reply.status == .scriptError {
                current.status = switch reply.reason {
                case "timeout": .timedOut
                case "size": .sizeLimit
                case "invalid_input", "invalid_output": .invalidData
                case "storage": .storageError
                default: .scriptError
                }
                job = current
                return
            }
            guard let effects = reply.effects else {
                current.status = .bridgeError
                job = current
                return
            }
            let merged = current.store.merging(effects.writes) { _, new in new }
            guard merged.count <= 1024, let bytes = try? JSONEncoder().encode(merged), bytes.count <= 64 * 1024 else {
                current.status = .storeLimit
                job = current
                return
            }
            current.store = merged
            current.status = .completed
            job = current  // Commit writes and attempted minute before delivering any effects.
            for notice in effects.notifications.prefix(3) {
                guard job?.id == id, foreground(), notificationsEnabled() else { break }
                deliver(notice.bounded)
            }
        }
    }
}

@MainActor
struct EndfieldCronSettingsPlane: View {
    @Environment(\.scenePhase) private var scenePhase
    @State private var owner = UUID()
    @State private var source = ""
    @State private var schedule = ""
    @State private var wantsNotices = false
    @State private var allowNetwork = false
    @State private var endpoint = ""
    @State private var noticesAuthorized = false
    @State private var permissionTask: Task<Void, Never>?
    let isSettingsSelected: @MainActor () -> Bool

    private let host = EndfieldCronHost.shared

    private var ownJob: EndfieldCronHost.Job? { host.job?.owner == owner ? host.job : nil }

    private var foreground: Bool {
        guard scenePhase == .active, isSettingsSelected() else { return false }
        #if os(macOS)
        return NSApplication.shared.isActive
        #else
        return UIApplication.shared.applicationState == .active
        #endif
    }

    private var willResignActive: Notification.Name {
        #if os(macOS)
        NSApplication.willResignActiveNotification
        #else
        UIApplication.willResignActiveNotification
        #endif
    }

    var body: some View {
        InstrumentPlane {
            InstrumentHeading(eyebrow: "LOCAL SCRIPTS", section: .scripts, title: "本地定时脚本")
            Text("仅在此页处于前台时运行。请手动输入信任的脚本；离开页面或应用失去活跃状态即停止，不会自动恢复。脚本和存储不会写入磁盘，停止即清空运行存储。")
                .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
            TextField("五字段 cron（例如 */5 * * * *）", text: $schedule)
                .textFieldStyle(.roundedBorder)
                .font(.body.monospaced())
                .autocorrectionDisabled()
                .disabled(ownJob != nil)
            Text("本地脚本文本").font(InstrumentType.text(.caption))
            TextEditor(text: $source)
                .font(.body.monospaced())
                .frame(height: 130)
                .autocorrectionDisabled()
                .accessibilityLabel("本地脚本文本")
                .disabled(ownJob != nil)
            InstrumentRule()
            Toggle("允许本次脚本访问指定地址", isOn: $allowNetwork)
                .toggleStyle(InstrumentToggleStyle())
                .disabled(ownJob != nil)
                .onChange(of: allowNetwork) { _, enabled in if !enabled { endpoint = "" } }
            if allowNetwork {
                Text("仅允许 GET 到下方公网 IPv4 地址（HTTPS / 443），不跟随重定向。请勿填写凭据。")
                    .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
                TextField("完整 HTTPS 地址（含路径）", text: $endpoint)
                    .font(.body.monospaced()).autocorrectionDisabled().disabled(ownJob != nil)
            }
            Toggle("允许本次脚本发送本地通知", isOn: Binding(
                get: { wantsNotices }, set: { setNotifications($0) }
            ))
            .toggleStyle(InstrumentToggleStyle())
            if wantsNotices {
                Text(noticesAuthorized ? "系统已授权通知" : permissionTask != nil ? "正在请求通知权限…" : "未获得系统通知权限")
                    .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
            }
            InstrumentActionRow {
                if ownJob != nil {
                    Button("停止") { stopJob() }
                        .buttonStyle(InstrumentButtonStyle())
                } else {
                    Button("启动") {
                        guard foreground else { return }
                        host.start(owner: owner, source: source, schedule: schedule, allowedGet: allowNetwork ? endpoint : nil)
                    }
                    .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                    .disabled(host.job != nil || scenePhase != .active || !EndfieldCronHost.validSource(source)
                              || (allowNetwork && (endpoint.isEmpty || endpoint.utf8.count > 8192))
                              || EndfieldCronHost.normalizedSchedule(schedule) == nil)
                }
            }
            Text(ownJob?.status.rawValue ?? (host.job == nil ? "未启动" : "另一个设置页正在运行脚本"))
                .font(InstrumentType.text(.caption)).foregroundStyle(InstrumentSecondaryInk())
        }
        .task(id: ownJob?.id) { @MainActor [id = ownJob?.id] in
            guard let id else { return }
            while !Task.isCancelled, foreground, ownJob?.id == id, ownJob?.status.halted == false {
                await host.tick(id: id, now: Date(), foreground: { foreground }, notificationsEnabled: {
                    wantsNotices && noticesAuthorized
                }, deliver: Self.deliver)
                guard !Task.isCancelled, ownJob?.id == id else { break }
                try? await Task.sleep(for: .seconds(1))
            }
            // An obsolete task must not stop a replacement owned by this same page.
            if ownJob?.id == id, !foreground { stopJob() }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active { stopJob() }
        }
        .onReceive(NotificationCenter.default.publisher(for: willResignActive)) { _ in
            stopJob()
        }
        .onChange(of: source) { _, _ in stopJob() }
        .onChange(of: schedule) { _, _ in stopJob() }
        .onDisappear { stopJob() }
    }

    private func stopJob() {
        host.stop(owner: owner)
        setNotifications(false)
        allowNetwork = false
        endpoint = ""
    }

    private func setNotifications(_ enabled: Bool) {
        permissionTask?.cancel()
        permissionTask = nil
        wantsNotices = enabled
        noticesAuthorized = false
        guard enabled else { return }
        permissionTask = Task { @MainActor in
            guard !Task.isCancelled else { return }
            let granted = (try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert])) ?? false
            guard !Task.isCancelled else { return }
            noticesAuthorized = granted
            permissionTask = nil
        }
    }

    private static func deliver(_ notice: EndfieldCronNotice) {
        let center = UNUserNotificationCenter.current()
        center.delegate = EndfieldCronForegroundNotifications.shared
        let content = UNMutableNotificationContent()
        content.title = notice.title
        content.subtitle = notice.subtitle
        content.body = notice.body
        content.categoryIdentifier = EndfieldCronForegroundNotifications.category
        let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        center.add(request, withCompletionHandler: nil)
    }
}

private final class EndfieldCronForegroundNotifications: NSObject, UNUserNotificationCenterDelegate, @unchecked Sendable {
    static let shared = EndfieldCronForegroundNotifications()
    static let category = "clashnext.local-cron"

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        notification.request.content.categoryIdentifier == Self.category ? [.banner, .list] : []
    }
}
#endif
