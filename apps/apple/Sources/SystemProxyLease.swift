// System proxy lease for the macOS Direct Edition.
//
// Same contract as the Windows and Linux leases: journal the user's settings,
// point HTTP/HTTPS/SOCKS of the primary network service at 127.0.0.1:<port>,
// and on release restore the journal only if the values are still ours.
// A journal left by a crash is restored on next launch.
#if os(macOS) && CN_MACOS_DIRECT
import AppKit
import Darwin
import Foundation
import Security
import SystemConfiguration

struct ProxySettings: Codable, Equatable, Sendable {
    struct Endpoint: Codable, Equatable, Sendable {
        var enabled: Int?
        var host: String?
        var port: Int?
    }

    let serviceID: String
    var http = Endpoint()
    var https = Endpoint()
    var socks = Endpoint()
    var exceptionsList: [String]?

    func installing(_ port: UInt16) -> Self {
        var result = self
        let loopback = Endpoint(enabled: 1, host: "127.0.0.1", port: Int(port))
        result.http = loopback
        result.https = loopback
        result.socks = loopback
        return result // Keep the user's bypass list, including absent vs. empty.
    }
}

enum ReleaseOutcome: Equatable, Sendable { case clean, restored, skipped }

enum ProxyLeaseError: Error, Equatable, LocalizedError {
    case invalidPort, busy, stale, badJournal, noService, unsupported, verification, terminating
    case authorization(OSStatus), preferences(Int32), file(Int32)

    var errorDescription: String? {
        switch self {
        case .invalidPort: return "本地端口不能为 0。"
        case .busy: return "系统代理租约正在使用。"
        case .stale: return "请先恢复上次的系统代理租约。"
        case .badJournal: return "系统代理日志不完整，已保留原文件。"
        case .noService: return "找不到当前网络服务或它的代理设置。"
        case .unsupported: return "代理配置格式不受支持，未覆盖原值。"
        case .verification: return "代理设置写入后校验失败。"
        case .terminating: return "应用正在退出。"
        case .authorization(let code): return "系统授权失败（\(code)）。"
        case .preferences(let code): return "网络偏好设置操作失败（\(code)）。"
        case .file(let code): return "无法锁定系统代理日志（errno \(code)）。"
        }
    }
}

enum ProxyMutation { case keep, reapply, set(ProxySettings) }

/// Reads and writes the proxy settings of one network service. A lease decision runs
/// inside `transact` under one preferences lock, so check-then-write is atomic.
@MainActor
protocol ProxyStore: AnyObject {
    func transact(serviceID: String?, _ decide: (ProxySettings) throws -> ProxyMutation) throws
}

extension ProxyStore {
    func read() throws -> ProxySettings {
        var snapshot: ProxySettings?
        try transact(serviceID: nil) { snapshot = $0; return .keep }
        guard let snapshot else { throw ProxyLeaseError.noService }
        return snapshot
    }

    func write(_ settings: ProxySettings) throws {
        try transact(serviceID: settings.serviceID) { _ in .set(settings) }
    }
}

@MainActor
final class InMemoryProxyStore: ProxyStore {
    private var primary: String
    private var services: [String: ProxySettings]
    private(set) var writes = 0
    var failAfterNextWrite = false

    init(_ initial: ProxySettings = ProxySettings(serviceID: "memory")) {
        primary = initial.serviceID
        services = [initial.serviceID: initial]
    }

    func selectPrimary(_ settings: ProxySettings) {
        primary = settings.serviceID
        services[primary] = settings
    }

    func snapshot(_ id: String) -> ProxySettings? { services[id] }

    func transact(serviceID: String?, _ decide: (ProxySettings) throws -> ProxyMutation) throws {
        let id = serviceID ?? primary
        guard let current = services[id] else { throw ProxyLeaseError.noService }
        if case .set(let next) = try decide(current) {
            guard next.serviceID == id else { throw ProxyLeaseError.noService }
            services[id] = next
            writes += 1
            if failAfterNextWrite {
                failAfterNextWrite = false
                throw ProxyLeaseError.verification
            }
        }
    }
}

/// SystemConfiguration-backed store. Writing requires authorization; macOS shows the
/// administrator prompt when the rights are not already granted.
@MainActor
final class SCProxyStore: ProxyStore {
    private func primaryID() throws -> String {
        guard let dynamic = SCDynamicStoreCreate(nil, "ClashNext" as CFString, nil, nil),
              let global = SCDynamicStoreCopyValue(dynamic, "State:/Network/Global/IPv4" as CFString)
                as? [String: Any],
              let id = global["PrimaryService"] as? String, !id.isEmpty else {
            throw ProxyLeaseError.noService
        }
        return id
    }

    private func proxies(_ prefs: SCPreferences, id: String) throws -> SCNetworkProtocol {
        guard let services = SCNetworkServiceCopyAll(prefs) as? [SCNetworkService],
              let service = services.first(where: { (SCNetworkServiceGetServiceID($0) as String?) == id }),
              let proto = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies)
        else { throw ProxyLeaseError.noService }
        return proto
    }

    private func dictionary(_ proto: SCNetworkProtocol) throws -> [String: Any] {
        guard let raw = SCNetworkProtocolGetConfiguration(proto) else { return [:] }
        guard let result = raw as? [String: Any] else { throw ProxyLeaseError.unsupported }
        return result
    }

    private func decode(_ raw: [String: Any], id: String) throws -> ProxySettings {
        func field<T>(_ key: String) throws -> T? {
            guard let value = raw[key] else { return nil }
            guard let typed = value as? T else { throw ProxyLeaseError.unsupported }
            return typed
        }
        func endpoint(_ name: String) throws -> ProxySettings.Endpoint {
            try .init(enabled: field(name + "Enable"), host: field(name + "Proxy"), port: field(name + "Port"))
        }
        return try ProxySettings(serviceID: id, http: endpoint("HTTP"), https: endpoint("HTTPS"),
                                 socks: endpoint("SOCKS"), exceptionsList: field("ExceptionsList"))
    }

    private func merge(_ value: ProxySettings, into raw: inout [String: Any]) {
        func put(_ name: String, _ endpoint: ProxySettings.Endpoint) {
            raw[name + "Enable"] = endpoint.enabled.map { $0 as Any }
            raw[name + "Proxy"] = endpoint.host.map { $0 as Any }
            raw[name + "Port"] = endpoint.port.map { $0 as Any }
        }
        put("HTTP", value.http)
        put("HTTPS", value.https)
        put("SOCKS", value.socks)
        raw["ExceptionsList"] = value.exceptionsList.map { $0 as Any }
    }

    func transact(serviceID: String?, _ decide: (ProxySettings) throws -> ProxyMutation) throws {
        var reference: AuthorizationRef?
        let code = AuthorizationCreate(nil, nil, [.interactionAllowed, .extendRights], &reference)
        guard code == errAuthorizationSuccess, let auth = reference else {
            throw ProxyLeaseError.authorization(code)
        }
        defer { _ = AuthorizationFree(auth, []) }
        guard let prefs = SCPreferencesCreateWithAuthorization(nil, "ClashNext" as CFString, nil, auth),
              SCPreferencesLock(prefs, false) else {
            throw ProxyLeaseError.preferences(SCError())
        }
        defer { _ = SCPreferencesUnlock(prefs) }

        let id = try serviceID ?? primaryID()
        let proto = try proxies(prefs, id: id)
        var raw = try dictionary(proto)
        let current = try decode(raw, id: id)
        let expected: ProxySettings
        switch try decide(current) {
        case .keep:
            return
        case .reapply:
            // A previous commit may have succeeded before its apply failed.
            expected = current
        case .set(let next):
            guard next.serviceID == id else { throw ProxyLeaseError.noService }
            merge(next, into: &raw)
            let config: CFDictionary? = raw.isEmpty ? nil : raw as CFDictionary
            guard SCNetworkProtocolSetConfiguration(proto, config),
                  SCPreferencesCommitChanges(prefs) else {
                throw ProxyLeaseError.preferences(SCError())
            }
            expected = next
        }
        guard SCPreferencesApplyChanges(prefs) else {
            throw ProxyLeaseError.preferences(SCError())
        }
        SCPreferencesSynchronize(prefs)
        guard try decode(dictionary(proxies(prefs, id: id)), id: id) == expected else {
            throw ProxyLeaseError.verification
        }
    }
}

@MainActor
final class SystemProxyLease {
    private struct Journal: Codable, Equatable {
        let version: Int
        let before: ProxySettings
        let installed: ProxySettings

        func validate() throws {
            guard version == 1, !before.serviceID.isEmpty,
                  let n = installed.http.port, let port = UInt16(exactly: n), port != 0,
                  installed == before.installing(port) else {
                throw ProxyLeaseError.badJournal
            }
        }
    }

    private let store: any ProxyStore
    private let directory: URL?
    private var owner: FileHandle?
    private var active: Journal?
    private var terminating = false
    private var terminationObserver: NSObjectProtocol?

    /// True while a journal is owned by this process, including a failed rollback.
    var needsRelease: Bool { active != nil }

    init(store: any ProxyStore, directory: URL? = nil) {
        self.store = store
        self.directory = directory
    }

    /// Restore on normal quit. A failure keeps the journal for the next launch.
    func restoreOnTermination() {
        guard terminationObserver == nil else { return }
        terminationObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification, object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.terminating = true
                do { try self.release() } catch {
                    NSLog("ClashNext: system proxy cleanup failed; journal kept for next launch.")
                }
            }
        }
    }

    private func journalURL() throws -> URL {
        let fm = FileManager.default
        let dir = try directory ?? fm.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                          appropriateFor: nil, create: true)
            .appendingPathComponent("ClashNext", isDirectory: true)
        try fm.createDirectory(at: dir, withIntermediateDirectories: true,
                               attributes: [.posixPermissions: 0o700])
        return dir.appendingPathComponent("system-proxy.json")
    }

    private func lock(_ journal: URL) throws {
        guard owner == nil else { throw ProxyLeaseError.busy }
        let url = journal.deletingLastPathComponent().appendingPathComponent("system-proxy.lock")
        let fd = url.path.withCString {
            Darwin.open($0, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_EXLOCK | O_NONBLOCK, mode_t(0o600))
        }
        guard fd >= 0 else {
            let code = errno
            if code == EWOULDBLOCK { throw ProxyLeaseError.busy }
            throw ProxyLeaseError.file(code)
        }
        // Never unlink the lock file: every process must contend on the same inode.
        owner = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    }

    private func load(_ url: URL) throws -> Journal? {
        let data: Data
        do { data = try Data(contentsOf: url) } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return nil
        }
        guard let record = try? JSONDecoder().decode(Journal.self, from: data) else {
            throw ProxyLeaseError.badJournal
        }
        try record.validate()
        return record
    }

    func acquire(port: UInt16) throws {
        guard !terminating else { throw ProxyLeaseError.terminating }
        guard port != 0 else { throw ProxyLeaseError.invalidPort }
        let url = try journalURL()
        try lock(url)
        defer { if active == nil { owner = nil } }
        guard try load(url) == nil else { throw ProxyLeaseError.stale }
        try store.transact(serviceID: nil) { before in
            let record = Journal(version: 1, before: before, installed: before.installing(port))
            try JSONEncoder().encode(record).write(to: url, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
            active = record // Commit or apply can still fail; release must stay possible.
            return .set(record.installed)
        }
    }

    private func restore(_ record: Journal, at url: URL) throws -> ReleaseOutcome {
        var outcome = ReleaseOutcome.clean
        try store.transact(serviceID: record.before.serviceID) { current in
            if current == record.before { return .reapply }
            guard current == record.installed else {
                outcome = .skipped
                return .keep
            }
            outcome = .restored
            return .set(record.before)
        }
        // Remove only our own journal, after verification or a detected conflict.
        if let disk = try load(url) {
            guard disk == record else { throw ProxyLeaseError.badJournal }
            try FileManager.default.removeItem(at: url)
        }
        return outcome
    }

    @discardableResult
    func release() throws -> ReleaseOutcome {
        guard let record = active else { return .clean }
        let result = try restore(record, at: journalURL())
        active = nil
        owner = nil
        return result
    }

    @discardableResult
    func recoverStale() throws -> ReleaseOutcome {
        guard active == nil else { throw ProxyLeaseError.busy }
        let url = try journalURL()
        try lock(url)
        defer { owner = nil }
        guard let record = try load(url) else { return .clean }
        return try restore(record, at: url)
    }
}
#endif
