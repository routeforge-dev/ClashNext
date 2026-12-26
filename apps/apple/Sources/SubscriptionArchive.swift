import CNProfile
import Foundation
import Security

enum SubscriptionProblem: Error, Equatable {
    case address, unavailable, timeout, network, redirect, http(Int), size, invalid, storage, stale, settings, selections

    var message: String {
        switch self {
        case .address: "请输入完整的 HTTPS 地址，不含用户信息、片段或空格，最多 8192 字节。"
        case .unavailable: "订阅地址不可用。请解锁钥匙串或重新输入原地址。"
        case .timeout: "下载超时，请检查网络后重试。"
        case .network: "无法建立安全连接或传输中断，请检查网络后重试。"
        case .redirect: "已阻止重定向，请使用最终的 HTTPS 地址。"
        case .http(let code): "订阅服务器未返回完整配置（HTTP \(code)）。请核对订阅权限后重试。"
        case .size: "配置超出 \(ProfileInspector.maximumSizeMiB) MiB 限制。"
        case .invalid: "无法校验配置，请检查订阅内容后重试。"
        case .storage: "无法确认本机副本。请检查存储权限或重新载入。"
        case .stale: "来源、版本或连接已变化，请重新审阅。"
        case .settings: "本机设置与配置不兼容。请检查覆写或接管方式后重试。"
        case .selections: "已保存的策略选择不可用。可回到已确认版，或明确清除此源的选择后重新审阅。"
        }
    }
}

enum SubscriptionDownload {
    static let limit = Int(CN_MAX_PROFILE_BYTES)

    static func address(_ text: String) throws -> URL {
        guard (1...8192).contains(text.utf8.count), !text.contains("\\"),
              text.rangeOfCharacter(from: .whitespacesAndNewlines.union(.controlCharacters)) == nil,
              let parts = URLComponents(string: text, encodingInvalidCharacters: false),
              parts.scheme?.lowercased() == "https", let host = parts.host, !host.isEmpty,
              parts.user == nil, parts.password == nil, parts.fragment == nil,
              (1...65535).contains(parts.port ?? 443), let url = parts.url,
              url.absoluteString.utf8.elementsEqual(text.utf8) else { throw SubscriptionProblem.address }
        return url
    }

    private final class Policy: NSObject, URLSessionTaskDelegate {
        func urlSession(_ session: URLSession, task: URLSessionTask,
                        willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                        completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
            completionHandler(nil)
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                        completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
            let trust = challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust
            completionHandler(trust ? .performDefaultHandling : .rejectProtectionSpace, nil)
        }
    }

    static func configuration() -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.urlCredentialStorage = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.httpCookieAcceptPolicy = .never
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 30
        return config
    }

    static func check(_ response: URLResponse, for url: URL) throws {
        guard let http = response as? HTTPURLResponse else { throw SubscriptionProblem.network }
        guard !(300..<400).contains(http.statusCode), http.url == url else { throw SubscriptionProblem.redirect }
        guard http.statusCode == 200 else { throw SubscriptionProblem.http(http.statusCode) }
        guard http.expectedContentLength <= limit else { throw SubscriptionProblem.size }
    }

    static func fetch(_ url: URL) async throws -> Data {
        let session = URLSession(configuration: configuration(), delegate: Policy(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let (stream, response) = try await session.bytes(from: url)
        try check(response, for: url)
        var data = Data()
        if response.expectedContentLength > 0 { data.reserveCapacity(Int(response.expectedContentLength)) }
        for try await byte in stream {
            guard data.count < limit else { throw SubscriptionProblem.size }
            data.append(byte)
        }
        return data
    }

    static func inspect(_ data: Data, format: ProfileFormat, title: String) throws -> InspectedProfile {
        guard data.count <= limit else { throw SubscriptionProblem.size }
        guard !data.isEmpty, let profile = try? ProfileInspector.inspectBytes(data, sourceName: title,
            format: format, cnrbOutputURL: nil), profile.report.profile_id == data.sha256Hex,
              profile.report.counts != nil else { throw SubscriptionProblem.invalid }
        return profile
    }
}

// Never default to the tunnel's shared keychain group or put a URL in searchable metadata.
// Direct Edition has no shared group and uses its default data-protection keychain.
struct SubscriptionAddresses: Sendable {
    let enabled: Bool

    private func query(_ id: UUID) -> [String: Any]? {
        guard enabled else { return nil }
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "io.routeforge.clashnext.subscription",
            kSecAttrAccount as String: id.uuidString,
            kSecAttrSynchronizable as String: false
        ]
        #if !(os(macOS) && CN_MACOS_DIRECT)
        guard let group = Bundle.main.object(forInfoDictionaryKey: "CNSubscriptionKeychainGroup") as? String,
              !group.isEmpty else { return nil }
        query[kSecAttrAccessGroup as String] = group
        #endif
        #if os(macOS)
        query[kSecUseDataProtectionKeychain as String] = true
        #endif
        return query
    }

    func save(_ url: URL, id: UUID) -> Bool {
        guard var attributes = query(id) else { return false }
        attributes[kSecValueData as String] = Data(url.absoluteString.utf8)
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        return SecItemAdd(attributes as CFDictionary, nil) == errSecSuccess
    }

    func load(_ id: UUID) throws -> URL {
        guard var attributes = query(id) else { throw SubscriptionProblem.unavailable }
        attributes[kSecReturnData as String] = true
        attributes[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUIFail
        var result: CFTypeRef?
        guard SecItemCopyMatching(attributes as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data, let text = String(data: data, encoding: .utf8),
              let url = try? SubscriptionDownload.address(text) else { throw SubscriptionProblem.unavailable }
        return url
    }

    func remove(_ id: UUID) -> Bool {
        guard let attributes = query(id) else { return false }
        let result = SecItemDelete(attributes as CFDictionary)
        return result == errSecSuccess || result == errSecItemNotFound
    }
}

struct SubscriptionVersion: Codable, Sendable, Equatable {
    let id: UUID
    let digest: String
    let format: ProfileFormat

    init(_ profile: InspectedProfile) throws {
        guard let digest = profile.report.profile_id else { throw SubscriptionProblem.invalid }
        self.id = UUID()
        self.digest = digest
        self.format = profile.format
    }
}

struct SubscriptionSource: Codable, Sendable, Identifiable, Equatable {
    let id: UUID
    let addressHash: String
    let inKeychain: Bool
    var automatic = false
    var lastAttempt: Date?
    var confirmed: SubscriptionVersion?
    var previous: SubscriptionVersion?

    var name: String?
    var title: String { name ?? "订阅 \(id.uuidString.prefix(6))" }

    // The private index is not a credential store. Never derive a display
    // name from the URL, or accept a pasted URL, query, path or token as one.
    static func validName(_ name: String) -> Bool {
        guard !name.isEmpty, name.utf8.count <= 96, name.count <= 24,
              name == name.trimmingCharacters(in: .whitespaces) else { return false }
        return name.unicodeScalars.allSatisfy {
            CharacterSet.alphanumerics.contains($0) || $0 == " " || $0 == "-" || $0 == "_"
        }
    }

    static func permits(_ name: String, for url: URL) -> Bool {
        guard validName(name) else { return false }
        func contains(_ value: String) -> Bool {
            !value.isEmpty && (value.caseInsensitiveCompare(name) == .orderedSame ||
                (value.count >= 4 && name.localizedCaseInsensitiveContains(value)))
        }
        guard let parts = URLComponents(url: url, resolvingAgainstBaseURL: false),
              !url.pathComponents.contains(where: contains) else { return false }
        return !(parts.queryItems ?? []).contains { contains($0.name) || contains($0.value ?? "") }
    }
    var selectionID: String { PolicySelections.sourceID("subscription:" + id.uuidString) }

    // Only the same address can reattach a foreground-only source, never a new credential or host.
    static func fingerprint(_ url: URL, id: UUID) -> String {
        Data((id.uuidString + url.absoluteString).utf8).sha256Hex
    }

    func matches(_ url: URL) -> Bool { Self.fingerprint(url, id: id) == addressHash }
}

/// Immutable per-source files. Publishing the small, compare-and-swap index is the only commit point.
struct SubscriptionArchive: Sendable {
    let copy: ManagedClashCopy
    private static let indexLimit = 65536

    private func index() throws -> RuntimePreferences {
        RuntimePreferences(file: try copy.subscriptionDirectory().appendingPathComponent("index.json"))
    }

    func load() throws -> (Data?, [SubscriptionSource]) {
        guard let data = try index().privateDocument(limit: Self.indexLimit) else { return (nil, []) }
        let list = try JSONDecoder().decode([SubscriptionSource].self, from: data)
        guard Set(list.map(\.id)).count == list.count, list.allSatisfy({ source in
            if let name = source.name, !SubscriptionSource.validName(name) { return false }
            if let previous = source.previous, source.confirmed == nil || previous.id == source.confirmed?.id { return false }
            let keys = [source.addressHash, source.confirmed?.digest, source.previous?.digest].compactMap { $0 }
            return keys.allSatisfy { $0.utf8.count == 64 && $0.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) } }
        }) else { throw SubscriptionProblem.storage }
        return (data, list)
    }

    func publish(_ list: [SubscriptionSource], replacing previous: Data?) throws -> Data {
        let data = try JSONEncoder().encode(list)
        try index().replacePrivateDocument(data, previous: previous, limit: Self.indexLimit)
        return data
    }

    private func document(_ version: SubscriptionVersion, source: UUID) throws -> RuntimePreferences {
        let name = source.uuidString + "-" + version.id.uuidString
        return RuntimePreferences(file: try copy.subscriptionDirectory().appendingPathComponent(name))
    }

    func stage(_ version: SubscriptionVersion, source: UUID, bytes: Data) throws {
        try document(version, source: source).replacePrivateDocument(bytes, previous: nil, limit: SubscriptionDownload.limit)
    }

    func read(_ version: SubscriptionVersion, source: SubscriptionSource) throws -> InspectedProfile {
        guard let bytes = try document(version, source: source.id).privateDocument(limit: SubscriptionDownload.limit),
              let profile = try? SubscriptionDownload.inspect(bytes, format: version.format, title: source.title),
              profile.report.profile_id == version.digest else { throw SubscriptionProblem.storage }
        return profile
    }

    func delete(_ version: SubscriptionVersion, source: UUID) throws {
        let url = try document(version, source: source).file
        let manager = FileManager.default
        if manager.fileExists(atPath: url.path) { try manager.removeItem(at: url) }
        let lock = url.appendingPathExtension("lock")
        if manager.fileExists(atPath: lock.path) { try manager.removeItem(at: lock) }
    }
}
