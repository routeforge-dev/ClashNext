import CNProfile
import Foundation
import UniformTypeIdentifiers

enum ProfileInspectionError: Error, Sendable, Equatable {
    case unreadable
    case tooLarge
    case rejected(String)
    case permissionDenied
    case invalidResponse

    static func classify(_ error: Error) -> Self {
        if let known = error as? Self { return known }
        let ns = error as NSError
        if ns.domain == NSCocoaErrorDomain && ns.code == NSFileReadNoPermissionError {
            return .permissionDenied
        }
        return .unreadable
    }

    var userMessage: String {
        switch self {
        case .unreadable:
            "Couldn’t read the selected profile file."
        case .permissionDenied:
            "Permission to read the selected file was denied."
        case .tooLarge:
            "Profile exceeds the \(ProfileInspector.maximumSizeMiB) MiB safety ceiling."
        case .rejected(let category):
            "Profile validation failed (\(category))."
        case .invalidResponse:
            "Received an unexpected ABI response from cn-ffi."
        }
    }
}

enum SampleProfiles {
    /// Shared teaching profile from the kernel.
    /// Fictional nodes on reserved addresses, no secrets; loading it never connects.
    static let primaryName = "示例配置 Sample"
    static let canaryName = "示例配置 Sample · 修订对照"

    static let primaryClashYAML: String = String(cString: cn_profile_sample())

    /// Revision of the sample used by the diff preview: the Hysteria2 node moves to a new
    /// documentation address and the streaming group gains DIRECT.
    static let canaryClashYAML: String = primaryClashYAML
        .replacingOccurrences(of: "server: 198.51.100.21", with: "server: 198.51.100.121")
        .replacingOccurrences(
            of: "      - 节点选择\n  - name: 漏网之鱼",
            with: "      - 节点选择\n      - DIRECT\n  - name: 漏网之鱼"
        )
}

struct ManagedClashCopy: Sendable {
    let root: URL?

    enum Failure: Error { case conflict, busy, invalid }

    private func directory() throws -> URL {
        let manager = FileManager.default
        let support = try root ?? manager.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                              appropriateFor: nil, create: true)
        var url = support.appendingPathComponent("ClashNext.ManagedClash", isDirectory: true)
        try manager.createDirectory(at: url, withIntermediateDirectories: true,
                                    attributes: [.posixPermissions: 0o700])
        let attributes = try manager.attributesOfItem(atPath: url.path)
        guard attributes[.type] as? FileAttributeType == .typeDirectory,
              attributes[.posixPermissions] as? Int == 0o700 else { throw Failure.invalid }
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try url.setResourceValues(values)
        return url
    }

    func moduleDirectory(sourceID: String) throws -> URL {
        guard sourceID.utf8.count == 64,
              sourceID.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { throw Failure.invalid }
        return try privateDirectory("modules-" + sourceID)
    }

    func subscriptionDirectory() throws -> URL {
        try privateDirectory("subscriptions")
    }

    private func privateDirectory(_ name: String) throws -> URL {
        let root = try directory().appendingPathComponent(name, isDirectory: true)
        let manager = FileManager.default
        try manager.createDirectory(at: root, withIntermediateDirectories: true,
                                    attributes: [.posixPermissions: 0o700])
        let attrs = try manager.attributesOfItem(atPath: root.path)
        guard attrs[.type] as? FileAttributeType == .typeDirectory,
              attrs[.posixPermissions] as? Int == 0o700 else { throw Failure.invalid }
        return root
    }

    func read() throws -> Data {
        let file = try directory().appendingPathComponent("profile.yaml")
        let attrs = try FileManager.default.attributesOfItem(atPath: file.path)
        guard attrs[.type] as? FileAttributeType == .typeRegular else { throw Failure.invalid }
        return try ProfileInspector.readFile(at: file).0
    }

    static func isSample(_ bytes: Data) -> Bool {
        bytes.elementsEqual(SampleProfiles.primaryClashYAML.utf8)
            || bytes.elementsEqual(SampleProfiles.canaryClashYAML.utf8)
    }

    func save(_ profile: InspectedProfile, expected: String?) throws -> String {
        struct Response: Decodable {
            let status: String
            let revision: String?
        }
        guard profile.format == .clash, !Self.isSample(profile.bytes),
              let revision = profile.report.profile_id, revision.utf8.count == 64 else { throw Failure.invalid }
        let path = try directory().path
        let pointer = Array(path.utf8).withUnsafeBufferPointer { dir in
            profile.bytes.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> UnsafeMutablePointer<CChar>? in
                let bytes = raw.bindMemory(to: UInt8.self)
                guard let expected else {
                    return cn_profile_save_json(dir.baseAddress, dir.count, bytes.baseAddress, bytes.count, nil, 0)
                }
                return Array(expected.utf8).withUnsafeBufferPointer {
                    cn_profile_save_json(dir.baseAddress, dir.count, bytes.baseAddress, bytes.count,
                                         $0.baseAddress, $0.count)
                }
            }
        }
        guard let pointer else { throw Failure.invalid }
        defer { cn_json_free(pointer) }
        let count = strnlen(pointer, 256)
        guard count < 256 else { throw Failure.invalid }
        let response = try JSONDecoder().decode(Response.self, from: Data(bytes: pointer, count: count))
        switch response.status {
        case "saved" where response.revision == revision: return revision
        case "conflict": throw Failure.conflict
        case "busy": throw Failure.busy
        default: throw Failure.invalid
        }
    }
}

struct LocalModules: Sendable {
    enum Failure: Error {
        case invalid, conflict, busy, noHistory, storage

        var message: String {
            switch self {
            case .invalid: "无法校验模块。请检查原文、参数、策略名称和大小限制。"
            case .conflict: "配置或模块版本已变化，请重新读取并审阅。"
            case .busy: "模块库正由其他进程修改，请稍后重试。"
            case .noHistory: "没有可恢复的上一版模块。"
            case .storage: "无法确认私有模块库状态，请重新读取。"
            }
        }
    }

    struct Entry: Decodable, Sendable, Identifiable, Equatable {
        let index: Int
        let digest: String
        let remote_host: String?
        let enabled: Bool
        let arguments, rules, hosts, host_overrides, duplicate_rule_selectors, mitm_hostnames: Int
        let deferred: [String: Int]
        var id: Int { index }
        var summary: String { "\(index + 1) / \(digest.prefix(12))" }
        var remoteSummary: String? {
            remote_host.map { "来源域名：\($0)\nSHA-256：\(digest)" }
        }
    }

    struct Report: Decodable, Sendable {
        let entries: [Entry]
        let can_rollback: Bool
        let revision: String
        let applied: Bool
    }

    enum Action: Sendable, Equatable {
        case add(String, String), update(Int, String, String)
        case remote(replacing: Int?, url: String, arguments: String)
        case enable(Int, Bool), move(Int, Int), remove(Int), rollback, render

        var title: String {
            switch self {
            case .add: "导入并保持关闭"
            case .update(let index, _, _): "替换第 \(index + 1) 项及参数"
            case .remote(nil, _, _): "远程添加并保持关闭"
            case .remote(.some(let index), _, _): "远程更新第 \(index + 1) 项及参数，保留启用状态"
            case .enable(let index, let enabled): (enabled ? "开启" : "关闭") + "第 \(index + 1) 项"
            case .move(let index, let to): "第 \(index + 1) 项移至第 \(to + 1) 位"
            case .remove(let index): "移除第 \(index + 1) 项"
            case .rollback: "恢复上一版模块库"
            case .render: "生成离线候选配置"
            }
        }

        func encoded() throws -> Data {
            func imported(_ source: String, _ arguments: String, index: Int?, remote: Bool = false) throws -> [String: Any] {
                // Pass the exact URL to the shared HTTPS policy; never normalize an invalid address here.
                let limit = remote ? 8192 : 1048576
                guard (1...limit).contains(source.utf8.count), arguments.utf8.count <= 2097152 else { throw Failure.invalid }
                let pairs: [[String]] = try arguments.split(whereSeparator: \.isNewline).map { line in
                    guard let equal = line.firstIndex(of: "=") else { throw Failure.invalid }
                    let key = line[..<equal].trimmingCharacters(in: .whitespaces)
                    return [key, String(line[line.index(after: equal)...])]
                }
                let op = (remote ? "remote_" : "") + (index == nil ? "add" : "update")
                var fields: [String: Any] = ["op": op, "arguments": pairs]
                fields[remote ? "url" : "source"] = source
                if let index { fields["index"] = index }
                return fields
            }
            let fields: [String: Any]
            switch self {
            case .add(let source, let args): fields = try imported(source, args, index: nil)
            case .update(let index, let source, let args): fields = try imported(source, args, index: index)
            case .remote(let index, let url, let args): fields = try imported(url, args, index: index, remote: true)
            case .enable(let index, let enabled): fields = ["op": "enable", "index": index, "enabled": enabled]
            case .move(let index, let to): fields = ["op": "move", "index": index, "to": to]
            case .remove(let index): fields = ["op": "remove", "index": index]
            case .rollback: fields = ["op": "rollback"]
            case .render: fields = ["op": "render"]
            }
            return try JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys, .withoutEscapingSlashes])
        }
    }

    struct Review: Sendable {
        let title: String
        let render: Bool
        let report: Report
        let remoteIndex: Int?
        let removal: String?
        fileprivate let operation: Data
        fileprivate let session: UUID
    }

    let copy: ManagedClashCopy
    let sourceID: String
    let base: Data
    let session: UUID
    let managedRevision: String?

    private struct Response: Decodable {
        let status: String
        let profile: String?
    }

    func checkedDirectory() throws -> URL {
        if let managedRevision, try copy.read().sha256Hex != managedRevision { throw Failure.conflict }
        return try copy.moduleDirectory(sourceID: sourceID)
    }

    private func withResponse<T>(_ operation: Data, remote: Bool = false, expected: String? = nil, status: String,
                                 decode: (JSONDecoder, Data, Response) throws -> T) throws -> T {
        guard (1...2097152).contains(operation.count) else { throw Failure.invalid }
        let invoke = remote ? cn_module_remote_json : cn_module_library_json
        let path = Array(try checkedDirectory().path.utf8)
        let result = path.withUnsafeBufferPointer { dir in
            base.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
                operation.withUnsafeBytes { (request: UnsafeRawBufferPointer) -> UnsafeMutablePointer<CChar>? in
                    let profile = raw.bindMemory(to: UInt8.self), op = request.bindMemory(to: UInt8.self)
                    guard let expected else {
                        return invoke(dir.baseAddress, dir.count, profile.baseAddress, profile.count,
                                      op.baseAddress, op.count, nil, 0)
                    }
                    return Array(expected.utf8).withUnsafeBufferPointer { token in
                        invoke(dir.baseAddress, dir.count, profile.baseAddress, profile.count,
                               op.baseAddress, op.count, token.baseAddress, token.count)
                    }
                }
            }
        }
        guard let result else { throw Failure.invalid }
        defer { cn_json_free(result) }
        let data = Data(bytesNoCopy: result, count: strlen(result), deallocator: .none)
        let decoder = JSONDecoder()
        let response = try decoder.decode(Response.self, from: data)
        switch response.status {
        case "busy": throw Failure.busy
        case "conflict": throw Failure.conflict
        case "no_history": throw Failure.noHistory
        case "io": throw Failure.storage
        default: break
        }
        guard response.status == status, (response.profile != nil) == (status == "rendered") else { throw Failure.invalid }
        return try decode(decoder, data, response)
    }

    private func request(_ operation: Data, remote: Bool = false, expected: String? = nil,
                         status: String) throws -> (Report, Data?) {
        try withResponse(operation, remote: remote, expected: expected, status: status) { decoder, data, response in
            let report = try decoder.decode(Report.self, from: data)
            guard !report.applied, report.revision.utf8.count == 64, report.entries.count <= 64,
                  report.entries.enumerated().allSatisfy({ $0.offset == $0.element.index && $0.element.digest.utf8.count == 64 })
            else { throw Failure.invalid }
            return (report, response.profile.map { Data($0.utf8) })
        }
    }

    struct RewriteReport: Decodable, Sendable {
        struct Counts: Decodable, Sendable {
            let map_local, url, header, body: UInt
            var isEmpty: Bool { map_local == 0 && url == 0 && header == 0 && body == 0 }
            var summary: String { "本地映射 \(map_local) / URL \(url) / 头部 \(header) / 正文 \(body)" }
        }

        struct Match: Decodable, Sendable {
            enum Action: String, Decodable, Sendable {
                case mapLocal = "map_local", redirect, synthetic, retarget, ignoredRetarget = "ignored_retarget", forward

                var title: String {
                    switch self {
                    case .mapLocal: "本地映射"
                    case .redirect: "重定向"
                    case .synthetic: "合成响应"
                    case .retarget: "改写目标"
                    case .ignoredRetarget: "忽略目标改写"
                    case .forward: "原址转发"
                    }
                }
            }

            struct Eligible: Decodable, Sendable {
                let request_headers, response_headers, response_bodies: [UInt]
            }

            let action: Action
            let index, status: UInt?
            let eligible: Eligible?

            var summary: String {
                var text = action.title
                if let index { text += " / 规则索引 \(index)" }
                if let status { text += " / 状态码 \(status)" }
                if let eligible {
                    text += "\n可匹配：请求头 \(eligible.request_headers.count) / 响应头 \(eligible.response_headers.count) / 响应正文 \(eligible.response_bodies.count)"
                }
                return text
            }
        }

        let origin: String
        let applied: Bool
        let modules: Int
        let counts: Counts
        var match: Match?

        var summary: String {
            "已开启模块 \(modules)\n\(counts.summary)"
        }
    }

    func rewrite(listed: Report, url: String? = nil) throws -> RewriteReport {
        let operation: Data
        if let url {
            guard (1...8192).contains(url.utf8.count) else { throw Failure.invalid }
            // The shared parser validates the unmodified URL, including its authority and scheme.
            operation = try JSONSerialization.data(withJSONObject: ["op": "rewrite_test", "url": url],
                                                   options: [.withoutEscapingSlashes])
        } else {
            operation = try JSONSerialization.data(withJSONObject: ["op": "rewrite_inspect", "revision": listed.revision])
        }
        // Inspection checks the revision under the library lock. Trial matches have no revision field.
        if url != nil, try list().revision != listed.revision { throw Failure.conflict }
        let report = try withResponse(operation, status: "ok") { decoder, data, _ in
            try decoder.decode(RewriteReport.self, from: data)
        }
        if url != nil, try list().revision != listed.revision { throw Failure.conflict }
        guard report.origin == "offline_profile", !report.applied,
              report.modules == listed.entries.lazy.filter(\.enabled).count,
              (report.match != nil) == (url != nil) else { throw Failure.invalid }
        if let match = report.match {
            let terminal = match.action == .mapLocal || match.action == .redirect || match.action == .synthetic
            guard (match.index == nil) == (match.action == .forward),
                  (match.status != nil) == terminal, (match.eligible == nil) == terminal else { throw Failure.invalid }
        }
        return report
    }

    func list() throws -> Report {
        try request(Data(#"{"op":"list"}"#.utf8), status: "ok").0
    }

    func preview(_ action: Action, listed: Report) throws -> Review {
        let operation = try action.encoded()
        let removal: String?
        if case .remove(let index) = action {
            guard listed.entries.indices.contains(index) else { throw Failure.conflict }
            removal = listed.entries[index].summary
        } else {
            removal = nil
        }
        let remoteIndex: Int?
        if case .remote(let index, _, _) = action {
            if let index, !listed.entries.indices.contains(index) { throw Failure.conflict }
            remoteIndex = index ?? listed.entries.count
        } else {
            remoteIndex = nil
        }
        guard try list().revision == listed.revision else { throw Failure.conflict }
        let report = try request(operation, remote: remoteIndex != nil, status: "preview").0
        guard try list().revision == listed.revision else { throw Failure.conflict }
        if let index = remoteIndex {
            let enabled = index < listed.entries.count && listed.entries[index].enabled
            guard report.entries.indices.contains(index), report.entries[index].remote_host?.isEmpty == false,
                  report.entries[index].enabled == enabled else { throw Failure.invalid }
        }
        return Review(title: action.title, render: action == .render, report: report, remoteIndex: remoteIndex,
                      removal: removal, operation: operation, session: session)
    }

    func confirm(_ review: Review) throws -> Data? {
        guard review.session == session else { throw Failure.conflict }
        let (confirmed, bytes) = try request(review.operation, remote: review.remoteIndex != nil,
                                             expected: review.report.revision, status: review.render ? "rendered" : "saved")
        guard confirmed.revision == review.report.revision, confirmed.entries == review.report.entries else { throw Failure.conflict }
        return bytes
    }
}

enum ProfileInspector {
    private static let maximumBytes = Int(CN_MAX_PROFILE_BYTES)
    static let maximumSizeMiB = maximumBytes / (1_024 * 1_024)

    static let supportedContentTypes: [UTType] = {
        var types = [UTType]()
        for ext in ["yaml", "yml", "json", "conf"] {
            if let ut = UTType(filenameExtension: ext), !types.contains(ut) {
                types.append(ut)
            }
        }
        for fallback in [UTType.json, UTType.plainText] where !types.contains(fallback) {
            types.append(fallback)
        }
        return types
    }()

    static func readFile(at url: URL) throws -> (Data, ProfileFormat) {
        guard url.isFileURL else { throw ProfileInspectionError.unreadable }

        let accessing = url.startAccessingSecurityScopedResource()
        defer {
            if accessing {
                url.stopAccessingSecurityScopedResource()
            }
        }

        let values = try url.resourceValues(forKeys: [.isRegularFileKey])
        guard values.isRegularFile == true else { throw ProfileInspectionError.unreadable }

        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }

        var data = Data()
        while true {
            let limit = min(64 * 1_024, maximumBytes + 1 - data.count)
            guard let chunk = try file.read(upToCount: limit), !chunk.isEmpty else {
                let format = ProfileFormat.infer(from: url, data: data)
                return (data, format)
            }
            guard chunk.count <= maximumBytes - data.count else {
                throw ProfileInspectionError.tooLarge
            }
            data.append(chunk)
        }
    }

    static func inspectBytes(
        _ data: Data,
        sourceName: String,
        format: ProfileFormat,
        cnrbOutputURL: URL?
    ) throws -> InspectedProfile {
        let report = try evaluateReport(data, format: format, destination: nil)
        if report.status != "ok" {
            let category = report.error?.category ?? "invalid_profile"
            if category == "input_too_large" {
                throw ProfileInspectionError.tooLarge
            }
            throw ProfileInspectionError.rejected(category)
        }

        let compiledRules = cnrbOutputURL.flatMap { compileRules(data, format: format, to: $0) }

        return InspectedProfile(
            sourceName: sourceName,
            format: format,
            bytes: data,
            report: report,
            compiledCnrbPath: compiledRules == nil ? nil : cnrbOutputURL?.path,
            compiledRuleCount: compiledRules
        )
    }

    static func compileRules(_ data: Data, format: ProfileFormat, to url: URL) -> UInt32? {
        let path = Array(url.path.utf8)
        var count: UInt32 = 0
        let status = data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            path.withUnsafeBufferPointer { buffer in
                cn_compile_cnrb_file(format.rawValue, raw.bindMemory(to: UInt8.self).baseAddress,
                                     raw.count, buffer.baseAddress, buffer.count, &count)
            }
        }
        return status == 0 ? count : nil
    }

    struct DraftField: Decodable, Sendable {
        let path: String
        let kind: String

        // Never display ABI strings directly, even for an unexpected response.
        var title: String? {
            switch (path, kind) {
            case ("mode", "mode"): return "代理模式"
            case ("mixed-port", "port"): return "混合端口"
            case ("allow-lan", "bool"): return "允许局域网访问"
            case ("ipv6", "bool"): return "启用 IPv6"
            case ("log-level", "level"): return "日志级别"
            case ("dns.enable", "bool"): return "启用 DNS"
            case ("dns.ipv6", "bool"): return "DNS 解析 IPv6"
            case ("dns.enhanced-mode", "dns-mode"): return "DNS 解析模式"
            default: break
            }
            let parts = path.split(separator: ".", omittingEmptySubsequences: false)
            func ordinal(_ raw: Substring) -> Int? {
                guard let n = Int(raw), (0..<262144).contains(n), String(n) == raw else { return nil }
                return n + 1
            }
            guard parts.count >= 2, let n = ordinal(parts[1]) else { return nil }
            switch (parts[0], parts.count, kind) {
            case ("node", 3, "server") where parts[2] == "server": return "节点 \(n) · 地址"
            case ("node", 3, "port") where parts[2] == "port": return "节点 \(n) · 端口"
            case ("group", 4, "member") where parts[2] == "member":
                guard let m = ordinal(parts[3]) else { return nil }
                return "策略组 \(n) · 成员 \(m)"
            case ("rule", 2, "rule"): return "规则 \(n)"
            default: return nil
            }
        }
    }

    struct FieldPage: Decodable, Sendable {
        static let size = 32
        let fields: [DraftField]
        let total: Int
        let next: Int?
    }

    static func clashFields(_ text: String, offset: Int) -> FieldPage? {
        guard (1...262144).contains(text.utf8.count), (0...262144).contains(offset) else { return nil }
        let pointer = Array(text.utf8).withUnsafeBufferPointer {
            cn_profile_fields_json($0.baseAddress, $0.count, offset)
        }
        guard let pointer else { return nil }
        defer { cn_json_free(pointer) }
        let length = strnlen(pointer, 4096)
        guard length < 4096, let page = try? JSONDecoder().decode(FieldPage.self,
            from: Data(bytes: pointer, count: length)), (offset...262144).contains(page.total),
              page.fields.count == min(FieldPage.size, page.total - offset),
              page.next == (page.total > offset + FieldPage.size ? offset + FieldPage.size : nil),
              Set(page.fields.map(\.path)).count == page.fields.count,
              page.fields.allSatisfy({ $0.title != nil }) else { return nil }
        return page
    }

    struct ScalarPatch: Decodable, Sendable {
        let start: Int
        let end: Int
        let replacement: String

        func applying(to source: [UInt8], requested: String) -> String? {
            guard start >= 0, start < end, end <= source.count,
                  (1...1024).contains(requested.utf8.count),
                  replacement.utf8.elementsEqual(requested.utf8),
                  source.count - (end - start) + replacement.utf8.count <= 256 * 1024,
                  !source[start..<end].elementsEqual(replacement.utf8) else { return nil }
            var result = source
            result.replaceSubrange(start..<end, with: replacement.utf8)
            // Strict decoding also rejects offsets inside a multi-byte scalar.
            return String(bytes: result, encoding: .utf8)
        }
    }

    struct ByteSpan: Decodable, Sendable {
        let start, end: Int

        func range(in source: [UInt8]) -> Range<Int>? {
            // A UTF-8 slice boundary cannot fall on a continuation byte.
            guard start >= 0, start <= end, end <= source.count,
                  start == source.count || source[start] & 0xc0 != 0x80,
                  end == source.count || source[end] & 0xc0 != 0x80 else { return nil }
            return start..<end
        }
    }

    struct RulePage: Sendable {
        let rules: [String]
        let total: Int
        let next: Int?
    }

    static func clashRules(_ text: String, offset: Int) -> RulePage? {
        struct Page: Decodable {
            let rules: [ByteSpan]
            let total: Int
            let next: Int?
        }
        guard (1...262144).contains(text.utf8.count), (0...262144).contains(offset) else { return nil }
        let source = Array(text.utf8)
        guard let reply = patchReply(source, key: "rule.list", value: String(offset)),
              let page = try? JSONDecoder().decode(Page.self, from: reply),
              page.total >= offset, page.total <= source.count,
              page.rules.count == min(FieldPage.size, page.total - offset),
              page.next == (page.total > offset + FieldPage.size ? offset + FieldPage.size : nil) else { return nil }
        var rules: [String] = []
        var previousEnd = 0
        for span in page.rules {
            guard let range = span.range(in: source), !range.isEmpty, range.lowerBound >= previousEnd,
                  let rule = String(bytes: source[range], encoding: .utf8),
                  rule.rangeOfCharacter(from: .controlCharacters) == nil else { return nil }
            rules.append(rule)
            previousEnd = range.upperBound
        }
        return RulePage(rules: rules, total: page.total, next: page.next)
    }

    struct RuleSplice: Decodable {
        enum Part: Decodable {
            case copy(ByteSpan), literal(String)

            init(from decoder: Decoder) throws {
                let container = try decoder.singleValueContainer()
                if let text = try? container.decode(String.self) { self = .literal(text) }
                else { self = .copy(try container.decode(ByteSpan.self)) }
            }
        }
        let start, end: Int
        let parts: [Part]

        func applying(to source: [UInt8]) -> String? {
            guard let cut = ByteSpan(start: start, end: end).range(in: source), parts.count <= 3 else { return nil }
            var result: [UInt8] = []
            result.reserveCapacity(source.count)
            result.append(contentsOf: source[..<start])
            let limit = 262144 - (source.count - end)
            for part in parts {
                switch part {
                case .literal(let text):
                    guard text.utf8.count <= limit - result.count else { return nil }
                    result.append(contentsOf: text.utf8)
                case .copy(let span):
                    guard let range = span.range(in: source), range.lowerBound >= cut.lowerBound,
                          range.upperBound <= cut.upperBound, range.count <= limit - result.count else { return nil }
                    result.append(contentsOf: source[range])
                }
            }
            result.append(contentsOf: source[end...])
            guard result != source else { return nil }
            return String(bytes: result, encoding: .utf8)
        }
    }

    static func patchClashDraft(_ text: String, key: String, value: String) -> String? {
        guard (1...262144).contains(text.utf8.count), (1...32).contains(key.utf8.count),
              (1...1024).contains(value.utf8.count) else { return nil }
        let source = Array(text.utf8)
        guard let reply = patchReply(source, key: key, value: value) else { return nil }
        if key.hasPrefix("rule.insert.") || key.hasPrefix("rule.delete.") || key.hasPrefix("rule.move.") {
            return (try? JSONDecoder().decode(RuleSplice.self, from: reply))?.applying(to: source)
        }
        return (try? JSONDecoder().decode(ScalarPatch.self, from: reply))?.applying(to: source, requested: value)
    }

    private static func patchReply(_ source: [UInt8], key: String, value: String) -> Data? {
        let pointer = source.withUnsafeBufferPointer { bytes in
            Array(key.utf8).withUnsafeBufferPointer { field in
                Array(value.utf8).withUnsafeBufferPointer { target in
                    cn_profile_patch_json(bytes.baseAddress, bytes.count, field.baseAddress,
                                          field.count, target.baseAddress, target.count)
                }
            }
        }
        guard let pointer else { return nil }
        defer { cn_json_free(pointer) }
        let length = strnlen(pointer, 8192)
        guard length < 8192 else { return nil }
        return Data(bytes: pointer, count: length)
    }

    static func evaluateReport(
        _ data: Data,
        format: ProfileFormat,
        destination: String?
    ) throws -> OfflineReport {
        let rawPtr = data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> UnsafeMutablePointer<CChar>? in
            let bytes = raw.bindMemory(to: UInt8.self)
            guard let destination else {
                return cn_profile_inspect_json(format.rawValue, bytes.baseAddress, bytes.count, nil, 0)
            }
            var host = Array(destination.utf8.prefix(256))
            let length = host.count
            host.append(0)
            return host.withUnsafeBufferPointer {
                cn_profile_inspect_json(format.rawValue, bytes.baseAddress, bytes.count, $0.baseAddress, length)
            }
        }
        guard let rawPtr else { throw ProfileInspectionError.invalidResponse }
        defer { cn_json_free(rawPtr) }
        let jsonData = Data(bytes: rawPtr, count: strlen(rawPtr))
        let report = try JSONDecoder().decode(OfflineReport.self, from: jsonData)
        guard report.schema_version == 1, report.origin == "offline_profile" else {
            throw ProfileInspectionError.invalidResponse
        }
        return report
    }

    static func traceOffline(
        _ data: Data,
        format: ProfileFormat,
        destination: String,
        port: UInt16,
        isUDP: Bool
    ) throws -> RouteTraceV2 {
        var hostBytes = Array(destination.utf8.prefix(256))
        let hostLen = hostBytes.count
        hostBytes.append(0)
        let rawPtr = data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> UnsafeMutablePointer<CChar>? in
            let bytes = raw.bindMemory(to: UInt8.self)
            return hostBytes.withUnsafeBufferPointer { hBuf in
                cn_profile_trace_json(
                    format.rawValue,
                    bytes.baseAddress,
                    bytes.count,
                    hBuf.baseAddress,
                    hostLen,
                    port,
                    isUDP ? 1 : 0
                )
            }
        }
        guard let rawPtr else { throw ProfileInspectionError.invalidResponse }
        defer { cn_json_free(rawPtr) }
        let jsonData = Data(bytes: rawPtr, count: strlen(rawPtr))
        return try JSONDecoder().decode(RouteTraceV2.self, from: jsonData)
    }

    static func diffProfiles(
        oldData: Data,
        oldFormat: ProfileFormat,
        newData: Data,
        newFormat: ProfileFormat
    ) throws -> ProfileDiffV2 {
        let rawPtr = oldData.withUnsafeBytes { (oldRaw: UnsafeRawBufferPointer) -> UnsafeMutablePointer<CChar>? in
            let oldBytes = oldRaw.bindMemory(to: UInt8.self)
            return newData.withUnsafeBytes { (newRaw: UnsafeRawBufferPointer) -> UnsafeMutablePointer<CChar>? in
                let newBytes = newRaw.bindMemory(to: UInt8.self)
                return cn_profile_diff_json(
                    oldFormat.rawValue,
                    oldBytes.baseAddress,
                    oldBytes.count,
                    newFormat.rawValue,
                    newBytes.baseAddress,
                    newBytes.count
                )
            }
        }
        guard let rawPtr else { throw ProfileInspectionError.invalidResponse }
        defer { cn_json_free(rawPtr) }
        let jsonData = Data(bytes: rawPtr, count: strlen(rawPtr))
        let diff = try JSONDecoder().decode(ProfileDiffV2.self, from: jsonData)
        guard diff.origin == "offline_profile", diff.status == "ok", diff.error == nil,
              diff.old_profile_id != nil, diff.new_profile_id != nil else { throw ProfileInspectionError.invalidResponse }
        return diff
    }
}
