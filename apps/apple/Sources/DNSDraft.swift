import Foundation

enum DNSField: String, CaseIterable, Sendable {
    case servers = "nameserver"
    case directServers = "direct-nameserver"
    case defaultServers = "default-nameserver"
    case hosts
    case serverPolicy = "nameserver-policy"
    case listen
    case fakeIPRange = "fake-ip-range"
    case fakeIPRange6 = "fake-ip-range6"
    case fakeIPFilter = "fake-ip-filter"

    enum Kind {
        case scalar(WritableKeyPath<RuntimeSettings, String?>)
        case list(WritableKeyPath<RuntimeSettings, [String]?>)
        case domains(WritableKeyPath<RuntimeSettings, [String: String]?>)
    }

    var kind: Kind {
        switch self {
        case .servers: .list(\.servers)
        case .directServers: .list(\.directServers)
        case .defaultServers: .list(\.defaultServers)
        case .hosts: .domains(\.hosts)
        case .serverPolicy: .domains(\.serverPolicy)
        case .listen: .scalar(\.listen)
        case .fakeIPRange: .scalar(\.fakeIPRange)
        case .fakeIPRange6: .scalar(\.fakeIPRange6)
        case .fakeIPFilter: .list(\.fakeIPFilter)
        }
    }

    func summary(in settings: RuntimeSettings) -> String {
        let count: Int?
        switch kind {
        case .scalar(let key): return settings[keyPath: key] ?? "跟随订阅"
        case .list(let key): count = settings[keyPath: key]?.count
        case .domains(let key): count = settings[keyPath: key]?.count
        }
        return count.map { "已覆盖 \($0) 项" } ?? "跟随订阅"
    }
}

/// A draft is bound to the value the user opened, even if another row refreshes the store.
struct DNSDraft: Sendable {
    enum Problem: Error {
        case stale, malformed, duplicate

        var message: String {
            switch self {
            case .stale: "此项已在别处修改，未保存。请重新载入后编辑。"
            case .malformed: "每行应为“域名 = 目标”，两边都不能为空。"
            case .duplicate: "域名重复，未保存。请合并同一域名的记录。"
            }
        }
    }

    let field: DNSField
    private let original: RuntimeSettings
    var text: String

    init(_ field: DNSField, settings: RuntimeSettings) {
        self.field = field
        original = settings
        switch field.kind {
        case .scalar(let key): text = settings[keyPath: key] ?? ""
        case .list(let key): text = settings[keyPath: key]?.joined(separator: "\n") ?? ""
        case .domains(let key):
            text = settings[keyPath: key]?.sorted { $0.key < $1.key }
                .map { "\($0.key) = \($0.value)" }.joined(separator: "\n") ?? ""
        }
    }

    func isStale(in current: RuntimeSettings) -> Bool {
        switch field.kind {
        case .scalar(let key): original[keyPath: key] != current[keyPath: key]
        case .list(let key): original[keyPath: key] != current[keyPath: key]
        case .domains(let key): original[keyPath: key] != current[keyPath: key]
        }
    }

    func apply(to settings: inout RuntimeSettings, inherit: Bool = false) throws {
        guard !isStale(in: settings) else { throw Problem.stale }
        let input = inherit ? "" : text.trimmingCharacters(in: .whitespacesAndNewlines)
        switch field.kind {
        case .scalar(let key):
            settings[keyPath: key] = input.isEmpty ? nil : input
        case .list(let key):
            // Unlike nameservers, an empty filter explicitly disables inherited exclusions.
            settings[keyPath: key] = inherit || (input.isEmpty && field != .fakeIPFilter) ? nil : Self.lines(input)
        case .domains(let key):
            guard !input.isEmpty else { settings[keyPath: key] = nil; return }
            var domains: [String: String] = [:]
            for line in Self.lines(input) {
                guard let separator = line.firstIndex(of: "=") else { throw Problem.malformed }
                let domain = line[..<separator].trimmingCharacters(in: .whitespaces)
                let target = line[line.index(after: separator)...].trimmingCharacters(in: .whitespaces)
                guard !domain.isEmpty, !target.isEmpty else { throw Problem.malformed }
                // JSON dictionaries cannot represent duplicate keys. The core checks DNS equivalence.
                guard domains[domain] == nil else { throw Problem.duplicate }
                domains[domain] = target
            }
            settings[keyPath: key] = domains
        }
    }

    private static func lines(_ input: String) -> [String] {
        input.split(whereSeparator: \.isNewline).compactMap { line in
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            return trimmed.isEmpty ? nil : trimmed
        }
    }
}
