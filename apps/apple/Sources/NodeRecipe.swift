import Foundation

// The editable strings preserve incomplete numeric input. Neither these drafts' row IDs
// nor the host's enable switch belong in the portable v1 document.
struct NodeRecipe: Codable, Sendable {
    static let limit = 65_536
    static let maxSteps = 32
    static let regionCodes = ["HK", "TW", "SG", "JP", "US", "KR", "GB", "DE", "CA", "FR", "AU", "CN"]
    let version = 1
    var steps: [Step]

    struct Failure: Error {
        let message: String
        init(_ message: String) { self.message = message }
    }

    enum Operation: String, Codable, CaseIterable, Sendable {
        case keep, remove, flag, deduplicate, prefix, suffix, rename, priority, sort, set

        var title: String {
            switch self {
            case .keep: "保留匹配节点"
            case .remove: "移除匹配节点"
            case .flag: "地区旗帜"
            case .deduplicate: "按配置去重"
            case .prefix: "添加前缀"
            case .suffix: "添加后缀"
            case .rename: "替换名称"
            case .priority: "按名称优先级排列"
            case .sort: "排序"
            case .set: "设置 UDP / TFO"
            }
        }
    }

    enum SortKey: String, Codable, CaseIterable, Sendable {
        case name, port, source, `protocol`

        var title: String {
            switch self {
            case .name: "名称"
            case .port: "端口"
            case .source: "来源"
            case .protocol: "协议"
            }
        }
    }

    struct Step: Codable, Sendable, Identifiable {
        let id = UUID()
        let op: Operation
        var name = ""
        var protocols = ""
        var regions = ""
        var endpointValid: Bool?
        var removeFlag = false
        var keepLast = false
        var minPort = ""
        var maxPort = ""
        var source = ""
        var tls, udp, ipv6: Bool?
        var setUDP, setTFO: Bool?
        var text = ""
        var pattern = ""
        struct Priority: Identifiable, Sendable {
            let id = UUID()
            var regex: String
        }
        var priorities: [Priority] = []
        var by = SortKey.name
        var descending = false

        init(_ op: Operation) {
            self.op = op
            if op == .priority { priorities.append(Priority(regex: "")) }
        }

        private func items(_ text: String) -> [String]? {
            text.isEmpty ? nil : text.components(separatedBy: ",").map { $0.trimmingCharacters(in: .whitespaces) }
        }

        private static func validRegions(_ codes: [String]) -> Bool {
            (1...32).contains(codes.count) && codes.allSatisfy { code in
                code.utf8.count == 2 && code.utf8.allSatisfy { $0 < 128 } && NodeRecipe.regionCodes.contains(code.uppercased())
            }
        }

        var issue: String? {
            func plain(_ value: String) -> Bool {
                value.utf8.count <= 256 && !value.unicodeScalars.contains { $0.properties.generalCategory == .control }
            }
            func positive<T: FixedWidthInteger>(_ value: String, _: T.Type) -> Bool {
                value.isEmpty || (value.utf8.allSatisfy { (48...57).contains($0) } && (T(value) ?? 0) > 0)
            }
            switch op {
            case .keep, .remove, .set:
                if name.isEmpty && protocols.isEmpty && minPort.isEmpty && maxPort.isEmpty && source.isEmpty &&
                    regions.isEmpty && endpointValid == nil && tls == nil && udp == nil && ipv6 == nil {
                    return "请至少选择一个匹配条件。"
                }
                if name.utf8.count > 1024 { return "名称正则不能超过 1024 字节。" }
                if let codes = items(regions), !Self.validRegions(codes) {
                    return "请用英文逗号分隔 1 至 32 个支持的地区代码。"
                }
                if let badges = items(protocols), badges.count > 32 || badges.contains(where: { $0.isEmpty || !plain($0) }) {
                    return "请用英文逗号分隔 1 至 32 个协议标记，每项不超过 256 字节。"
                }
                if !positive(minPort, UInt16.self) || !positive(maxPort, UInt16.self) ||
                    (UInt16(minPort) ?? 1) > (UInt16(maxPort) ?? UInt16.max) {
                    return "端口应在 1 至 65535 之间，起始端口不能大于结束端口。"
                }
                if !positive(source, UInt.self) { return "来源应为从 1 开始的列表序号。" }
                if op == .set && setUDP == nil && setTFO == nil { return "请设置 UDP 或 TFO。" }
            case .prefix, .suffix, .rename:
                if !plain(text) { return "文本不能包含控制字符或超过 256 字节。" }
                if op == .rename && !(1...1024).contains(pattern.utf8.count) { return "请填写 1 至 1024 字节的名称正则。" }
            case .priority:
                if !(1...16).contains(priorities.count) || priorities.contains(where: { !(1...1024).contains($0.regex.utf8.count) }) {
                    return "请按优先级填写 1 至 16 条正则，每条 1 至 1024 字节。"
                }
            case .sort, .flag, .deduplicate: break
            }
            return nil
        }

        private enum Key: String, CodingKey {
            case op, when, udp, tfo, text, pattern, replacement, patterns, by, descending
            case remove, keepLast = "keep_last"
        }
        private enum Match: String, CodingKey {
            case name, protocols, minPort = "min_port", maxPort = "max_port", source, tls, udp, ipv6
            case regions, endpointValid = "endpoint_valid"
        }

        func encode(to encoder: Encoder) throws {
            var fields = encoder.container(keyedBy: Key.self)
            try fields.encode(op, forKey: .op)
            switch op {
            case .keep, .remove, .set:
                var match = fields.nestedContainer(keyedBy: Match.self, forKey: .when)
                if !name.isEmpty { try match.encode(name, forKey: .name) }
                try match.encodeIfPresent(items(protocols), forKey: .protocols)
                try match.encodeIfPresent(items(regions), forKey: .regions)
                try match.encodeIfPresent(endpointValid, forKey: .endpointValid)
                try match.encodeIfPresent(UInt16(minPort), forKey: .minPort)
                try match.encodeIfPresent(UInt16(maxPort), forKey: .maxPort)
                try match.encodeIfPresent(UInt(source), forKey: .source)
                try match.encodeIfPresent(tls, forKey: .tls)
                try match.encodeIfPresent(udp, forKey: .udp)
                try match.encodeIfPresent(ipv6, forKey: .ipv6)
                if op == .set {
                    try fields.encodeIfPresent(setUDP, forKey: .udp)
                    try fields.encodeIfPresent(setTFO, forKey: .tfo)
                }
            case .flag: try fields.encode(removeFlag, forKey: .remove)
            case .deduplicate: try fields.encode(keepLast, forKey: .keepLast)
            case .prefix, .suffix: try fields.encode(text, forKey: .text)
            case .rename:
                try fields.encode(pattern, forKey: .pattern)
                try fields.encode(text, forKey: .replacement)
            case .priority: try fields.encode(priorities.map(\.regex), forKey: .patterns)
            case .sort:
                try fields.encode(by, forKey: .by)
                try fields.encode(descending, forKey: .descending)
            }
        }

        init(from decoder: Decoder) throws {
            let fields = try decoder.container(keyedBy: Key.self)
            op = try fields.decode(Operation.self, forKey: .op)
            switch op {
            case .keep, .remove, .set:
                try NodeRecipe.requireKeys(decoder, op == .set ? ["op", "when", "udp", "tfo"] : ["op", "when"])
                let condition = try fields.superDecoder(forKey: .when)
                try NodeRecipe.requireKeys(condition, ["name", "protocols", "min_port", "max_port", "source", "tls", "udp", "ipv6",
                                                       "regions", "endpoint_valid"])
                let match = try condition.container(keyedBy: Match.self)
                if let regex = try match.decodeIfPresent(String.self, forKey: .name) {
                    guard !regex.isEmpty else { throw Failure("名称正则不能为空。") }
                    name = regex
                }
                if let values = try match.decodeIfPresent([String].self, forKey: .protocols) {
                    guard !values.isEmpty, values.allSatisfy({ !$0.isEmpty && !$0.contains(",") && $0 == $0.trimmingCharacters(in: .whitespaces) }) else {
                        throw Failure("协议标记无效。")
                    }
                    protocols = values.joined(separator: ",")
                }
                if match.contains(.regions) {
                    let codes = try match.decode([String].self, forKey: .regions)
                    // Validate before joining so a single "HK,JP" cannot become two conditions.
                    guard Self.validRegions(codes) else { throw Failure("地区代码无效。") }
                    regions = codes.joined(separator: ",")
                }
                if match.contains(.endpointValid) { endpointValid = try match.decode(Bool.self, forKey: .endpointValid) }
                minPort = try match.decodeIfPresent(UInt16.self, forKey: .minPort).map(String.init) ?? ""
                maxPort = try match.decodeIfPresent(UInt16.self, forKey: .maxPort).map(String.init) ?? ""
                source = try match.decodeIfPresent(UInt.self, forKey: .source).map(String.init) ?? ""
                tls = try match.decodeIfPresent(Bool.self, forKey: .tls)
                udp = try match.decodeIfPresent(Bool.self, forKey: .udp)
                ipv6 = try match.decodeIfPresent(Bool.self, forKey: .ipv6)
                setUDP = try fields.decodeIfPresent(Bool.self, forKey: .udp)
                setTFO = try fields.decodeIfPresent(Bool.self, forKey: .tfo)
            case .flag:
                try NodeRecipe.requireKeys(decoder, ["op", "remove"])
                removeFlag = try fields.decode(Bool.self, forKey: .remove)
            case .deduplicate:
                try NodeRecipe.requireKeys(decoder, ["op", "keep_last"])
                if fields.contains(.keepLast) { keepLast = try fields.decode(Bool.self, forKey: .keepLast) }
            case .prefix, .suffix:
                try NodeRecipe.requireKeys(decoder, ["op", "text"])
                text = try fields.decode(String.self, forKey: .text)
            case .rename:
                try NodeRecipe.requireKeys(decoder, ["op", "pattern", "replacement"])
                pattern = try fields.decode(String.self, forKey: .pattern)
                text = try fields.decode(String.self, forKey: .replacement)
            case .priority:
                try NodeRecipe.requireKeys(decoder, ["op", "patterns"])
                let patterns = try fields.decode([String].self, forKey: .patterns)
                guard (1...16).contains(patterns.count) else { throw Failure("请填写 1 至 16 条优先级正则。") }
                priorities = patterns.map { Priority(regex: $0) }
            case .sort:
                try NodeRecipe.requireKeys(decoder, ["op", "by", "descending"])
                by = try fields.decode(SortKey.self, forKey: .by)
                if fields.contains(.descending) { descending = try fields.decode(Bool.self, forKey: .descending) }
            }
        }
    }

    init(steps: [Step] = []) { self.steps = steps }

    // JSONDecoder ignores unknown fields by default. Fail closed instead of turning an
    // unsupported operation or a misspelled condition into a broader match.
    private struct Field: CodingKey {
        let stringValue: String
        var intValue: Int? { nil }
        init?(stringValue: String) { self.stringValue = stringValue }
        init?(intValue: Int) { return nil }
    }
    private static func requireKeys(_ decoder: Decoder, _ allowed: Set<String>) throws {
        let keys = try decoder.container(keyedBy: Field.self).allKeys
        guard keys.allSatisfy({ allowed.contains($0.stringValue) }) else { throw Failure("处理链包含不支持的字段。") }
    }

    private enum CodingKeys: String, CodingKey { case version, steps }

    init(from decoder: Decoder) throws {
        try Self.requireKeys(decoder, ["version", "steps"])
        let document = try decoder.container(keyedBy: CodingKeys.self)
        guard try document.decode(Int.self, forKey: .version) == 1 else { throw Failure("不支持该处理链版本。") }
        var list = try document.nestedUnkeyedContainer(forKey: .steps)
        steps = []
        while !list.isAtEnd {
            guard steps.count < Self.maxSteps else { throw Failure("处理链最多 32 步。") }
            do { steps.append(try list.decode(Step.self)) }
            catch {
                let detail = (error as? Failure)?.message ?? "操作或条件格式无效。"
                throw Failure("处理链第 \(steps.count + 1) 步：\(detail)")
            }
        }
    }

    func checkedData() throws -> Data {
        guard (1...Self.maxSteps).contains(steps.count) else { throw Failure("处理链须包含 1 至 32 步。") }
        for (i, step) in steps.enumerated() {
            if let issue = step.issue { throw Failure("处理链第 \(i + 1) 步：\(issue)") }
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = .withoutEscapingSlashes
        let data = try encoder.encode(self)
        guard data.count <= Self.limit else { throw Failure("处理链不能超过 64 KiB。") }
        return data
    }

    static func load(_ file: URL) async throws -> Self {
        do {
            let data = try ScopedDocument.read(file, minimum: 1, maximum: limit, localOnly: true).0
            let recipe = try JSONDecoder().decode(Self.self, from: data)
            _ = try recipe.checkedData()
            return recipe
        } catch let failure as Failure { throw failure }
        catch { throw Failure("请选择有效的本地处理链文件，不超过 64 KiB。") }
    }

    func save(in folder: URL, name: String) async throws {
        let filename = name + ".recipe.json"
        guard NodeListConversion.Options.validFilename(filename, stem: name) else { throw Failure("请输入有效的处理链文件名。") }
        let data = try checkedData()
        do { try ScopedDocument.publish(data, in: folder, filename: filename, localOnly: true) }
        catch ProfileBackup.Failure.collision { throw Failure("处理链文件已存在，未覆盖。请更改名称或文件夹。") }
        catch { throw Failure("无法新建处理链文件，请检查本地文件夹权限。") }
    }
}
