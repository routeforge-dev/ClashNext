import CNProfile
import Darwin
import Foundation

// All three offline operations use the same owned response and approval ABI.
enum ReviewedJSON {
    typealias Renderer = (UnsafePointer<UInt8>?, Int, UnsafePointer<UInt8>?, Int) -> UnsafeMutablePointer<CChar>?
    static let limit = 16 * 1024 * 1024

    static func call<Reply: Decodable>(_ render: Renderer, request: Data, revision: Data?) throws -> Reply? {
        try Task.checkCancellation()
        let result = request.withUnsafeBytes { (buffer: UnsafeRawBufferPointer) in
            let input = buffer.bindMemory(to: UInt8.self).baseAddress
            guard let revision else { return render(input, buffer.count, nil, 0) }
            return revision.withUnsafeBytes { (expected: UnsafeRawBufferPointer) in
                render(input, buffer.count, expected.bindMemory(to: UInt8.self).baseAddress, expected.count)
            }
        }
        guard let result else { return nil }
        let data = Data(bytesNoCopy: result, count: strlen(result), deallocator: .custom { pointer, _ in
            cn_json_free(pointer.assumingMemoryBound(to: CChar.self))
        })
        try Task.checkCancellation()
        return try JSONDecoder().decode(Reply.self, from: data)
    }
}

enum ReviewedDocument {
    enum Tool: String, Identifiable, Sendable {
        case artifact, profile
        var id: String { rawValue }
        var title: String { self == .artifact ? "模板产物" : "完整配置转换" }
        var limit: Int { self == .artifact ? ReviewedJSON.limit : Int(CN_MAX_PROFILE_BYTES) }
        var render: ReviewedJSON.Renderer {
            switch self {
            case .artifact: cn_sub_artifact_json
            case .profile: cn_profile_conversion_json
            }
        }
    }

    enum Format: String, Sendable {
        case clash, singbox, surge
        var title: String {
            switch self {
            case .clash: "Clash"
            case .singbox: "sing-box"
            case .surge: "Surge"
            }
        }
    }

    enum Kind: String, Decodable, Sendable {
        case ruleSet = "rule-set", module, subscription
        var title: String {
            switch self {
            case .ruleSet: "规则集"
            case .module: "模块"
            case .subscription: "订阅配置"
            }
        }
    }

    struct Summary: Equatable, Sendable {
        let kind: Kind?
        let nodes, rules, bytes: Int
        let groups: Int?
    }

    struct Review: Sendable {
        let id = UUID()
        let summary: Summary
        let tool: Tool
        let request, revision: Data
        let source: Source?
        let suffix: String
    }

    enum Input: Sendable {
        case file(URL), example(String)
    }

    struct Source: Sendable {
        let url: URL
        let device: dev_t
        let inode: ino_t
        let bytes: Data

        init(_ url: URL, tool: Tool) throws {
            self.url = url
            (bytes, device, inode) = try ScopedDocument.read(url, minimum: 1, maximum: tool.limit, localOnly: true)
        }

        func check() throws {
            let (current, dev, ino) = try ScopedDocument.read(url, minimum: bytes.count, maximum: bytes.count, localOnly: true)
            guard dev == device, ino == inode, current == bytes else { throw Failure.stale }
        }
    }

    struct Failure: Error {
        let message: String
        init(_ message: String) { self.message = message }
        static let stale = Failure("文件或审阅已变更，请重新选择并审阅。")
    }

    private struct Profile: Encodable {
        let from, to, profile: String
    }

    private struct Reply: Decodable {
        let status: String
        let revision, document, category: String?
        let kind: Kind?
        let nodes, groups, rules, bytes: Int?

        func summary(for tool: Tool) throws -> Summary {
            if status == "conflict" { throw Failure.stale }
            if status == "unsupported" {
                let loss = switch category {
                case "providers": "外部提供器"
                case "source_options": "来源选项"
                case "encoding": "目标格式编码"
                case "readback": "回读校验"
                case "size": "输出大小"
                case "nodes": "节点"
                case "groups": "策略组"
                case "rules": "规则"
                case "dns": "DNS"
                case "takeover": "接管与嗅探"
                case "settings": "其他配置项"
                default: "未支持的配置项"
                }
                throw Failure("无法无损转换：\(loss)。请检查来源或更换目标格式。")
            }
            guard let nodes, nodes >= 0, let rules, rules >= 0, let bytes, (1...Int(CN_MAX_PROFILE_BYTES)).contains(bytes),
                  tool == .artifact ? (kind != nil && groups == nil) : (kind == nil && (groups ?? -1) >= 0) else {
                throw Failure(tool == .artifact ? "模板无效，请检查 JSON 结构、规则和节点。" : "配置无效，请检查文件内容和来源格式。")
            }
            return Summary(kind: kind, nodes: nodes, rules: rules, bytes: bytes, groups: groups)
        }
    }

    static func preview(_ tool: Tool, input selection: Input, from: Format, to: Format) async throws -> Review {
        try Task.checkCancellation()
        let source: Source?
        let input: Data
        switch selection {
        case .file(let file):
            let snapshot: Source
            do { snapshot = try Source(file, tool: tool) }
            catch { throw Failure("无法读取。请选择大小符合要求的非空本地文件。") }
            source = snapshot
            input = snapshot.bytes
        case .example(let example):
            source = nil
            input = Data(example.utf8)
        }
        let request: Data
        switch tool {
        case .artifact:
            // The revision includes JSON whitespace and key order. Never re-encode a template.
            request = input
        case .profile:
            guard let text = String(data: input, encoding: .utf8) else { throw Failure("请选择 UTF-8 配置文件。") }
            let encoder = JSONEncoder()
            encoder.outputFormatting = .withoutEscapingSlashes
            request = try encoder.encode(Profile(from: from.rawValue, to: to.rawValue, profile: text))
        }
        guard request.count <= ReviewedJSON.limit else { throw Failure("请求超过 16 MiB，请减小文件。") }
        guard let reply: Reply = try ReviewedJSON.call(tool.render, request: request, revision: nil) else { throw Failure.stale }
        let summary = try reply.summary(for: tool)
        guard reply.status == "preview", reply.document == nil, let revision = reply.revision,
              revision.utf8.count == 64, revision.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) })
        else { throw Failure.stale }
        let suffix: String
        switch summary.kind {
        case .ruleSet:
            struct Template: Decodable {
                struct Artifact: Decodable { let format: String }
                let artifact: Artifact
            }
            suffix = try JSONDecoder().decode(Template.self, from: request).artifact.format == "json" ? "json" : "list"
        case .module: suffix = "sgmodule"
        case .subscription: suffix = "yaml"
        case nil: suffix = to == .clash ? "yaml" : "json"
        }
        return Review(summary: summary, tool: tool, request: request, revision: Data(revision.utf8), source: source, suffix: suffix)
    }

    static func publish(_ review: Review, in folder: URL) async throws {
        guard let reply: Reply = try ReviewedJSON.call(review.tool.render, request: review.request, revision: review.revision),
              try reply.summary(for: review.tool) == review.summary, reply.status == "rendered",
              reply.revision?.utf8.elementsEqual(review.revision) == true,
              let document = reply.document, document.utf8.count == review.summary.bytes else { throw Failure.stale }
        try Task.checkCancellation()
        do { try review.source?.check() } catch { throw Failure.stale }
        try Task.checkCancellation()
        do {
            let name = "ClashNext-\(review.id.uuidString).\(review.suffix)"
            try ScopedDocument.publish(Data(document.utf8), in: folder, filename: name, localOnly: true)
        } catch ProfileBackup.Failure.collision {
            throw Failure("同名文件已存在，未覆盖。请重新审阅。")
        } catch {
            throw Failure("无法新建文件，请检查本地文件夹权限后重新审阅。")
        }
    }
}
