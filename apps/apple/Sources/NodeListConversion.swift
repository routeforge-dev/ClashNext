import CNProfile
import Darwin
import Foundation
import Observation

// The sheet owns this session. Neither source URLs nor documents enter the profile store.
@MainActor @Observable
final class NodeListConversion {
    enum Format: String, CaseIterable, Sendable {
        case uri = "uri-list", clash, surge = "surge-list", singbox, auto
        case surgeMac = "surge-mac", loon, qx, surfboard, egern, shadowrocket, stash, mihomo, json, v2ray

        static let sources: [Self] = [.uri, .clash, .surge, .singbox, .auto]
        static let additional: [Self] = [.surgeMac, .loon, .qx, .surfboard, .egern, .shadowrocket, .stash, .mihomo, .json, .v2ray]

        var title: String {
            switch self {
            case .uri: "URI / Base64"
            case .clash: "Clash YAML"
            case .surge: "Surge 列表"
            case .singbox: "Sing-box JSON"
            case .auto: "逐文件自动识别"
            case .surgeMac: "Surge Mac"
            case .loon: "Loon"
            case .qx: "Quantumult X"
            case .surfboard: "Surfboard"
            case .egern: "Egern"
            case .shadowrocket: "Shadowrocket"
            case .stash: "Stash"
            case .mihomo: "Clash.Meta / Mihomo"
            case .json: "JSON"
            case .v2ray: "V2Ray / Base64"
            }
        }
    }

    struct Options: Sendable {
        var from = Format.uri
        var to = Format.clash
        var filter = ""
        var exclude = ""
        var sort = false
        var deduplicate = false
        var name = "nodes"
        var recipe = NodeRecipe()
        var useRecipe = false

        mutating func addStep(_ operation: NodeRecipe.Operation) -> UUID? {
            guard recipe.steps.count < NodeRecipe.maxSteps else { return nil }
            if recipe.steps.isEmpty { useRecipe = true }
            let step = NodeRecipe.Step(operation)
            recipe.steps.append(step)
            return step.id
        }

        mutating func moveStep(_ index: Int, by offset: Int) {
            recipe.steps.swapAt(index, index + offset)
        }

        mutating func removeStep(_ index: Int) {
            recipe.steps.remove(at: index)
            if recipe.steps.isEmpty { useRecipe = false }
        }

        mutating func clearRecipe() {
            recipe.steps.removeAll()
            useRecipe = false
        }

        var suffix: String {
            switch to {
            case .uri, .v2ray: ".txt"
            case .clash, .mihomo, .egern, .shadowrocket, .stash: ".yaml"
            case .surge, .surgeMac, .loon, .qx, .surfboard: ".list"
            case .singbox, .json: ".json"
            case .auto: ""
            }
        }
        var filename: String { name + suffix }
        var validName: Bool { Self.validFilename(filename, stem: name) }
        static func validFilename(_ filename: String, stem name: String) -> Bool {
            !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !name.hasPrefix(".") &&
            !name.utf8.contains(0x2f) && !name.utf8.contains(0x3a) && name.rangeOfCharacter(from: .controlCharacters) == nil &&
            filename.utf8.count <= 255
        }
    }

    struct Source: Identifiable, Sendable {
        let id: Int
        let bytes: Int
        fileprivate let text: String
    }

    struct StepCounts: Decodable, Equatable, Sendable {
        let step, before, removed, changed, after: Int
    }

    struct Summary: Equatable, Sendable {
        let sources, nodes, filtered, duplicates, bytes: Int
        let steps: [StepCounts]
    }

    private var current = Options()
    var options: Options {
        get { current }
        set { cancel(); current = newValue }
    }
    private(set) var sources: [Source] = []
    private(set) var operation: Task<Void, Never>?
    private(set) var message = ""
    private var nextID = 1
    private var review: NodeListBridge.Review?
    private var destination: URL?
    var summary: Summary? { review?.summary }
    var awaitingConfirmation: Bool { destination != nil }

    func cancel() {
        operation?.cancel()
        operation = nil
        review = nil
        destination = nil
        message = ""
    }

    func pickerFailed() {
        cancel()
        message = "无法打开所选项目，请重新选择本地文件或文件夹。"
    }

    func clear() {
        cancel()
        sources.removeAll()
        nextID = 1
    }

    func remove(_ index: Int) {
        cancel()
        sources.remove(at: index)
    }

    func move(_ index: Int, by offset: Int) {
        cancel()
        sources.swapAt(index, index + offset)
    }

    func append(_ files: [URL]) {
        let remaining = NodeListBridge.inputLimit - sources.reduce(0) { $0 + $1.bytes }
        perform("正在读取本地文件…") { [self] in
            let added = try await NodeListBridge.load(files, remaining: remaining, firstID: nextID)
            try Task.checkCancellation()
            sources.append(contentsOf: added)
            nextID += added.count
        }
    }

    func saveRecipe(in folder: URL, name: String) {
        perform("正在保存处理链…", success: "已新建本地处理链文件，不含输入列表。") { [self] in
            try await options.recipe.save(in: folder, name: name)
        }
    }

    func loadRecipe(_ file: URL) {
        perform("正在读取处理链…", success: "已载入并启用处理链。请核对步骤后重新预览。") { [self] in
            let recipe = try await NodeRecipe.load(file)
            try Task.checkCancellation()
            current.recipe = recipe
            current.useRecipe = true
        }
    }

    func preview() {
        perform("正在离线转换…") { [self] in
            let result = try await NodeListBridge.preview(sources, options: options)
            try Task.checkCancellation()
            review = result
        }
    }

    func selectFolder(_ folder: URL?) {
        guard review != nil, let folder else { cancel(); return }
        destination = folder
    }

    func confirmExport() {
        guard let review, let destination, options.validName else { return }
        let filename = options.filename
        perform("正在写入新文件…", success: "已导出新文件，未更改当前配置。") {
            try await NodeListBridge.export(review, in: destination, filename: filename)
        }
    }

    private func perform(_ progress: String, success: String = "", _ action: @escaping @MainActor () async throws -> Void) {
        cancel()
        message = progress
        operation = Task {
            guard !Task.isCancelled else { return }
            do {
                try await action()
                guard !Task.isCancelled else { return }
                message = success
            } catch {
                guard !Task.isCancelled else { return }
                message = (error as? NodeListBridge.Failure)?.message ?? (error as? NodeRecipe.Failure)?.message
                    ?? "无法完成转换，请重新预览。"
            }
            operation = nil
        }
    }
}

// Async entry points run native conversion and coordinated file I/O off the main actor.
private enum NodeListBridge {
    static let inputLimit = 8 * 1024 * 1024
    private static let requestLimit = 16 * 1024 * 1024

    struct Failure: Error {
        let message: String
        init(_ message: String) { self.message = message }
    }

    struct Review: Sendable {
        let summary: NodeListConversion.Summary
        let request: Data
        let revision: Data
    }

    private struct Request: Encodable {
        let from, to: String
        let inputs: [String]
        let filter, exclude: String?
        let sort, deduplicate: Bool
        let recipe: NodeRecipe?
    }

    private struct Reply: Decodable {
        let status: String
        let revision, document, reason: String?
        let sources, nodes, filtered, duplicates, bytes, input, line, node: Int?
        let steps: [NodeListConversion.StepCounts]?
        let step: Int?

        var failure: Failure {
            if status == "conflict" { return Failure("本次预览已失效，请重新预览。") }
            let message = switch reason {
            case "recipe": "处理链无效，请检查正则、条件、重名或节点依赖。"
            case "filter": "包含或排除的正则表达式无效。"
            case "size": "列表或导出内容过大，请减少节点。"
            case "link": "链接无效或不受支持。"
            case "input": "列表无效，请检查来源格式和文件内容。"
            case "duplicate": "节点重名，请检查内容或启用相同节点去重。"
            case "empty": "未选中节点，请调整筛选条件。"
            case "unsupported": "目标格式不支持此节点。"
            case "lossy_conversion": "转换会改变节点或依赖，已停止导出。"
            default: "无法转换，请检查输入后重新预览。"
            }
            var position = ""
            if let step, step > 0 { position += "处理链第 \(step) 步：" }
            if let input { position += "列表 \(input) " }
            if let line { position += "第 \(line) 行 " }
            if let node { position += "节点 \(node) " }
            return Failure(position + message)
        }
    }

    static func load(_ urls: [URL], remaining: Int, firstID: Int) async throws -> [NodeListConversion.Source] {
        var result: [NodeListConversion.Source] = []
        var available = remaining
        for url in urls {
            try Task.checkCancellation()
            let data: Data
            do {
                data = try ScopedDocument.read(url, minimum: 1, maximum: available, localOnly: true).0
            } catch {
                throw Failure("无法读取所选第 \(result.count + 1) 份文件。请选择非空的本地文件，合计不超过 8 MiB。")
            }
            guard let text = String(data: data, encoding: .utf8) else {
                throw Failure("所选第 \(result.count + 1) 份文件不是有效的 UTF-8 文本。")
            }
            result.append(.init(id: firstID + result.count, bytes: data.count, text: text))
            available -= data.count
        }
        return result
    }

    static func preview(_ sources: [NodeListConversion.Source], options: NodeListConversion.Options) async throws -> Review {
        if options.from == .uri, let index = sources.firstIndex(where: { $0.bytes > inputLimit / 2 }) {
            throw Failure("列表 \(index + 1) 超过单份 URI 列表的 4 MiB 上限。")
        }
        let recipe = options.useRecipe ? options.recipe : nil
        _ = try recipe?.checkedData()
        let encoder = JSONEncoder()
        encoder.outputFormatting = .withoutEscapingSlashes
        let request = try encoder.encode(Request(from: options.from.rawValue, to: options.to.rawValue,
            inputs: sources.map(\.text), filter: options.filter.isEmpty ? nil : options.filter,
            exclude: options.exclude.isEmpty ? nil : options.exclude, sort: recipe == nil && options.sort,
            deduplicate: options.deduplicate, recipe: recipe))
        guard request.count <= requestLimit else { throw Failure("转换请求超过 16 MiB，请减少输入。") }
        let reply = try call(request, revision: nil)
        guard reply.status == "preview", reply.document == nil, let revision = reply.revision,
              revision.utf8.count == 64, revision.utf8.allSatisfy({ $0 < 128 }), reply.sources == sources.count,
              let nodes = reply.nodes, let filtered = reply.filtered, let duplicates = reply.duplicates,
              let bytes = reply.bytes else { throw reply.failure }
        let steps = reply.steps ?? []
        guard steps.count == (recipe?.steps.count ?? 0),
              steps.enumerated().allSatisfy({ $0.element.step == $0.offset + 1 }) else {
            throw Failure("处理链回执与步骤不一致，请重新预览。")
        }
        return Review(summary: .init(sources: sources.count, nodes: nodes, filtered: filtered,
                                     duplicates: duplicates, bytes: bytes, steps: steps),
                      request: request, revision: Data(revision.utf8))
    }

    static func export(_ review: Review, in folder: URL, filename: String) async throws {
        let reply = try call(review.request, revision: review.revision)
        guard reply.status == "rendered", let revision = reply.revision, revision.utf8.elementsEqual(review.revision),
              (reply.steps ?? []) == review.summary.steps,
              let document = reply.document, document.utf8.count == review.summary.bytes else { throw reply.failure }
        try Task.checkCancellation()
        do {
            try ScopedDocument.publish(Data(document.utf8), in: folder, filename: filename, localOnly: true)
        } catch ProfileBackup.Failure.collision {
            throw Failure("文件已存在，未覆盖。请更改文件名或选择其他文件夹后重新预览。")
        } catch {
            throw Failure("无法新建文件，请检查本地文件夹权限后重新预览。")
        }
    }

    private static func call(_ request: Data, revision: Data?) throws -> Reply {
        try Task.checkCancellation()
        let result: UnsafeMutablePointer<CChar>? = request.withUnsafeBytes { (buffer: UnsafeRawBufferPointer) in
            let input = buffer.bindMemory(to: UInt8.self).baseAddress
            guard let revision else { return cn_node_list_json(input, buffer.count, nil, 0) }
            return revision.withUnsafeBytes { (expected: UnsafeRawBufferPointer) in
                cn_node_list_json(input, buffer.count, expected.bindMemory(to: UInt8.self).baseAddress, expected.count)
            }
        }
        guard let result else { throw Failure("无法读取转换结果，请检查输入。") }
        let data = Data(bytesNoCopy: result, count: strlen(result), deallocator: .custom { pointer, _ in
            cn_json_free(pointer.assumingMemoryBound(to: CChar.self))
        })
        return try JSONDecoder().decode(Reply.self, from: data)
    }
}
