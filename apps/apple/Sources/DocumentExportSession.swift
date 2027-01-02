import Foundation
import Observation

// A picker completion is only a selection. It never authorizes publication.
@MainActor @Observable
final class DocumentExportSession {
    struct Picker: Identifiable {
        let id = UUID()
        let folder: Bool
    }

    let tool: ReviewedDocument.Tool
    var from = ReviewedDocument.Format.clash { didSet { cancel() } }
    var to = ReviewedDocument.Format.clash { didSet { cancel() } }
    private(set) var operation: Task<Void, Never>?
    private(set) var picker: Picker?
    private(set) var message = ""
    private var review: ReviewedDocument.Review?
    private var folder: URL?
    var summary: ReviewedDocument.Summary? { review?.summary }
    var reviewID: UUID? { review?.id }
    var isExample: Bool { review != nil && review?.source == nil }
    var awaitingConfirmation: Bool { folder != nil }

    init(tool: ReviewedDocument.Tool) { self.tool = tool }

    func cancel() {
        operation?.cancel()
        operation = nil
        picker = nil
        review = nil
        folder = nil
        message = ""
    }

    func chooseInput() {
        cancel()
        picker = Picker(folder: false)
    }

    func chooseFolder(for id: UUID) {
        guard id == reviewID, folder == nil, picker == nil else { return }
        picker = Picker(folder: true)
    }

    func complete(_ ticket: Picker, url: URL?, failed: Bool = false) {
        guard ticket.id == picker?.id else { return }
        picker = nil
        guard let url else {
            cancel()
            if failed { message = "无法打开所选项目，请重新选择本地文件或文件夹。" }
            return
        }
        if ticket.folder { folder = url } else { preview(.file(url)) }
    }

    func preview(_ input: ReviewedDocument.Input) {
        cancel()
        message = "正在离线审阅…"
        operation = Task { [tool, from, to] in
            do {
                let result = try await ReviewedDocument.preview(tool, input: input, from: from, to: to)
                try Task.checkCancellation()
                review = result
                message = ""
            } catch {
                guard !Task.isCancelled else { return }
                message = (error as? ReviewedDocument.Failure)?.message ?? "无法审阅，请检查所选文件。"
            }
            operation = nil
        }
    }

    func confirm(_ id: UUID) {
        guard let review, id == review.id, let folder else { return }
        cancel()
        message = "正在复核并新建文件…"
        operation = Task {
            do {
                try await ReviewedDocument.publish(review, in: folder)
                try Task.checkCancellation()
                message = "已在所选文件夹中新建文件。没有更改当前配置。"
            } catch {
                guard !Task.isCancelled else { return }
                message = (error as? ReviewedDocument.Failure)?.message ?? "无法导出，请重新审阅。"
            }
            operation = nil
        }
    }
}

// Built-in examples use the same private preview and confirmation as local files.
extension ReviewedDocument.Kind {
    var example: String {
        switch self {
        case .ruleSet:
            #"{"version":1,"artifact":{"kind":"rule-set","behavior":"classical","format":"text","rules":["DOMAIN,office.test"]}}"#
        case .module:
            #"{"version":1,"artifact":{"kind":"module","name":"Office","hosts":{"office.test":"192.0.2.53"},"rules":["DOMAIN,office.test,REJECT"]}}"#
        case .subscription:
            #"{"version":1,"artifact":{"kind":"subscription","selector":"Office","nodes":{"from":"uri-list","to":"clash","inputs":["socks5://edge.test:1080#One"]},"rules":["DOMAIN,office.test,Office","MATCH,REJECT"]}}"#
        }
    }
}

extension ReviewedDocument.Format {
    var example: String {
        switch self {
        case .clash:
            """
            proxies: [{name: One, type: socks5, server: edge.test, port: 1080}]
            proxy-groups: [{name: Office, type: select, proxies: [One]}]
            rules: ['DOMAIN,office.test,Office', 'MATCH,DIRECT']
            """
        case .singbox:
            #"{"outbounds":[{"type":"socks","tag":"One","server":"edge.test","server_port":1080}],"route":{"final":"One"}}"#
        case .surge:
            """
            [Proxy]
            One = socks5, edge.test, 1080
            [Rule]
            DOMAIN,office.test,One
            FINAL,DIRECT
            """
        }
    }
}
