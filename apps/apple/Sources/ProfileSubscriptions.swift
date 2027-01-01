import Foundation
import Observation

@MainActor
@Observable
final class ProfileSubscriptions {
    typealias Fetch = @Sendable (URL) async throws -> Data
    enum Copy: Sendable { case candidate, confirmed, previous }

    // A token identifies one visit to a source, not only a URL or a profile hash. Switching
    // away and back, re-fetching identical bytes or removing the source invalidates it.
    struct Choice: Sendable {
        fileprivate let ticket: UUID
        let source: SubscriptionSource
        let copy: Copy
        let candidate: InspectedProfile?
        let archive: SubscriptionArchive

        func read() throws -> InspectedProfile {
            switch copy {
            case .candidate:
                guard let candidate else { throw SubscriptionProblem.stale }
                return candidate
            case .confirmed, .previous:
                guard let version = copy == .previous ? source.previous : source.confirmed else {
                    throw SubscriptionProblem.stale
                }
                return try archive.read(version, source: source)
            }
        }
    }

    private let archive: SubscriptionArchive
    private let keychain: SubscriptionAddresses
    private let fetch: Fetch
    private var index: Data?
    private var ticket = UUID()
    private var foreground: UUID?
    private var sessionAddresses = [UUID: URL]()
    private var candidates = [UUID: InspectedProfile]()
    private var problems = [UUID: SubscriptionProblem]()
    private var unchanged = Set<UUID>()
    @ObservationIgnored private var download: Task<InspectedProfile, Error>?
    @ObservationIgnored private var timer: Task<Void, Never>?
    private(set) var sources: [SubscriptionSource] = []
    private(set) var selectedID: UUID?
    private(set) var refreshingID: UUID?
    private(set) var busy = false
    private(set) var loaded = false
    private(set) var notice = ""
    static let interval: TimeInterval = 15 * 60
    static let maximumSources = 16

    static func host(copy: ManagedClashCopy) -> ProfileSubscriptions {
        #if targetEnvironment(simulator) || (os(macOS) && DEBUG)
        if ProcessInfo.processInfo.arguments.contains("--temporary-subscriptions-test") {
            let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
            return ProfileSubscriptions(copy: ManagedClashCopy(root: root), keychain: SubscriptionAddresses(enabled: false))
        }
        #endif
        return ProfileSubscriptions(copy: copy)
    }

    init(copy: ManagedClashCopy, keychain: SubscriptionAddresses = SubscriptionAddresses(enabled: true),
         fetch: @escaping Fetch = SubscriptionDownload.fetch) {
        archive = SubscriptionArchive(copy: copy)
        self.keychain = keychain
        self.fetch = fetch
    }

    var selected: SubscriptionSource? { sources.first { $0.id == selectedID } }
    var canManage: Bool { foreground != nil && loaded && !busy }
    func canFetch(_ source: SubscriptionSource) -> Bool { source.inKeychain || sessionAddresses[source.id] != nil }
    func hasCandidate(_ id: UUID) -> Bool { candidates[id] != nil }
    func sessionOnly(_ source: SubscriptionSource) -> Bool { !source.inKeychain || sessionAddresses[source.id] != nil }
    func problem(_ id: UUID) -> SubscriptionProblem? { problems[id] }

    func health(_ source: SubscriptionSource) -> String {
        if refreshingID == source.id { return "正在下载并校验…" }
        if let problem = problems[source.id] { return problem.message }
        if !canFetch(source) { return "需要重新输入原地址才能刷新。" }
        if candidates[source.id] != nil { return "校验通过，待审阅" }
        if unchanged.contains(source.id) { return "校验通过，内容未变" }
        if source.confirmed != nil { return "有已确认副本" }
        return "等待刷新"
    }

    func setActive(_ active: Bool) {
        guard active != (foreground != nil) else { return }
        ticket = UUID()
        if !active {
            foreground = nil
            timer?.cancel()
            timer = nil
            download?.cancel()
            sessionAddresses.removeAll()
            return
        }
        foreground = UUID()
        if !loaded { reload() } else { schedule() }
    }

    func reload() {
        guard !busy, refreshingID == nil else { return }
        do {
            let (bytes, list) = try archive.load()
            guard list.count <= Self.maximumSources else { throw SubscriptionProblem.storage }
            index = bytes
            sources = list
            sessionAddresses = sessionAddresses.filter { id, url in list.contains { $0.id == id && $0.matches(url) } }
            candidates.removeAll()
            problems.removeAll()
            unchanged.removeAll()
            selectedID = list.first?.id
            ticket = UUID()
            notice = ""
            loaded = true
            schedule()
        } catch {
            loaded = false
            notice = SubscriptionProblem.storage.message
        }
    }

    // Serialize the small index update and its in-memory publication on the same actor turn.
    // Profile inspection, file staging, keychain and networking never run on the UI thread.
    private func publish(_ list: [SubscriptionSource]) throws {
        do { index = try archive.publish(list, replacing: index) }
        catch RuntimePreferences.Failure.unconfirmed {
            loaded = false
            notice = SubscriptionProblem.storage.message
            throw RuntimePreferences.Failure.unconfirmed
        } catch {
            notice = SubscriptionProblem.storage.message
            throw SubscriptionProblem.storage
        }
        sources = list
    }

    func select(_ id: UUID) {
        guard canManage, sources.contains(where: { $0.id == id }) else { return }
        selectedID = id
        ticket = UUID()
        notice = ""
    }

    @discardableResult
    func add(_ text: String, name: String? = nil) async -> Bool {
        guard canManage, let foreground else { return false }
        guard let url = try? SubscriptionDownload.address(text) else {
            notice = SubscriptionProblem.address.message
            return false
        }
        let trimmed = name?.trimmingCharacters(in: .whitespaces)
        let label = trimmed?.isEmpty == true ? nil : trimmed
        if let label, !SubscriptionSource.permits(label, for: url) {
            notice = "名称限 24 个字，可用文字、数字、空格、连字符和下划线。请勿填写地址或密钥。"
            return false
        }
        if let existing = sources.first(where: { $0.matches(url) }) {
            select(existing.id)
            sessionAddresses[existing.id] = url
            problems[existing.id] = nil
            notice = label != nil && label != existing.name ? "已匹配原订阅，保留原名称。" : "已匹配原订阅，未重复添加。"
            return true
        }
        guard sources.count < Self.maximumSources else {
            notice = "最多添加 \(Self.maximumSources) 个订阅。"
            return false
        }
        busy = true
        defer { busy = false }
        let id = UUID()
        let stored = await Task.detached { [keychain] in keychain.save(url, id: id) }.value
        do {
            guard self.foreground == foreground, !Task.isCancelled else { throw SubscriptionProblem.stale }
            let source = SubscriptionSource(id: id, addressHash: SubscriptionSource.fingerprint(url, id: id), inKeychain: stored, name: label)
            try publish(sources + [source])
            if !stored { sessionAddresses[id] = url }
            selectedID = id
            ticket = UUID()
            notice = ""
            return true
        } catch {
            if stored { _ = await Task.detached { [keychain] in keychain.remove(id) }.value }
            return false
        }
    }

    func remove(_ id: UUID) async {
        guard canManage, let source = selected, source.id == id else { return }
        busy = true
        defer { busy = false }
        if refreshingID == id { download?.cancel() }
        if source.inKeychain {
            let removed = await Task.detached { [keychain] in keychain.remove(id) }.value
            guard removed else { notice = "钥匙串删除失败，订阅仍保留。"; return }
        }
        do {
            try publish(sources.filter { $0.id != id })
            ticket = UUID()
            selectedID = sources.first?.id
            sessionAddresses[id] = nil
            candidates[id] = nil
            problems[id] = nil
            unchanged.remove(id)
            notice = "已移除订阅，当前会话和系统隧道未更改。"
            schedule()
            try await Task.detached { [archive] in
                for version in [source.confirmed, source.previous].compactMap({ $0 }) {
                    try archive.delete(version, source: id)
                }
            }.value
        } catch { notice = "移除未完全完成，请检查本机存储并重新载入。" }
    }

    func setAutomatic(_ enabled: Bool, id: UUID) {
        guard canManage, let source = selected, source.id == id, source.automatic != enabled,
              !enabled || canFetch(source), let i = sources.firstIndex(where: { $0.id == id }) else { return }
        var updated = sources
        updated[i].automatic = enabled
        do { try publish(updated) } catch { return }
        if !enabled, refreshingID == id { download?.cancel() }
        schedule()
    }

    private func schedule() {
        timer?.cancel()
        timer = nil
        guard foreground != nil, sources.contains(where: \.automatic) else { return }
        timer = Task { [weak self] in
            while !Task.isCancelled {
                await self?.checkDue()
                do { try await Task.sleep(for: .seconds(60)) } catch { return }
            }
        }
    }

    func checkDue(now: Date = Date()) async {
        for id in sources.map(\.id) {
            guard !Task.isCancelled, canManage, refreshingID == nil else { return }
            guard let source = sources.first(where: { $0.id == id }), source.automatic,
                  candidates[id] == nil, canFetch(source),
                  source.lastAttempt.map({ now.timeIntervalSince($0) >= Self.interval }) ?? true else { continue }
            await refresh(id, now: now)
        }
    }

    func refresh(_ id: UUID, now: Date = Date()) async {
        guard canManage, refreshingID == nil, let foreground,
              let i = sources.firstIndex(where: { $0.id == id }) else { return }
        let source = sources[i]
        guard canFetch(source) else { problems[id] = .unavailable; return }
        var updated = sources
        updated[i].lastAttempt = now
        do { try publish(updated) } catch { return }
        if id == selectedID { ticket = UUID() }
        unchanged.remove(id)
        problems[id] = nil
        refreshingID = id
        let task = Task.detached(priority: .utility) { [fetch, keychain, address = sessionAddresses[id]] in
            let url = try address ?? keychain.load(id)
            guard source.matches(url) else { throw SubscriptionProblem.unavailable }
            try Task.checkCancellation()
            let bytes = try await fetch(url)
            try Task.checkCancellation()
            return try SubscriptionDownload.inspect(bytes, format: ProfileFormat.infer(from: url, data: bytes), title: source.title)
        }
        download = task
        let result = await task.result
        download = nil
        refreshingID = nil
        guard !task.isCancelled, foreground == self.foreground, sources.contains(where: { $0.id == id }) else { return }
        switch result {
        case .success(let profile):
            if profile.report.profile_id != source.confirmed?.digest || profile.format != source.confirmed?.format {
                candidates[id] = profile
            } else {
                candidates[id] = nil
                unchanged.insert(id)
            }
        case .failure(let error as SubscriptionProblem): problems[id] = error
        case .failure(let error as URLError) where error.code == .timedOut: problems[id] = .timeout
        case .failure: problems[id] = .network
        }
    }

    func discardCandidate(_ id: UUID) {
        guard canManage, selectedID == id else { return }
        ticket = UUID()
        candidates[id] = nil
    }

    func choice(_ copy: Copy) -> Choice? {
        guard canManage, let source = selected, refreshingID != source.id else { return nil }
        switch copy {
        case .candidate: guard candidates[source.id] != nil else { return nil }
        case .confirmed: guard source.confirmed != nil else { return nil }
        case .previous: guard source.previous != nil else { return nil }
        }
        ticket = UUID()
        return Choice(ticket: ticket, source: source, copy: copy,
                      candidate: copy == .candidate ? candidates[source.id] : nil, archive: archive)
    }

    func current(_ choice: Choice) -> Bool {
        canManage && ticket == choice.ticket && selected == choice.source && refreshingID != choice.source.id
    }

    func publish(_ choice: Choice, staged: SubscriptionVersion?) throws {
        guard current(choice), let i = sources.firstIndex(where: { $0.id == choice.source.id }) else {
            throw SubscriptionProblem.stale
        }
        var updated = sources
        let source = choice.source
        switch choice.copy {
        case .candidate:
            guard let staged, staged.digest == choice.candidate?.report.profile_id else { throw SubscriptionProblem.stale }
            updated[i].previous = source.confirmed
            updated[i].confirmed = staged
            try publish(updated)
            candidates[source.id] = nil
            if let retired = source.previous {
                do { try archive.delete(retired, source: source.id) }
                catch { notice = "已确认新版本，但无法清理更早的副本。" }
            }
        case .previous:
            updated[i].confirmed = source.previous
            updated[i].previous = source.confirmed
            try publish(updated)
        case .confirmed: break
        }
        unchanged.remove(source.id)
        ticket = UUID()
    }
}
