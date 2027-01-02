import CNProfile
import Darwin
import Dispatch
import Foundation
import Network
import NetworkExtension
import OSLog
import Security

private enum Failure: LocalizedError {
    case configuration(String)
    case credential(OSStatus)
    case session
    case stopped
    case packetFlow

    var errorDescription: String? {
        switch self {
        case .configuration(let reason): return "Tunnel configuration error: \(reason)"
        case .credential(let status): return "Tunnel could not read profile from Keychain (OSStatus \(status))"
        case .session: return "Rust UserspaceTunEngine failed to open profile"
        case .stopped: return "Tunnel stopped during startup"
        case .packetFlow: return "Packet flow terminated"
        }
    }
}
private enum PacketResult {
    case ok
    case again
    case failed

    init(tunStatus: Int32) {
        switch tunStatus {
        case 0: self = .ok
        case 1: self = .again
        default: self = .failed
        }
    }
}

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let logger = Logger(subsystem: "io.routeforge.clashnext.tunnel", category: "PacketTunnel")
    private let queue = DispatchQueue(label: "zone.routeforge.clashnext.packet-flow")
    private let dnsQueue = DispatchQueue(label: "zone.routeforge.clashnext.dns-query")
    private var dnsBusy = false
    private var tunHandle: CNTunHandle = 0
    private var settingsRevision: String?
    private var compiledCnrbURL: URL?
    private var timer: DispatchSourceTimer?
    private var memoryPressure: DispatchSourceMemoryPressure?
    private var pathMonitor: NWPathMonitor?
    private var pollDelay = 10
    private var generation = UUID()
    private var capture = TunnelRequestCapture()
    private var captureExpiry: DispatchSourceTimer?
    private var measurementExpiry: DispatchSourceTimer?
    private var headerExpiry: DispatchSourceTimer?
    private var buffer = [UInt8]()

    #if !(os(macOS) && CN_MACOS_DIRECT)
    private func loadProfile(_ reference: Data) throws -> Data {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "CNKeychainGroup") as? String,
              !group.isEmpty else {
            throw Failure.configuration("missing CNKeychainGroup")
        }
        var strictQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccessGroup as String: group,
            kSecAttrService as String: "zone.routeforge.clashnext.tunnel.profile",
            kSecValuePersistentRef as String: reference,
            kSecReturnData as String: true
        ]
        #if os(macOS)
        strictQuery[kSecUseDataProtectionKeychain as String] = true
        #endif
        var item: CFTypeRef?
        var status = SecItemCopyMatching(strictQuery as CFDictionary, &item)
        if status != errSecSuccess {
            // Fallback: persistent references uniquely identify the keychain item on iOS.
            var minimalQuery: [String: Any] = [
                kSecValuePersistentRef as String: reference,
                kSecReturnData as String: true
            ]
            #if os(macOS)
            minimalQuery[kSecUseDataProtectionKeychain as String] = true
            #endif
            item = nil
            status = SecItemCopyMatching(minimalQuery as CFDictionary, &item)
        }
        guard status == errSecSuccess,
              let bytes = item as? Data,
              !bytes.isEmpty,
              bytes.count <= Int(CN_MAX_PROFILE_BYTES) else {
            logger.error("Keychain profile lookup failed with OSStatus \(status, privacy: .public)")
            throw Failure.credential(status)
        }
        return bytes
    }
    #endif

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        queue.async {
            guard self.tunHandle == 0 else {
                completionHandler(Failure.configuration("tunnel already running"))
                return
            }
            do {
                guard let proto = self.protocolConfiguration as? NETunnelProviderProtocol else {
                    throw Failure.configuration("missing packet tunnel protocol configuration")
                }
                #if os(macOS) && CN_MACOS_DIRECT
                guard let data = options?["CNProfileData"] as? Data, !data.isEmpty,
                      data.count <= Int(CN_MAX_PROFILE_BYTES) else {
                    throw Failure.configuration("start ClashNext from the app with a valid profile")
                }
                #else
                guard let reference = proto.passwordReference else {
                    throw Failure.configuration("missing profile reference")
                }
                let data = try self.loadProfile(reference)
                #endif
                let token = UUID()
                let settings = try self.openUserspaceEngine(
                    data,
                    config: proto.providerConfiguration,
                    options: options,
                    token: token
                )
                self.generation = token
                self.setTunnelNetworkSettings(settings) { error in
                    self.queue.async {
                        guard self.generation == token else {
                            completionHandler(Failure.stopped)
                            return
                        }
                        if let error {
                            self.closeSession()
                            completionHandler(error)
                            return
                        }
                        let timer = DispatchSource.makeTimerSource(queue: self.queue)
                        self.pollDelay = 10
                        timer.schedule(deadline: .now())
                        timer.setEventHandler { [weak self] in self?.drain(token) }
                        self.timer = timer
                        timer.resume()
                        self.watchMemoryPressure(token, handle: self.tunHandle)
                        self.watchNetworkPath(token)
                        self.readPackets(token)
                        completionHandler(nil)
                    }
                }
            } catch {
                self.logger.error("startTunnel failed: \(error.localizedDescription, privacy: .public)")
                self.closeSession()
                completionHandler(error)
            }
        }
    }

    private func resolveCnrbPath(
        for data: Data,
        format: UInt32,
        configuredPath: String?,
        token: UUID
    ) -> String? {
        #if os(macOS) && CN_MACOS_DIRECT
        let baseDir = FileManager.default.temporaryDirectory
        #else
        if let configuredPath, !configuredPath.isEmpty,
           FileManager.default.isReadableFile(atPath: configuredPath) {
            return configuredPath
        }
        let appGroup = (Bundle.main.object(forInfoDictionaryKey: "CNAppGroup") as? String)
            ?? "group.zone.routeforge.clashnext"
        let baseDir = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)
            ?? FileManager.default.temporaryDirectory
        #endif
        let targetURL = baseDir.appendingPathComponent("tunnel-\(token.uuidString).cnrb")
        let destBytes = Array(targetURL.path.utf8)
        var ruleCount: UInt32 = 0
        let status = data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> UInt32 in
            let profilePtr = raw.bindMemory(to: UInt8.self).baseAddress
            return destBytes.withUnsafeBufferPointer { pathBuf in
                cn_compile_cnrb_file(
                    format,
                    profilePtr,
                    raw.count,
                    pathBuf.baseAddress,
                    pathBuf.count,
                    &ruleCount
                )
            }
        }
        if status == 0 {
            compiledCnrbURL = targetURL
            return targetURL.path
        }
        try? FileManager.default.removeItem(at: targetURL)
        return nil
    }

    private func openUserspaceEngine(
        _ source: Data,
        config: [String: Any]?,
        options: [String: NSObject]?,
        token: UUID
    ) throws -> NEPacketTunnelNetworkSettings {
        guard let sourceID = config?["selectionSourceID"] as? String else {
            throw Failure.configuration("请在 ClashNext 中重新连接以确认订阅来源。")
        }
        let selections: Data
        let expected: [String: String]
        let formatRaw = (config?["format"] as? NSNumber)?.uint32Value ?? CN_FORMAT_CLASH
        guard formatRaw <= CN_FORMAT_SINGBOX else { throw Failure.configuration("invalid profile format") }
        #if os(macOS) && CN_MACOS_DIRECT
        // Direct Edition receives an already composed profile from the user process.
        let data = source
        let format = formatRaw
        // The Direct system extension cannot read the user's preferences. Check the
        // exact composed bytes supplied by the host, not a separate option or flag.
        try RuntimePreferences.sourceRoutes(format: format, bytes: data).requireSupported()
        let configuredCnrb: String? = nil
        let savedMode = options?["expectedMode"] as? String
        let loadedSettings = options?["settingsRevision"] as? String
        let parameters = try TunnelParameters(mtu: options?["mtu"] as? NSNumber, sniff: options?["sniff"] as? NSNumber)
        guard options?["selectionSourceID"] as? String == sourceID,
              let payload = options?["CNSelections"] as? Data, (1...65536).contains(payload.count),
              let choices = try? JSONDecoder().decode([String: String].self, from: payload),
              (try? PolicySelections.payload(choices)) == payload else {
            throw Failure.configuration("请在 ClashNext 中检查已保存的策略组选择。")
        }
        selections = payload
        expected = choices
        #else
        // Recompose from the Keychain source even for on-demand, widget and intent starts.
        let runtime: RuntimeProfile
        do {
            let preferences = RuntimePreferences(file: try RuntimePreferences.appFile(requireGroup: true))
            runtime = try preferences.compose(format: formatRaw, bytes: source,
                                              cnrbPath: config?["cnrbPath"] as? String)
            _ = try runtime.checkedTunnelRoutes()
            let saved = try PolicySelections(preferences: preferences, sourceID: sourceID).load()
            guard let payload = saved.payload, let choices = saved.choices else { throw RuntimePreferences.Failure.invalid }
            selections = payload
            expected = choices
        } catch let failure as TunnelRoutes.Failure {
            throw failure
        } catch { throw Failure.configuration("请在 ClashNext 中检查运行设置和已保存的策略组选择。") }
        let data = runtime.bytes
        let format = runtime.format
        let configuredCnrb = runtime.cnrbPath
        let savedMode = runtime.settings.fields.routingMode
        let loadedSettings: String? = runtime.settings.revision
        let parameters = TunnelParameters(fields: runtime.settings.fields)
        #endif
        let mtu = parameters.mtu, sniff = parameters.sniff
        let activeCnrbPath = resolveCnrbPath(
            for: data,
            format: format,
            configuredPath: configuredCnrb,
            token: token
        )

        let openedHandle: CNTunHandle = data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            let profilePtr = raw.bindMemory(to: UInt8.self).baseAddress
            return selections.withUnsafeBytes { (pins: UnsafeRawBufferPointer) in
                let choices = pins.bindMemory(to: UInt8.self).baseAddress
                if let activeCnrbPath {
                    let mapped = Array(activeCnrbPath.utf8).withUnsafeBufferPointer { path in
                        cn_tun_open_with_protect_and_selections(profilePtr, raw.count, path.baseAddress,
                            path.count, mtu, sniff, nil, nil, choices, pins.count)
                    }
                    if mapped != 0 { return mapped }
                }
                return cn_tun_open_with_protect_and_selections(profilePtr, raw.count, nil, 0,
                    mtu, sniff, nil, nil, choices, pins.count)
            }
        }

        guard openedHandle != 0 else {
            if !expected.isEmpty { throw Failure.configuration("已保存的选择可能失效。请在策略页检查或恢复订阅默认值。") }
            throw Failure.session
        }
        // Only this start's explicit option may override the composed profile, never an old VPN preference.
        tunHandle = openedHandle
        TrafficDirectory.bind { cn_tun_history_dir(openedHandle, $0, $1) }
        let temporaryMode = options?["temporaryMode"] as? String
        if let temporaryMode {
            let requested: UInt32
            switch temporaryMode {
            case "rule": requested = CN_MODE_RULE
            case "global": requested = CN_MODE_GLOBAL
            case "direct": requested = CN_MODE_DIRECT
            default: throw Failure.configuration("invalid temporary mode")
            }
            guard cn_tun_set_mode(openedHandle, requested) == 0 else { throw Failure.session }
        }
        // The caller closes tunHandle on any failure before installing system settings.
        guard let raw = cn_tun_snapshot_json(openedHandle) else { throw Failure.session }
        defer { cn_json_free(raw) }
        struct Readiness: Decodable {
            struct Takeover: Decodable {
                let tun_active: Bool
                let dns_enabled: Bool
                let sniff_enabled: Bool
            }
            let schema_version: Int
            let status: String
            let origin: String
            let mode: String
            let takeover: Takeover
            struct Group: Decodable { let kind, now: String }
            let groups: [String: Group]
        }
        let snapshotData = Data(bytes: raw, count: strlen(raw))
        let expectedMode = temporaryMode ?? savedMode
        guard let snapshot = try? JSONDecoder().decode(Readiness.self, from: snapshotData),
              snapshot.schema_version == 2 || snapshot.schema_version == 3,
              snapshot.status == "ok", snapshot.origin == "live_runtime",
              ["rule", "global", "direct"].contains(snapshot.mode),
              expectedMode == nil || snapshot.mode == expectedMode,
              expected.allSatisfy({ key, member in
                  snapshot.groups[key]?.kind == "select" && snapshot.groups[key]?.now.utf8.elementsEqual(member.utf8) == true
              }),
              snapshot.takeover.sniff_enabled == (sniff == 1),
              snapshot.takeover.tun_active, snapshot.takeover.dns_enabled else { throw Failure.session }
        settingsRevision = loadedSettings
        buffer = Array(repeating: 0, count: Int(mtu))

        // TEST-NET-1 and the IPv6 benchmarking block are outside the default Fake-IP pools
        // (198.18.0.0/15 and fc00::/18). The remote address is a synthetic tunnel peer.
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "192.0.2.1")
        let dns4 = "192.0.2.53"
        let dns6 = "2001:2:0:1::53"
        let ipv4 = NEIPv4Settings(addresses: ["192.0.2.2"], subnetMasks: ["255.255.255.0"])
        ipv4.includedRoutes = [
            .default(),
            NEIPv4Route(destinationAddress: dns4, subnetMask: "255.255.255.255")
        ]
        settings.ipv4Settings = ipv4
        let ipv6 = NEIPv6Settings(addresses: ["2001:2:0:1::2"], networkPrefixLengths: [64])
        ipv6.includedRoutes = [
            .default(),
            NEIPv6Route(destinationAddress: dns6, networkPrefixLength: 128)
        ]
        settings.ipv6Settings = ipv6
        // Rust intercepts port 53 on the TUN. Host routes keep these resolvers on packetFlow.
        let dns = NEDNSSettings(servers: [dns4, dns6])
        dns.matchDomains = [""]
        settings.dnsSettings = dns
        settings.mtu = NSNumber(value: mtu)
        return settings
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        queue.async {
            guard let completionHandler else { return }
            guard let payload = (try? JSONSerialization.jsonObject(with: messageData)) as? [String: Any],
                  let op = payload["op"] as? String else {
                completionHandler(Self.jsonBytes(["status": "error", "error": ["category": "invalid_ipc_request"]]))
                return
            }
            let handle = self.tunHandle
            guard handle != 0 else {
                completionHandler(Self.jsonBytes(["status": "error", "error": ["category": "tunnel_not_running"]]))
                return
            }
            if op == MeasurementRequest.operation {
                guard messageData.count <= 8192, self.timer != nil,
                      let data = self.capture.measurementReply(payload, handle: handle) else {
                    completionHandler(nil)
                    return
                }
                // Only the host's private observer snapshots renew the session.
                // Widget readouts and policy shortcuts cannot keep a test alive.
                if self.measurementExpiry == nil, let page = MeasurementPage.decode(data), page.phase != .idle {
                    let source = DispatchSource.makeTimerSource(queue: self.queue)
                    let token = self.generation
                    source.setEventHandler { [weak self] in
                        guard let self, self.generation == token else { return }
                        _ = NetworkEndpoint.tunnel(handle).discardMeasurements()
                        self.measurementExpiry?.cancel()
                        self.measurementExpiry = nil
                    }
                    self.measurementExpiry = source
                    source.schedule(deadline: .now() + .seconds(15))
                    source.resume()
                }
                completionHandler(data)
                return
            }
            if op == NetworkEndpoint.operation {
                guard messageData.count <= 256, self.timer != nil else {
                    completionHandler(nil)
                    return
                }
                completionHandler(self.capture.networkReply(payload, handle: handle))
                return
            }
            if op == TunnelHeaderCapture.operation {
                guard messageData.count <= 768, self.timer != nil,
                      let data = self.capture.headerReply(payload, handle: handle) else {
                    completionHandler(nil)
                    return
                }
                // A host crash need not stop a VPN. Only this page's private
                // messages renew the lease, never general snapshot polling.
                if self.headerExpiry == nil {
                    let source = DispatchSource.makeTimerSource(queue: self.queue)
                    let token = self.generation
                    source.setEventHandler { [weak self] in
                        guard let self, self.generation == token else { return }
                        self.capture.discardHeaders(handle: handle)
                        self.headerExpiry?.cancel()
                        self.headerExpiry = nil
                    }
                    self.headerExpiry = source
                    source.resume()
                }
                self.headerExpiry?.schedule(deadline: .now() + .seconds(30))
                completionHandler(data)
                return
            }
            guard op == DNSQuery.operation else {
                completionHandler(self.dispatchIPC(op, payload, handle: handle))
                return
            }
            guard let query = DNSQuery(message: payload) else {
                completionHandler(Self.jsonBytes(["status": "invalid_query"]))
                return
            }
            guard !self.dnsBusy else {
                completionHandler(Self.jsonBytes(["status": "error", "error": ["category": "dns_busy"]]))
                return
            }
            // An upstream timeout must not stall packet reads, drains or snapshot messages.
            let token = self.generation
            self.dnsBusy = true
            self.dnsQueue.async {
                let response = query.tunnel(handle)
                self.queue.async {
                    self.dnsBusy = false
                    completionHandler(self.generation == token ? response : nil)
                }
            }
        }
    }

    private func dispatchIPC(_ op: String, _ payload: [String: Any], handle: CNTunHandle) -> Data {
        switch op {
        case "snapshot":
            return snapshot(handle, payload)

        case "quick_readout":
            // Reading a widget must neither replace the app's request observer
            // nor extend its private capture lifetime.
            guard payload.count == 1, let raw = cn_tun_snapshot_json(handle) else { return Data() }
            defer { cn_json_free(raw) }
            let data = Data(bytesNoCopy: raw, count: strlen(raw), deallocator: .none)
            guard let view = TunnelReadout.project(data) else { return Data() }
            return (try? JSONEncoder().encode(view)) ?? Data()

        case "shortcut_policy":
            guard payload.count == 3, let group = payload["group"] as? String, let member = payload["member"] as? String,
                  (1...256).contains(group.utf8.count), (1...256).contains(member.utf8.count) else { return Data() }
            let rc = Array(group.utf8).withUnsafeBufferPointer { g in
                Array(member.utf8).withUnsafeBufferPointer { m in
                    cn_tun_select_group(handle, g.baseAddress, g.count, m.baseAddress, m.count)
                }
            }
            guard rc == 0, let raw = cn_tun_snapshot_json(handle) else { return Data() }
            defer { cn_json_free(raw) }
            let data = Data(bytesNoCopy: raw, count: strlen(raw), deallocator: .none)
            guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  object["origin"] as? String == "live_runtime", object["status"] as? String == "ok",
                  let groups = object["groups"] as? [String: [String: Any]],
                  let entry = groups.first(where: { $0.key.utf8.elementsEqual(group.utf8) })?.value,
                  entry["kind"] as? String == "select", let now = entry["now"] as? String,
                  now.utf8.elementsEqual(member.utf8) else { return Data() }
            return Self.jsonBytes(["confirmed": true])

        case TunnelRequestCapture.operation:
            guard capture.apply(payload, handle: handle) else { return Self.jsonBytes(["status": "error"]) }
            captureExpiry?.cancel()
            captureExpiry = nil
            if payload["enabled"] as? Bool == true {
                // The system extension may keep running after the app is gone.
                let source = DispatchSource.makeTimerSource(queue: queue)
                let ticket = capture.ticket
                source.setEventHandler { [weak self] in
                    guard let self, self.capture.ticket == ticket else { return }
                    _ = cn_tun_set_request_capture(handle, 0)
                    self.capture.discardHeaders(handle: handle)
                    _ = NetworkEndpoint.tunnel(handle).discardMeasurements()
                    self.capture = TunnelRequestCapture()
                    self.captureExpiry?.cancel()
                    self.captureExpiry = nil
                }
                captureExpiry = source
                source.resume()
            }
            return snapshot(handle, payload)

        case "settings":
            guard let settingsRevision else {
                return Self.jsonBytes(["status": "error", "error": ["category": "settings_unobserved"]])
            }
            return Self.jsonBytes(["status": "ok", "revision": settingsRevision])

        case "set_mode":
            let parsedMode: UInt32?
            if let num = payload["mode"] as? NSNumber, CFGetTypeID(num) != CFBooleanGetTypeID() {
                parsedMode = UInt32(exactly: num)
            } else if let text = payload["mode"] as? String {
                switch text.lowercased() {
                case "rule": parsedMode = CN_MODE_RULE
                case "global": parsedMode = CN_MODE_GLOBAL
                case "direct": parsedMode = CN_MODE_DIRECT
                default: parsedMode = nil
                }
            } else {
                parsedMode = nil
            }
            guard let mode = parsedMode else {
                return Self.jsonBytes(["status": "error", "error": ["category": "invalid_mode"]])
            }
            let rc = cn_tun_set_mode(handle, mode)
            if rc == 0 {
                return snapshot(handle, payload)
            }
            return Self.jsonBytes(["status": "error", "code": rc, "error": ["category": "set_mode_failed"]])

        case "select_group":
            guard let group = payload["group"] as? String, !group.isEmpty,
                  let member = payload["member"] as? String, !member.isEmpty else {
                return Self.jsonBytes(["status": "error", "error": ["category": "invalid_selection"]])
            }
            let rc = Array(group.utf8).withUnsafeBufferPointer { gBuf in
                Array(member.utf8).withUnsafeBufferPointer { mBuf in
                    cn_tun_select_group(handle, gBuf.baseAddress, gBuf.count, mBuf.baseAddress, mBuf.count)
                }
            }
            if rc == 0 {
                return snapshot(handle, payload)
            }
            return Self.jsonBytes(["status": "error", "code": rc, "error": ["category": "select_group_failed"]])

        case "trace":
            let target = (payload["target"] as? String) ?? ""
            let port = (payload["port"] as? NSNumber)?.uint16Value ?? 0
            let udp: UInt8 = (payload["udp"] as? Bool) == true ? 1 : 0
            let connID = (payload["conn_id"] as? NSNumber)?.uint64Value ?? 0
            let owned: UnsafeMutablePointer<CChar>? = {
                if target.isEmpty {
                    return cn_tun_trace_query_json(handle, nil, 0, port, udp, connID)
                }
                return Array(target.utf8).withUnsafeBufferPointer { tBuf in
                    cn_tun_trace_query_json(handle, tBuf.baseAddress, tBuf.count, port, udp, connID)
                }
            }()
            guard let owned else {
                return Self.jsonBytes([
                    "schema_version": 3,
                    "origin": "live_runtime",
                    "status": "error",
                    "error": ["category": "invalid_query"]
                ])
            }
            defer { cn_json_free(owned) }
            return Data(bytes: owned, count: strlen(owned))

        case "clear_dns_cache":
            return Self.jsonBytes(["status": cn_tun_clear_dns_cache(handle) == 0 ? "ok" : "error"])

        case "memory_warning":
            let rc = cn_tun_memory_warning(handle)
            return Self.jsonBytes(["status": rc == 0 ? "ok" : "error", "code": rc])

        default:
            return Self.jsonBytes(["status": "error", "error": ["category": "unsupported_op"]])
        }
    }

    private func snapshot(_ handle: CNTunHandle, _ payload: [String: Any]) -> Data {
        let previous = capture.ticket
        guard capture.observe(payload, handle: handle) else { return Self.jsonBytes(["status": "error"]) }
        if previous != capture.ticket {
            captureExpiry?.cancel()
            captureExpiry = nil
        }
        captureExpiry?.schedule(deadline: .now() + .seconds(15))
        measurementExpiry?.schedule(deadline: .now() + .seconds(15))
        return capture.snapshot(handle) ?? Self.jsonBytes(["status": "error"])
    }

    private static func jsonBytes(_ object: [String: Any]) -> Data {
        (try? JSONSerialization.data(withJSONObject: object)) ?? Data("{}".utf8)
    }

    private func watchMemoryPressure(_ token: UUID, handle: CNTunHandle) {
        guard handle != 0 else { return }
        let source = DispatchSource.makeMemoryPressureSource(eventMask: [.warning, .critical], queue: queue)
        source.setEventHandler { [weak self] in
            guard let self, self.generation == token, self.tunHandle == handle else { return }
            _ = cn_tun_memory_warning(handle)
        }
        memoryPressure = source
        source.resume()
    }

    private func readPackets(_ token: UUID) {
        packetFlow.readPackets { [weak self] packets, families in
            guard let self else { return }
            self.queue.async {
                guard self.generation == token, self.tunHandle != 0 else { return }
                let handle = self.tunHandle
                for (data, family) in zip(packets, families) {
                    let protoFamily = family.int32Value
                    guard protoFamily == AF_INET || protoFamily == AF_INET6 else { continue }
                    let result = data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> PacketResult in
                        let bytes = raw.bindMemory(to: UInt8.self)
                        return PacketResult(tunStatus: cn_tun_send_packet(handle, bytes.baseAddress, bytes.count))
                    }
                    switch result {
                    case .failed:
                        self.fail()
                        return
                    case .again:
                        continue
                    case .ok:
                        if self.pollDelay > 10 {
                            self.pollDelay = 10
                            self.timer?.schedule(deadline: .now() + .milliseconds(10))
                        }
                    }
                }
                self.readPackets(token)
            }
        }
    }

    private func drain(_ token: UUID) {
        guard generation == token, tunHandle != 0 else { return }
        let handle = tunHandle
        var packets = [Data]()
        var families = [NSNumber]()
        for _ in 0..<32 {
            var length = 0
            let result = buffer.withUnsafeMutableBufferPointer { output -> PacketResult in
                PacketResult(tunStatus: cn_tun_recv_packet(handle, output.baseAddress, output.count, &length))
            }
            if result == .again { break }
            guard result == .ok, length > 0, length <= buffer.count else {
                fail()
                return
            }
            let family: Int32
            switch buffer[0] >> 4 {
            case 4: family = AF_INET
            case 6: family = AF_INET6
            default:
                fail()
                return
            }
            packets.append(Data(buffer.prefix(length)))
            families.append(NSNumber(value: family))
        }
        if !packets.isEmpty && !packetFlow.writePackets(packets, withProtocols: families) {
            fail()
            return
        }
        pollDelay = packets.isEmpty ? min(160, pollDelay * 2) : 10
        timer?.schedule(deadline: .now() + .milliseconds(packets.count == 32 ? 0 : pollDelay))
    }

    private func fail() {
        closeSession()
        cancelTunnelWithError(Failure.packetFlow)
    }

    private func watchNetworkPath(_ token: UUID) {
        let monitor = NWPathMonitor()
        pathMonitor = monitor
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let context = NetworkPathContext.json(satisfied: path.status == .satisfied, uses: path.usesInterfaceType)
            // Cancellation and writes run on the packet queue, including late deliveries.
            NetworkPathContext.publish(context, token: token, active: self.tunHandle == 0 ? nil : self.generation,
                                       write: self.publishNetworkContext)
        }
        monitor.start(queue: queue)
    }

    private func publishNetworkContext(_ json: String?) {
        let result = json?.withCString { cn_runtime_set_network_context($0) } ?? cn_runtime_set_network_context(nil)
        if result != 0 {
            logger.error("Network context update rejected")
            if json != nil { _ = cn_runtime_set_network_context(nil) }
        }
    }

    private func closeSession() {
        generation = UUID()
        headerExpiry?.cancel()
        headerExpiry = nil
        measurementExpiry?.cancel()
        measurementExpiry = nil
        captureExpiry?.cancel()
        captureExpiry = nil
        capture = TunnelRequestCapture()
        settingsRevision = nil
        pathMonitor?.cancel()
        pathMonitor = nil
        publishNetworkContext(nil)
        timer?.cancel()
        timer = nil
        memoryPressure?.cancel()
        memoryPressure = nil
        if tunHandle != 0 {
            // The query queue posts completions asynchronously and never waits on packet flow.
            dnsQueue.sync { _ = cn_tun_close(&self.tunHandle) }
        }
        if let compiledCnrbURL {
            self.compiledCnrbURL = nil
            try? FileManager.default.removeItem(at: compiledCnrbURL)
        }
        buffer.removeAll()
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async {
            self.closeSession()
            completionHandler()
        }
    }
}
