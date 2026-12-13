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
    /// Shared teaching profile from the kernel (`profiles/sample/clashnext-sample.yaml`).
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

        var compiledPath: String?
        var compiledRules: UInt32?
        if let cnrbOutputURL {
            let pathBytes = Array(cnrbOutputURL.path.utf8)
            var count: UInt32 = 0
            let status = data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> UInt32 in
                let ptr = raw.bindMemory(to: UInt8.self).baseAddress
                return pathBytes.withUnsafeBufferPointer { pBuf in
                    cn_compile_cnrb_file(
                        format.rawValue,
                        ptr,
                        raw.count,
                        pBuf.baseAddress,
                        pBuf.count,
                        &count
                    )
                }
            }
            if status == 0 {
                compiledPath = cnrbOutputURL.path
                compiledRules = count
            }
        }

        return InspectedProfile(
            sourceName: sourceName,
            format: format,
            bytes: data,
            report: report,
            compiledCnrbPath: compiledPath,
            compiledRuleCount: compiledRules
        )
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
        return try JSONDecoder().decode(ProfileDiffV2.self, from: jsonData)
    }
}
