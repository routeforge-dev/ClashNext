import CNProfile
import Darwin
import Foundation

// Only encrypted documents cross the security-scoped file provider boundary.
enum ProfileBackup {
    enum Action: Sendable { case create, restore }
    enum Failure: Error { case invalid, unavailable, collision, changed }

    struct Selection: Sendable, Identifiable {
        let id = UUID()
        let action: Action
        let url: URL
        let session: UUID
        var preferenceKeys: [PortablePreference] = []

        var filename: String {
            let prefix = preferenceKeys.isEmpty ? "ClashNext" : "ClashNext-Preferences"
            return action == .create ? "\(prefix)-\(id.uuidString.prefix(12)).cns" : url.lastPathComponent
        }
    }

    struct Revision: Sendable, Equatable {
        let file: URL
        let digest: String
        fileprivate let device: dev_t
        fileprivate let inode: ino_t

        func check(maximum: Int = ProfileBackup.limit + ProfileBackup.overhead) throws {
            guard try ProfileBackup.read(file, maximum: maximum).revision == self else { throw Failure.changed }
        }
    }

    private static let overhead = Int(CN_PROFILE_BACKUP_OVERHEAD)
    private static let limit = Int(CN_MAX_PROFILE_BYTES)

    static func transform(_ input: Data, password: String, action: Action) throws -> Data {
        let restore = action == .restore
        let size = restore ? input.count - overhead : input.count
        guard (1...limit).contains(size), (1...1024).contains(password.utf8.count) else { throw Failure.invalid }
        var output = Data(count: restore ? size : size + overhead)
        var key = Data(password.utf8)
        defer { key.resetBytes(in: 0..<key.count) }
        let written = input.withUnsafeBytes { (bytes: UnsafeRawBufferPointer) in
            key.withUnsafeBytes { (secret: UnsafeRawBufferPointer) in
                output.withUnsafeMutableBytes { (result: UnsafeMutableRawBufferPointer) in
                    cn_profile_backup(restore, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count,
                                      secret.bindMemory(to: UInt8.self).baseAddress, secret.count,
                                      result.bindMemory(to: UInt8.self).baseAddress, result.count)
                }
            }
        }
        guard written == output.count else { throw Failure.invalid }
        return output
    }

    static func read(_ url: URL, maximum: Int = limit + overhead) throws -> (data: Data, revision: Revision) {
        guard url.pathExtension.lowercased() == "cns" else { throw Failure.invalid }
        let (data, device, inode) = try ScopedDocument.read(url, minimum: overhead + 1, maximum: maximum)
        return (data, Revision(file: url, digest: data.sha256Hex, device: device, inode: inode))
    }

    static func publish(_ data: Data, to selection: Selection) throws {
        try ScopedDocument.publish(data, in: selection.url, filename: selection.filename)
    }
}

// Both backup and offline conversion use bounded, coordinated reads and create-only publication.
enum ScopedDocument {
    private typealias Failure = ProfileBackup.Failure

    private static func withAccess<T>(_ url: URL, localOnly: Bool, _ body: () throws -> T) throws -> T {
        guard url.isFileURL, url.host?.isEmpty != false || url.host == "localhost" else { throw Failure.invalid }
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        if localOnly {
            let location = try url.resourceValues(forKeys: [.volumeIsLocalKey, .isUbiquitousItemKey])
            guard location.volumeIsLocal == true, location.isUbiquitousItem != true else { throw Failure.unavailable }
        }
        return try body()
    }

    // Capture identity from the same open file as the bytes, not a later path lookup.
    static func read(_ url: URL, minimum: Int, maximum: Int, localOnly: Bool = false) throws -> (Data, dev_t, ino_t) {
        try withAccess(url, localOnly: localOnly) {
            var error: NSError?
            var result: Result<(Data, dev_t, ino_t), Error>?
            NSFileCoordinator().coordinate(readingItemAt: url, options: [], error: &error) { file in
                result = Result {
                    let fd = Darwin.open(file.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
                    guard fd >= 0 else { throw Failure.unavailable }
                    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
                    defer { try? handle.close() }
                    var info = stat()
                    guard fstat(fd, &info) == 0, (info.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG),
                          info.st_nlink == 1, info.st_size >= minimum, info.st_size <= maximum else {
                        throw Failure.invalid
                    }
                    let data = try handle.read(upToCount: Int(info.st_size) + 1) ?? Data()
                    var latest = stat()
                    guard data.count == info.st_size, lstat(file.path, &latest) == 0,
                          info.st_dev == latest.st_dev, info.st_ino == latest.st_ino,
                          info.st_ctimespec.tv_sec == latest.st_ctimespec.tv_sec,
                          info.st_ctimespec.tv_nsec == latest.st_ctimespec.tv_nsec else { throw Failure.changed }
                    return (data, info.st_dev, info.st_ino)
                }
            }
            guard error == nil, let result else { throw Failure.unavailable }
            return try result.get()
        }
    }

    static func publish(_ data: Data, in directory: URL, filename: String, localOnly: Bool = false) throws {
        guard !filename.isEmpty, filename != ".", filename != "..", !filename.utf8.contains(0x2f), !filename.utf8.contains(0) else {
            throw Failure.invalid
        }
        try withAccess(directory, localOnly: localOnly) {
            let file = directory.appendingPathComponent(filename)
            var error: NSError?
            var result: Result<Void, Error>?
            NSFileCoordinator().coordinate(writingItemAt: file, options: [], error: &error) { target in
                result = Result {
                    try Task.checkCancellation()
                    let folder = Darwin.open(target.deletingLastPathComponent().path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                    guard folder >= 0 else { throw Failure.unavailable }
                    defer { _ = Darwin.close(folder) }
                    // Avoid staging credentials for a known collision. RENAME_EXCL still closes the race.
                    var existing = stat()
                    guard fstatat(folder, target.lastPathComponent, &existing, AT_SYMLINK_NOFOLLOW) != 0 else {
                        throw Failure.collision
                    }
                    guard errno == ENOENT else { throw Failure.unavailable }
                    let temporary = ".\(UUID().uuidString).tmp"
                    let fd = openat(folder, temporary, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
                    guard fd >= 0 else { throw Failure.unavailable }
                    defer { _ = unlinkat(folder, temporary, 0) }
                    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
                    try handle.write(contentsOf: data)
                    try handle.synchronize()
                    try handle.close()
                    try Task.checkCancellation()
                    guard renameatx_np(folder, temporary, folder, target.lastPathComponent, UInt32(RENAME_EXCL)) == 0 else {
                        throw errno == EEXIST ? Failure.collision : Failure.unavailable
                    }
                }
            }
            guard error == nil, let result else { throw Failure.unavailable }
            try result.get()
        }
    }
}

extension ProfileBackup {
    // Run on the generic executor, keeping the parent's cancellation signal even
    // while the provider is downloading a document or the native call is busy.
    static func transfer(_ selection: Selection, password: String, in context: ProfileSync.Context) async throws -> ProfileSync.Review? {
        guard selection.preferenceKeys.isEmpty else { throw Failure.invalid }
        try Task.checkCancellation()
        try context.checkSource()
        switch selection.action {
        case .create:
            guard let profile = context.base, profile.format == .clash else { throw Failure.invalid }
            let vault = try transform(profile.bytes, password: password, action: .create)
            try context.checkSource()
            try Task.checkCancellation()
            try publish(vault, to: selection)
            return nil
        case .restore:
            let (vault, revision) = try read(selection.url)
            try Task.checkCancellation()
            let bytes = try transform(vault, password: password, action: .restore)
            let review = try ProfileSync.Review.prepare(bytes, name: "备份 · profile.yaml",
                sourceID: PolicySelections.sourceID("backup:" + bytes.sha256Hex),
                origin: "加密文件 · \(revision.digest.prefix(12))", purpose: .restore(revision), in: context)
            try context.checkSource()
            return review
        }
    }
}
