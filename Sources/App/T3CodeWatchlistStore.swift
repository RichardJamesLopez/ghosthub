import Foundation
import GhosthubWorkspace

extension Notification.Name {
    static let ghosthubT3WatchlistDidChange =
        Notification.Name("ghosthubT3WatchlistDidChange")
}

/// Durable, owner-private (`0600`) store for T3 Code threads explicitly watched
/// in Ghosthub's sidebar. Stored under `StateHome.resolved()/t3-watchlist.json`
/// so isolated debug runs and tests never mutate live `~/.ghosthub/`.
final class T3CodeWatchlistStore: @unchecked Sendable {
    static let shared = T3CodeWatchlistStore()

    private struct StorageEnvelope: Codable {
        var version: Int = 1
        var threads: [WatchedT3Thread]
    }

    private let fileURL: URL
    private let lock = NSLock()
    private var cachedThreads: [WatchedT3Thread]?

    init(fileURL: URL = T3CodeWatchlistStore.defaultFileURL()) {
        self.fileURL = fileURL
    }

    static func defaultFileURL() -> URL {
        StateHome.resolved()
            .appendingPathComponent("t3-watchlist.json", isDirectory: false)
    }

    func allWatched() -> [WatchedT3Thread] {
        lock.withLock {
            loadUnlocked()
        }
    }

    @discardableResult
    func watch(_ entry: WatchedT3Thread) -> [WatchedT3Thread] {
        let updated: [WatchedT3Thread] = lock.withLock {
            var current = loadUnlocked()
            if let index = current.firstIndex(where: {
                $0.matches(
                    hostKey: entry.hostKey,
                    environmentID: entry.environmentID,
                    threadID: entry.threadID
                )
            }) {
                var existing = current[index]
                existing.title = entry.title
                if let project = entry.projectName {
                    existing.projectName = project
                }
                if let branch = entry.branch {
                    existing.branch = branch
                }
                existing.lastOpenedAt = max(existing.lastOpenedAt, entry.lastOpenedAt)
                current[index] = existing
            } else {
                current.append(entry)
            }
            saveUnlocked(current)
            return current
        }
        postChangeNotification(updated)
        return updated
    }

    @discardableResult
    func remove(
        hostKey: String,
        environmentID: String,
        threadID: String
    ) -> [WatchedT3Thread] {
        let result: (changed: Bool, updated: [WatchedT3Thread]) = lock.withLock {
            var current = loadUnlocked()
            let before = current.count
            current.removeAll {
                $0.matches(
                    hostKey: hostKey,
                    environmentID: environmentID,
                    threadID: threadID
                )
            }
            guard current.count != before else {
                return (false, current)
            }
            saveUnlocked(current)
            return (true, current)
        }
        if result.changed {
            postChangeNotification(result.updated)
        }
        return result.updated
    }

    /// Refreshes cached display metadata (title, project, branch) for watched
    /// threads on `hostKey` without reordering or adding new watches.
    func refreshMetadata(
        forHostKey hostKey: String,
        from catalog: [T3ThreadSummary]
    ) {
        let liveByIdentity = Dictionary(
            catalog.map { ("\($0.environmentID)|\($0.threadID)", $0) },
            uniquingKeysWith: { first, _ in first }
        )
        let normalizedKey = hostKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedHostKey = normalizedKey.isEmpty ? "local" : normalizedKey

        let changed: [WatchedT3Thread]? = lock.withLock {
            var current = loadUnlocked()
            var modified = false
            for index in current.indices where current[index].hostKey == resolvedHostKey {
                let id = "\(current[index].environmentID)|\(current[index].threadID)"
                guard let live = liveByIdentity[id] else { continue }
                if current[index].title != live.title {
                    current[index].title = live.title
                    modified = true
                }
                if let project = live.projectName, current[index].projectName != project {
                    current[index].projectName = project
                    modified = true
                }
                if let branch = live.branch, current[index].branch != branch {
                    current[index].branch = branch
                    modified = true
                }
            }
            guard modified else { return nil }
            saveUnlocked(current)
            return current
        }
        if let changed {
            postChangeNotification(changed)
        }
    }

    private func loadUnlocked() -> [WatchedT3Thread] {
        if let cachedThreads {
            return cachedThreads
        }
        guard let data = try? Data(contentsOf: fileURL),
              let envelope = try? Self.decoder.decode(StorageEnvelope.self, from: data)
        else {
            cachedThreads = []
            return []
        }
        cachedThreads = envelope.threads
        return envelope.threads
    }

    private func saveUnlocked(_ threads: [WatchedT3Thread]) {
        cachedThreads = threads
        let directory = fileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let envelope = StorageEnvelope(threads: threads)
        guard let data = try? Self.encoder.encode(envelope) else {
            return
        }
        let tempURL = directory.appendingPathComponent(
            ".\(fileURL.lastPathComponent).\(UUID().uuidString).tmp"
        )
        do {
            try data.write(to: tempURL, options: .atomic)
            try? FileManager.default.setAttributes(
                [.posixPermissions: 0o600],
                ofItemAtPath: tempURL.path
            )
            _ = try? FileManager.default.replaceItemAt(fileURL, withItemAt: tempURL)
            if FileManager.default.fileExists(atPath: tempURL.path) {
                try? FileManager.default.removeItem(at: fileURL)
                try FileManager.default.moveItem(at: tempURL, to: fileURL)
            }
            try? FileManager.default.setAttributes(
                [.posixPermissions: 0o600],
                ofItemAtPath: fileURL.path
            )
        } catch {
            try? FileManager.default.removeItem(at: tempURL)
        }
    }

    private func postChangeNotification(_ threads: [WatchedT3Thread]) {
        NotificationCenter.default.post(
            name: .ghosthubT3WatchlistDidChange,
            object: self,
            userInfo: ["threads": threads]
        )
    }

    private static let encoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return encoder
    }()

    private static let decoder: JSONDecoder = {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }()
}
