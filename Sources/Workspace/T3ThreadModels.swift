import Foundation

/// A T3 Code thread discovered from a local T3 Code server. Ghosthub renders
/// the thread in an isolated webview pointed at T3 Code's own thread route.
public struct T3ThreadSummary: Codable, Equatable, Hashable, Sendable {
    public var environmentID: String
    public var threadID: String
    /// Display text; never identity.
    public var title: String
    public var projectName: String?
    public var serverOrigin: String
    public var isPinned: Bool
    public var isSettled: Bool
    public var isRunning: Bool
    public var needsApproval: Bool
    public var pullRequestCount: Int
    public var branch: String?
    public var updatedAt: String?

    public init(
        environmentID: String,
        threadID: String,
        title: String? = nil,
        projectName: String? = nil,
        serverOrigin: String,
        isPinned: Bool = false,
        isSettled: Bool = false,
        isRunning: Bool = false,
        needsApproval: Bool = false,
        pullRequestCount: Int = 0,
        branch: String? = nil,
        updatedAt: String? = nil
    ) {
        self.environmentID = environmentID
        self.threadID = threadID
        let trimmed = title?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.title = trimmed.flatMap { $0.isEmpty ? nil : $0 } ?? threadID
        let trimmedProject = projectName?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.projectName = trimmedProject.flatMap { $0.isEmpty ? nil : $0 }
        self.serverOrigin = serverOrigin
        self.isPinned = isPinned
        self.isSettled = isSettled
        self.isRunning = isRunning
        self.needsApproval = needsApproval
        self.pullRequestCount = pullRequestCount
        self.branch = branch
        self.updatedAt = updatedAt
    }

    public var detail: String? {
        var parts: [String] = []
        if let projectName {
            parts.append(projectName)
        }
        if pullRequestCount > 0 {
            parts.append(pullRequestCount == 1 ? "1 PR" : "\(pullRequestCount) PRs")
        }
        if needsApproval {
            parts.append("needs input")
        } else if isRunning {
            parts.append("running")
        } else if isPinned {
            parts.append("pinned")
        } else if isSettled {
            parts.append("settled")
        }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    /// Direct URL for this thread on a given loopback server origin.
    public func threadURL(forOrigin origin: URL) -> URL? {
        Self.threadURL(
            origin: origin,
            environmentID: environmentID,
            threadID: threadID
        )
    }

    /// Direct URL for this thread on its last observed server origin.
    public var threadURL: URL? {
        guard let origin = URL(string: serverOrigin) else { return nil }
        return threadURL(forOrigin: origin)
    }

    public static func threadURL(
        origin: URL,
        environmentID: String,
        threadID: String
    ) -> URL? {
        guard var components = URLComponents(url: origin, resolvingAgainstBaseURL: false),
              let encodedEnvironment = percentEncodePathSegment(environmentID),
              let encodedThread = percentEncodePathSegment(threadID)
        else {
            return nil
        }
        components.percentEncodedPath = "/\(encodedEnvironment)/\(encodedThread)"
        return components.url
    }

    public func matches(_ selection: WorkspaceT3ThreadSelection) -> Bool {
        environmentID == selection.environmentID && threadID == selection.threadID
    }

    private static func percentEncodePathSegment(_ value: String) -> String? {
        var allowed = CharacterSet.urlPathAllowed
        allowed.remove(charactersIn: "/:?#")
        return value.addingPercentEncoding(withAllowedCharacters: allowed)
    }
}

public struct WorkspaceT3ThreadSelection:
    Equatable, Hashable, Identifiable, Sendable {
    public var hostID: UUID
    public var environmentID: String
    public var threadID: String

    public init(hostID: UUID, environmentID: String, threadID: String) {
        self.hostID = hostID
        self.environmentID = environmentID
        self.threadID = threadID
    }

    public var id: String {
        "t3:\(hostID.uuidString):\(environmentID):\(threadID)"
    }
}
