import Darwin
import Foundation
import GhosthubWorkspace
import WebKit

/// Result of polling a local T3 Code server for threads.
enum T3CodeDiscoveryResult: Equatable, Sendable {
    case available([T3ThreadSummary])
    case unavailable
    case failure(String)
}

/// Persisted loopback server coordinates written by a running T3 Code server.
struct T3CodeRuntimeState: Codable, Equatable, Sendable {
    let version: Int
    let pid: Int32
    let host: String?
    let port: Int
    let origin: String
    let serverVersion: String?
}

struct T3CodeEnvironmentDescriptor: Codable, Equatable, Sendable {
    let environmentId: String
    let label: String?
    let serverVersion: String?
    let orchestrationProtocolVersion: Int?
}

enum T3CodePairOutputParser {
    static func parseToken(from output: String) -> String? {
        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let range = line.range(of: "Token:") else { continue }
            let token = line[range.upperBound...].trimmingCharacters(in: .whitespacesAndNewlines)
            if !token.isEmpty {
                return token
            }
        }
        return nil
    }
}

enum T3CodeShellParser {
    static let defaultRecentSettledLimit = 8

    private struct ShellSnapshot: Decodable {
        let projects: [Project]?
        let threads: [ThreadRecord]
    }

    private struct Project: Decodable {
        let id: String
        let title: String?
        let workspaceRoot: String?
    }

    private struct Lineage: Decodable {
        let parentThreadId: String?
    }

    private struct PullRequestRef: Decodable {
        let number: Int?
    }

    private struct AnyJSONValue: Decodable {
        init(from decoder: Decoder) throws {
            let container = try decoder.singleValueContainer()
            if container.decodeNil() {
                return
            }
            if (try? container.decode(Bool.self)) != nil {
                return
            }
            if (try? container.decode(Double.self)) != nil {
                return
            }
            if (try? container.decode(String.self)) != nil {
                return
            }
            if (try? container.decode([AnyJSONValue].self)) != nil {
                return
            }
            if (try? container.decode([String: AnyJSONValue].self)) != nil {
                return
            }
        }
    }

    private struct ThreadRecord: Decodable {
        let id: String
        let projectId: String?
        let title: String?
        let status: String?
        let activeRunId: String?
        let activityRunStatus: String?
        let pinnedAt: String?
        let pinOrderKey: String?
        let activeOrderKey: String?
        let settledAt: String?
        let archivedAt: String?
        let deletedAt: String?
        let updatedAt: String?
        let branch: String?
        let lineage: Lineage?
        let pendingRuntimeRequest: AnyJSONValue?
        let linkedPullRequest: PullRequestRef?
        let branchPullRequest: PullRequestRef?
        let pullRequests: [PullRequestRef]?
    }

    static func parse(
        data: Data,
        environmentID: String,
        serverOrigin: String,
        recentSettledLimit: Int = defaultRecentSettledLimit
    ) throws -> [T3ThreadSummary] {
        let snapshot = try JSONDecoder().decode(ShellSnapshot.self, from: data)
        var projectNamesByID: [String: String] = [:]
        for project in snapshot.projects ?? [] {
            let title = project.title?.trimmingCharacters(in: .whitespacesAndNewlines)
            if let title, !title.isEmpty {
                projectNamesByID[project.id] = title
            } else if let root = project.workspaceRoot, !root.isEmpty {
                projectNamesByID[project.id] = URL(fileURLWithPath: root).lastPathComponent
            }
        }

        let eligible = snapshot.threads.filter { thread in
            thread.deletedAt == nil
                && thread.archivedAt == nil
                && thread.lineage?.parentThreadId == nil
        }

        let pinned = eligible
            .filter { $0.pinnedAt != nil }
            .sorted { lhs, rhs in
                compareOptionalStringsAscending(lhs.pinOrderKey, rhs.pinOrderKey)
                    ?? ((lhs.updatedAt ?? "") > (rhs.updatedAt ?? ""))
            }

        let active = eligible
            .filter { $0.pinnedAt == nil && $0.settledAt == nil }
            .sorted { lhs, rhs in
                compareOptionalStringsAscending(lhs.activeOrderKey, rhs.activeOrderKey)
                    ?? ((lhs.updatedAt ?? "") > (rhs.updatedAt ?? ""))
            }

        let recentSettled = eligible
            .filter {
                $0.pinnedAt == nil
                    && $0.settledAt != nil
                    && !$0.id.hasPrefix("import:")
            }
            .sorted { ($0.updatedAt ?? "") > ($1.updatedAt ?? "") }
            .prefix(max(0, recentSettledLimit))

        let ordered = pinned + active + Array(recentSettled)
        return ordered.map { thread in
            let prCount = max(
                thread.pullRequests?.count ?? 0,
                (thread.linkedPullRequest != nil || thread.branchPullRequest != nil) ? 1 : 0
            )
            let isRunning = thread.activeRunId != nil
                || (thread.activityRunStatus != nil && thread.activityRunStatus != "idle")
                || thread.status == "running"
            return T3ThreadSummary(
                environmentID: environmentID,
                threadID: thread.id,
                title: thread.title,
                projectName: thread.projectId.flatMap { projectNamesByID[$0] },
                serverOrigin: serverOrigin,
                isPinned: thread.pinnedAt != nil,
                isSettled: thread.settledAt != nil,
                isRunning: isRunning,
                needsApproval: thread.pendingRuntimeRequest != nil,
                pullRequestCount: prCount,
                branch: thread.branch,
                updatedAt: thread.updatedAt
            )
        }
    }

    private static func compareOptionalStringsAscending(
        _ lhs: String?,
        _ rhs: String?
    ) -> Bool? {
        switch (lhs, rhs) {
        case let (l?, r?) where l != r:
            return l < r
        case (_?, nil):
            return true
        case (nil, _?):
            return false
        default:
            return nil
        }
    }
}

/// Coordinates authentication with a local T3 Code server and shares its
/// session cookie with Ghosthub's dedicated WKWebsiteDataStore.
actor T3CodeSessionAuthStore {
    static let shared = T3CodeSessionAuthStore()

    /// Deterministic identifier for Ghosthub's isolated persistent WebKit store.
    static let webDataStoreIdentifier = UUID(
        uuidString: "7B6E689D-2C2E-4F4A-A394-4A43C5E874B2"
    )!

    enum AuthError: LocalizedError {
        case invalidOrigin(String)
        case cliUnavailable
        case pairingFailed(String)
        case tokenMissing
        case sessionExchangeFailed(Int)
        case missingSessionCookie

        var errorDescription: String? {
            switch self {
            case let .invalidOrigin(origin):
                return "Invalid T3 Code server origin: \(origin)"
            case .cliUnavailable:
                return "The `t3` CLI is unavailable."
            case let .pairingFailed(detail):
                return "T3 Code pairing failed: \(detail)"
            case .tokenMissing:
                return "T3 Code pairing did not return a token."
            case let .sessionExchangeFailed(status):
                return "T3 Code rejected the pairing token (HTTP \(status))."
            case .missingSessionCookie:
                return "T3 Code did not issue a session cookie."
            }
        }
    }

    private struct SessionStatusResponse: Decodable {
        let authenticated: Bool
    }

    private var cookiesByOrigin: [String: HTTPCookie] = [:]
    private var inFlightAuthByOrigin: [String: Task<HTTPCookie, Error>] = [:]
    private let commandRunner: AccountCommandRunner

    init(commandRunner: AccountCommandRunner = AccountCommandRunner()) {
        self.commandRunner = commandRunner
    }

    @MainActor
    static func sharedWebsiteDataStore() -> WKWebsiteDataStore {
        WKWebsiteDataStore(forIdentifier: webDataStoreIdentifier)
    }

    func ensureAuthenticated(
        origin: String,
        forceRepair: Bool = false
    ) async throws -> HTTPCookie {
        guard let originURL = URL(string: origin),
              Self.isLoopbackOrigin(originURL)
        else {
            throw AuthError.invalidOrigin(origin)
        }

        if !forceRepair,
           let cached = cookiesByOrigin[origin],
           await isSessionValid(originURL: originURL, cookie: cached) {
            await syncCookieToWebKit(cached)
            return cached
        }

        if let existingTask = inFlightAuthByOrigin[origin] {
            return try await existingTask.value
        }

        let task = Task<HTTPCookie, Error> {
            let cookie = try await self.pairAndExchangeCookie(originURL: originURL)
            await self.syncCookieToWebKit(cookie)
            return cookie
        }
        inFlightAuthByOrigin[origin] = task
        defer { inFlightAuthByOrigin[origin] = nil }

        let cookie = try await task.value
        cookiesByOrigin[origin] = cookie
        return cookie
    }

    func invalidate(origin: String) {
        cookiesByOrigin.removeValue(forKey: origin)
    }

    static func isLoopbackOrigin(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = url.host?.lowercased()
        else {
            return false
        }
        return host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]"
    }

    private func isSessionValid(originURL: URL, cookie: HTTPCookie) async -> Bool {
        if let expires = cookie.expiresDate, expires <= Date() {
            return false
        }
        let sessionURL = originURL.appendingPathComponent("api/auth/session")
        var request = URLRequest(url: sessionURL)
        request.timeoutInterval = 4
        request.setValue("\(cookie.name)=\(cookie.value)", forHTTPHeaderField: "Cookie")
        do {
            let (data, response) = try await Self.ephemeralURLSession.data(for: request)
            guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                return false
            }
            let decoded = try JSONDecoder().decode(SessionStatusResponse.self, from: data)
            return decoded.authenticated
        } catch {
            return false
        }
    }

    private func pairAndExchangeCookie(originURL: URL) async throws -> HTTPCookie {
        let token = try await mintPairingToken()
        let exchangeURL = originURL.appendingPathComponent("api/auth/browser-session")
        var request = URLRequest(url: exchangeURL)
        request.httpMethod = "POST"
        request.timeoutInterval = 8
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(["credential": token])

        let (_, response) = try await Self.ephemeralURLSession.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw AuthError.sessionExchangeFailed(0)
        }
        guard (200 ..< 300).contains(http.statusCode) else {
            throw AuthError.sessionExchangeFailed(http.statusCode)
        }
        let headerFields = http.allHeaderFields.reduce(into: [String: String]()) { partial, item in
            if let key = item.key as? String, let value = item.value as? String {
                partial[key] = value
            }
        }
        let cookies = HTTPCookie.cookies(withResponseHeaderFields: headerFields, for: originURL)
        guard let sessionCookie = cookies
            .first(where: { $0.name.hasPrefix("t3_session") }) ?? cookies.first else {
            throw AuthError.missingSessionCookie
        }
        return sessionCookie
    }

    private func mintPairingToken() async throws -> String {
        let runner = commandRunner
        let result = await BlockingTask.run {
            runner.runLocalLoginShell(
                command: "command -v t3 >/dev/null 2>&1 || exit 127; t3 pair --ttl 5m --label ghosthub",
                timeout: 12
            )
        }
        if result.status == 127 {
            throw AuthError.cliUnavailable
        }
        guard result.status == 0 else {
            let detail = result.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            throw AuthError.pairingFailed(detail.isEmpty ? "exit \(result.status)" : detail)
        }
        guard let token = T3CodePairOutputParser.parseToken(from: result.stdout) else {
            throw AuthError.tokenMissing
        }
        return token
    }

    private func syncCookieToWebKit(_ cookie: HTTPCookie) async {
        await MainActor.run {
            Self.sharedWebsiteDataStore().httpCookieStore.setCookie(cookie)
        }
    }

    private static let ephemeralURLSession: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieAcceptPolicy = .never
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        return URLSession(configuration: configuration)
    }()
}

/// Discovers threads from a locally running T3 Code server.
struct T3CodeInventoryClient: Sendable {
    private let authStore: T3CodeSessionAuthStore
    private let runtimeStatePathProvider: @Sendable () -> URL

    init(
        authStore: T3CodeSessionAuthStore = .shared,
        runtimeStatePathProvider: @escaping @Sendable () -> URL = Self.defaultRuntimeStatePath
    ) {
        self.authStore = authStore
        self.runtimeStatePathProvider = runtimeStatePathProvider
    }

    static func defaultRuntimeStatePath() -> URL {
        let env = ProcessInfo.processInfo.environment
        if let explicitHome = env["T3CODE_HOME"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !explicitHome.isEmpty {
            return URL(fileURLWithPath: explicitHome, isDirectory: true)
                .appendingPathComponent("userdata/server-runtime.json")
        }
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".t3/userdata/server-runtime.json")
    }

    func discoverLocalThreads() async -> T3CodeDiscoveryResult {
        guard let runtime = readLiveRuntimeState(),
              let originURL = URL(string: runtime.origin),
              T3CodeSessionAuthStore.isLoopbackOrigin(originURL)
        else {
            return .unavailable
        }

        guard let descriptor = await fetchEnvironmentDescriptor(originURL: originURL) else {
            return .unavailable
        }

        let protocolVersion = String(descriptor.orchestrationProtocolVersion ?? 2)
        do {
            let cookie = try await authStore.ensureAuthenticated(origin: runtime.origin)
            let data: Data
            do {
                data = try await fetchShellSnapshot(
                    originURL: originURL,
                    protocolVersion: protocolVersion,
                    cookie: cookie
                )
            } catch ShellFetchError.unauthorized {
                let refreshed = try await authStore.ensureAuthenticated(
                    origin: runtime.origin,
                    forceRepair: true
                )
                data = try await fetchShellSnapshot(
                    originURL: originURL,
                    protocolVersion: protocolVersion,
                    cookie: refreshed
                )
            }
            let threads = try T3CodeShellParser.parse(
                data: data,
                environmentID: descriptor.environmentId,
                serverOrigin: runtime.origin
            )
            return .available(threads)
        } catch T3CodeSessionAuthStore.AuthError.cliUnavailable {
            return .unavailable
        } catch {
            return .failure(error.localizedDescription)
        }
    }

    private enum ShellFetchError: Error {
        case unauthorized
        case httpStatus(Int)
    }

    private func readLiveRuntimeState() -> T3CodeRuntimeState? {
        let url = runtimeStatePathProvider()
        guard let data = try? Data(contentsOf: url),
              let state = try? JSONDecoder().decode(T3CodeRuntimeState.self, from: data),
              state.pid > 0,
              Self.isProcessAlive(state.pid)
        else {
            return nil
        }
        return state
    }

    private static func isProcessAlive(_ pid: Int32) -> Bool {
        if kill(pid, 0) == 0 {
            return true
        }
        return errno == EPERM
    }

    private func fetchEnvironmentDescriptor(
        originURL: URL
    ) async -> T3CodeEnvironmentDescriptor? {
        let url = originURL.appendingPathComponent(".well-known/t3/environment")
        var request = URLRequest(url: url)
        request.timeoutInterval = 3
        do {
            let (data, response) = try await Self.urlSession.data(for: request)
            guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                return nil
            }
            return try JSONDecoder().decode(T3CodeEnvironmentDescriptor.self, from: data)
        } catch {
            return nil
        }
    }

    private func fetchShellSnapshot(
        originURL: URL,
        protocolVersion: String,
        cookie: HTTPCookie
    ) async throws -> Data {
        let url = originURL.appendingPathComponent("api/orchestration/shell")
        var request = URLRequest(url: url)
        request.timeoutInterval = 8
        request.setValue(protocolVersion, forHTTPHeaderField: "x-t3-orchestration-protocol")
        request.setValue("\(cookie.name)=\(cookie.value)", forHTTPHeaderField: "Cookie")

        let (data, response) = try await Self.urlSession.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw ShellFetchError.httpStatus(0)
        }
        if http.statusCode == 401 || http.statusCode == 403 {
            throw ShellFetchError.unauthorized
        }
        guard http.statusCode == 200 else {
            throw ShellFetchError.httpStatus(http.statusCode)
        }
        return data
    }

    private static let urlSession: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieAcceptPolicy = .never
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        return URLSession(configuration: configuration)
    }()
}
