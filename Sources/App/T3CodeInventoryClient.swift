import CryptoKit
import Darwin
import Foundation
import GhosthubTransport
import GhosthubWorkspace
import WebKit

/// Result of polling a host's T3 Code server for threads.
enum T3CodeDiscoveryResult: Equatable, Sendable {
    case available(threads: [T3ThreadSummary], serverOrigin: String? = nil)
    case unavailable
    case failure(String)
}

/// Canonical per-host key for T3 Code endpoints, cookies, WebKit stores, and
/// watchlists. Keeps the local Mac disjoint from any SSH host alias named `local`.
enum T3CodeHostKey {
    static func key(for host: HostSummary) -> String {
        if host.kind == .selfHost {
            return "local"
        }
        let trimmed = host.configKey.trimmingCharacters(in: .whitespacesAndNewlines)
        return "ssh:\(trimmed.isEmpty ? host.id.uuidString : trimmed)"
    }
}

/// Atomically writes sensitive local state files (`t3-sessions.json`,
/// `t3-watchlist.json`) by creating a `0600` exclusive temp file before any
/// bytes are written, then atomically renaming it into place.
enum T3CodeSecureFileWriter {
    static func writeAtomically(_ data: Data, to fileURL: URL) {
        let directory = fileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let tempURL = directory.appendingPathComponent(
            ".\(fileURL.lastPathComponent).\(UUID().uuidString).tmp"
        )
        let fd = Darwin.open(
            tempURL.path,
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW,
            0o600
        )
        guard fd >= 0 else { return }

        var writeSucceeded = false
        defer {
            Darwin.close(fd)
            if !writeSucceeded {
                _ = Darwin.unlink(tempURL.path)
            }
        }

        guard Darwin.fchmod(fd, 0o600) == 0 else { return }

        let allWritten = data.withUnsafeBytes { rawBuffer -> Bool in
            guard let baseAddress = rawBuffer.baseAddress else { return true }
            var remaining = rawBuffer.count
            var offset = 0
            while remaining > 0 {
                let written = Darwin.write(fd, baseAddress.advanced(by: offset), remaining)
                if written < 0 {
                    if errno == EINTR {
                        continue
                    }
                    return false
                }
                remaining -= written
                offset += written
            }
            return true
        }
        guard allWritten else { return }
        _ = Darwin.fsync(fd)
        guard Darwin.rename(tempURL.path, fileURL.path) == 0 else { return }
        writeSucceeded = true
    }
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

/// Derives a deterministic persistent WKWebsiteDataStore identifier.
/// Production T3 Code views scope the identifier by durable host key, verified
/// SSH route identity, and T3 environment ID so repointing an SSH alias or
/// replacing a T3 environment never shares cookies with a previous peer while
/// preserving cookie reuse when only the local forwarding port changes.
enum T3CodeHostDataStoreIdentifier {
    static func uuid(forHostKey hostKey: String) -> UUID {
        let normalized = normalizedHostKey(hostKey)
        return uuid(forInput: "ghosthub.t3code.datastore.v1:\(normalized)")
    }

    static func uuid(
        forHostKey hostKey: String,
        routeIdentity: String,
        environmentID: String
    ) -> UUID {
        let host = normalizedHostKey(hostKey)
        let route = routeIdentity.trimmingCharacters(in: .whitespacesAndNewlines)
        let env = environmentID.trimmingCharacters(in: .whitespacesAndNewlines)
        let input =
            "ghosthub.t3code.datastore.v2:\(host.utf8.count):\(host)|\(route.utf8.count):\(route)|\(env.utf8.count):\(env)"
        return uuid(forInput: input)
    }

    private static func normalizedHostKey(_ hostKey: String) -> String {
        let normalized = hostKey.trimmingCharacters(in: .whitespacesAndNewlines)
        return normalized.isEmpty ? "local" : normalized
    }

    private static func uuid(forInput input: String) -> UUID {
        let digest = Array(SHA256.hash(data: Data(input.utf8)))
        var bytes = Array(digest.prefix(16))
        // Stamp RFC 4122 version 5 / variant bits for a canonical UUID.
        bytes[6] = (bytes[6] & 0x0F) | 0x50
        bytes[8] = (bytes[8] & 0x3F) | 0x80
        let tuple: uuid_t = (
            bytes[0], bytes[1], bytes[2], bytes[3],
            bytes[4], bytes[5], bytes[6], bytes[7],
            bytes[8], bytes[9], bytes[10], bytes[11],
            bytes[12], bytes[13], bytes[14], bytes[15]
        )
        return UUID(uuid: tuple)
    }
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

/// Pure shell command builders and output parsers for per-host T3 Code probing
/// and pairing. Ghosthub attaches only and never installs, starts, or stops T3.
enum T3CodeRuntimeProbe {
    static let beginMarker = "GHOSTHUB_T3_RUNTIME_BEGIN"
    static let endMarker = "GHOSTHUB_T3_RUNTIME_END"

    /// Read-only POSIX shell command that reads `server-runtime.json` and
    /// verifies the recorded PID is still alive.
    static let runtimeStateCommand = """
    t3_home="${T3CODE_HOME:-$HOME/.t3}"
    runtime_file="$t3_home/userdata/server-runtime.json"
    [ -r "$runtime_file" ] || exit 10
    json="$(cat "$runtime_file")"
    pid="$(printf '%s' "$json" | sed -n 's/.*"pid"[[:space:]]*:[[:space:]]*\\([0-9][0-9]*\\).*/\\1/p' | head -n 1)"
    [ -n "$pid" ] || exit 11
    kill -0 "$pid" 2>/dev/null || exit 12
    printf '\(beginMarker)\\n%s\\n\(endMarker)\\n' "$json"
    """

    /// Resolves the installed `t3` binary on a host without requiring it on
    /// `PATH`: first checks T3's versioned runtime directory, then the running
    /// server's `/proc/<pid>/exe` (Linux), then `command -v t3`.
    static func pairCommand(runtime: T3CodeRuntimeState) -> String {
        let safeVersion = sanitizedVersion(runtime.serverVersion) ?? ""
        let pidString = runtime.pid > 0 ? String(runtime.pid) : ""
        return """
        t3_home="${T3CODE_HOME:-$HOME/.t3}"
        t3_bin=""
        if [ -n '\(safeVersion)' ] && [ -x "$t3_home/runtime/versions/\(safeVersion)/t3" ]; then
          t3_bin="$t3_home/runtime/versions/\(safeVersion)/t3"
        fi
        if [ -z "$t3_bin" ] && [ -n '\(pidString)' ] && [ -L "/proc/\(pidString)/exe" ]; then
          proc_exe="$(readlink -f "/proc/\(pidString)/exe" 2>/dev/null || true)"
          case "$proc_exe" in
            */t3) [ -x "$proc_exe" ] && t3_bin="$proc_exe" ;;
          esac
        fi
        if [ -z "$t3_bin" ]; then
          t3_bin="$(command -v t3 2>/dev/null || true)"
        fi
        [ -n "$t3_bin" ] || exit 127
        "$t3_bin" pair --ttl 5m --label ghosthub
        """
    }

    enum RuntimeParseOutcome: Equatable, Sendable {
        case running(T3CodeRuntimeState)
        case unavailable
        case failure(String)
    }

    static func parseRuntimeState(
        status: Int32,
        stdout: String,
        stderr: String
    ) -> RuntimeParseOutcome {
        if status == 10 || status == 11 || status == 12 {
            return .unavailable
        }
        guard status == 0 else {
            let trimmed = stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            return .failure(trimmed.isEmpty ? "exit \(status)" : trimmed)
        }
        guard let payload = extractMarkedPayload(from: stdout),
              let data = payload.data(using: .utf8),
              let state = try? JSONDecoder().decode(T3CodeRuntimeState.self, from: data),
              state.pid > 0,
              (1 ... 65535).contains(state.port),
              let originURL = URL(string: state.origin),
              isLoopbackOrigin(originURL)
        else {
            return .unavailable
        }
        return .running(state)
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

    static func sanitizedVersion(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty,
              trimmed.range(of: "^[0-9A-Za-z._-]+$", options: .regularExpression) != nil,
              !trimmed.contains("..")
        else {
            return nil
        }
        return trimmed
    }

    private static func extractMarkedPayload(from output: String) -> String? {
        guard let beginRange = output.range(of: beginMarker),
              let endRange = output.range(
                  of: endMarker,
                  range: beginRange.upperBound ..< output.endIndex
              )
        else {
            return nil
        }
        let body = output[beginRange.upperBound ..< endRange.lowerBound]
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return body.isEmpty ? nil : body
    }
}

enum T3CodeShellParser {
    static let supportedProtocolVersion = 2

    /// Non-terminal `OrchestrationV2RunStatus` values from T3 Code contracts.
    /// Terminal statuses (`completed`, `interrupted`, `failed`, `cancelled`,
    /// `rolled_back`) and `idle` are never treated as running.
    static let activeRunStatuses: Set<String> = [
        "preparing",
        "queued",
        "starting",
        "running",
        "waiting",
    ]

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
        serverOrigin: String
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
            .filter { $0.settledAt == nil && $0.pinnedAt != nil }
            .sorted { lhs, rhs in
                compareOptionalStringsAscending(lhs.pinOrderKey, rhs.pinOrderKey)
                    ?? ((lhs.updatedAt ?? "") > (rhs.updatedAt ?? ""))
            }

        let active = eligible
            .filter { $0.settledAt == nil && $0.pinnedAt == nil }
            .sorted { lhs, rhs in
                compareOptionalStringsAscending(lhs.activeOrderKey, rhs.activeOrderKey)
                    ?? ((lhs.updatedAt ?? "") > (rhs.updatedAt ?? ""))
            }

        let settled = eligible
            .filter { $0.settledAt != nil }
            .sorted { lhs, rhs in
                let lhsImported = lhs.id.hasPrefix("import:")
                let rhsImported = rhs.id.hasPrefix("import:")
                if lhsImported != rhsImported {
                    return !lhsImported
                }
                return (lhs.updatedAt ?? "") > (rhs.updatedAt ?? "")
            }

        let ordered = pinned + active + settled
        return ordered.map { thread in
            let prCount = max(
                thread.pullRequests?.count ?? 0,
                (thread.linkedPullRequest != nil || thread.branchPullRequest != nil) ? 1 : 0
            )
            let isRunning = thread.activeRunId != nil
                || thread.activityRunStatus.map(Self.activeRunStatuses.contains) == true
                || thread.status.map(Self.activeRunStatuses.contains) == true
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
                updatedAt: thread.updatedAt,
                isImported: thread.id.hasPrefix("import:")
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

/// Prepared loopback origin and host-isolated WebKit store ready for a webview.
struct T3PreparedWebViewEndpoint: Sendable {
    let origin: URL
    let dataStoreIdentifier: UUID
    let environmentID: String
    let usedFastPath: Bool

    init(
        origin: URL,
        dataStoreIdentifier: UUID,
        environmentID: String,
        usedFastPath: Bool = false
    ) {
        self.origin = origin
        self.dataStoreIdentifier = dataStoreIdentifier
        self.environmentID = environmentID
        self.usedFastPath = usedFastPath
    }
}

/// Builds OpenSSH multiplexing control commands (`-O forward` / `-O cancel`)
/// against a kwt-leased ControlMaster socket.
enum T3CodeSSHTunnelCommand {
    static func controlSocket(in leaseArguments: [String]) -> String? {
        var index = 0
        while index + 1 < leaseArguments.count {
            if leaseArguments[index] == "-S" {
                let value = leaseArguments[index + 1]
                return value.isEmpty ? nil : value
            }
            index += 2
        }
        return nil
    }

    static func forwardArguments(
        controlSocket: String,
        host: SSHHostInfo,
        localPort: Int,
        remotePort: Int
    ) -> [String] {
        controlArguments(
            command: "forward",
            controlSocket: controlSocket,
            host: host,
            localPort: localPort,
            remotePort: remotePort
        )
    }

    static func cancelArguments(
        controlSocket: String,
        host: SSHHostInfo,
        localPort: Int,
        remotePort: Int
    ) -> [String] {
        controlArguments(
            command: "cancel",
            controlSocket: controlSocket,
            host: host,
            localPort: localPort,
            remotePort: remotePort
        )
    }

    private static func controlArguments(
        command: String,
        controlSocket: String,
        host: SSHHostInfo,
        localPort: Int,
        remotePort: Int
    ) -> [String] {
        // `-F /dev/null` prevents OpenSSH from loading unrelated `LocalForward`
        // or `RemoteForward` rules from `~/.ssh/config` during `-O forward`/`-O cancel`.
        var arguments = ["-F", "/dev/null", "-S", controlSocket, "-O", command]
        if let sshPort = host.port {
            arguments.append(contentsOf: ["-p", String(sshPort)])
        }
        let target = host.user.map { "\($0)@\(host.hostname)" } ?? host.hostname
        arguments.append(contentsOf: [
            "-L", "127.0.0.1:\(localPort):127.0.0.1:\(remotePort)",
            "--", target,
        ])
        return arguments
    }
}

/// Interface for an active loopback SSH forward so `T3CodeHostEndpoint` can
/// manage verified route-bound tunnels and tests can exercise replacement races
/// deterministically.
protocol T3CodeSSHTunneling: AnyObject, Sendable {
    var localPort: Int { get }
    var remotePort: Int { get }
    var routeIdentity: String { get }
    var destinationKey: String { get }
    var localOrigin: URL { get }
    var isControlSocketAlive: Bool { get }
    func isReachable() async throws -> Bool
    func stop() async
}

/// Maintains one local loopback SSH forward (`127.0.0.1:<local> -> 127.0.0.1:<remote>`)
/// on a borrowed kwt ControlMaster socket using `-O forward` and `-O cancel`.
final class T3CodeSSHTunnel: T3CodeSSHTunneling, @unchecked Sendable {
    let localPort: Int
    let remotePort: Int
    let routeIdentity: String
    let destinationKey: String
    let localOrigin: URL

    private let host: SSHHostInfo
    private let controlSocket: String
    private let connection: KwtSSHConnection

    init(
        host: SSHHostInfo,
        controlSocket: String,
        localPort: Int,
        remotePort: Int,
        connection: KwtSSHConnection
    ) {
        self.host = host
        self.controlSocket = controlSocket
        self.localPort = localPort
        self.remotePort = remotePort
        routeIdentity = connection.routeIdentity
        destinationKey = Self.destinationKey(for: host)
        localOrigin = URL(string: "http://127.0.0.1:\(localPort)")!
        self.connection = connection
    }

    static func destinationKey(for host: SSHHostInfo) -> String {
        let user = host.user ?? ""
        let port = host.port.map(String.init) ?? ""
        return "ssh:\(user)@\(host.hostname):\(port)"
    }

    var isControlSocketAlive: Bool {
        Darwin.access(controlSocket, F_OK) == 0
    }

    func isReachable() async throws -> Bool {
        guard isControlSocketAlive else { return false }
        return try await Self.probeEndpoint(origin: localOrigin, timeout: 1.5)
    }

    func stop() async {
        let cancelArgs = T3CodeSSHTunnelCommand.cancelArguments(
            controlSocket: controlSocket,
            host: host,
            localPort: localPort,
            remotePort: remotePort
        )
        _ = await Self.runControlCommand(arguments: cancelArgs, timeout: 5.0)
        try? await connection.release()
    }

    static func open(
        host: SSHHostInfo,
        remotePort: Int,
        expectedRouteIdentity: String,
        commandLease: KwtSSHCommandLease
    ) async throws -> any T3CodeSSHTunneling {
        try Task.checkCancellation()
        let connection = try await commandLease.acquire(on: host)
        guard connection.routeIdentity == expectedRouteIdentity else {
            try? await connection.release()
            throw T3CodeEndpointError.tunnelFailed(
                "SSH route for \(host.hostname) changed while opening T3 Code tunnel."
            )
        }
        guard let controlSocket = T3CodeSSHTunnelCommand.controlSocket(
            in: connection.arguments
        ) else {
            try? await connection.release()
            throw T3CodeEndpointError.tunnelFailed(
                "SSH lease for \(host.hostname) has no control socket for port forwarding."
            )
        }

        var lastError: Error = T3CodeEndpointError.tunnelFailed("Unable to bind local port.")

        for _ in 0 ..< 3 {
            if Task.isCancelled {
                try? await connection.release()
                throw CancellationError()
            }
            guard let localPort = reserveEphemeralLoopbackPort() else {
                lastError = T3CodeEndpointError.tunnelFailed("Unable to allocate local port.")
                continue
            }
            let forwardArgs = T3CodeSSHTunnelCommand.forwardArguments(
                controlSocket: controlSocket,
                host: host,
                localPort: localPort,
                remotePort: remotePort
            )
            let forwardResult = await runControlCommand(arguments: forwardArgs, timeout: 8.0)
            guard forwardResult.status == 0 else {
                // If `-O forward` timed out right as the master installed the
                // listener, issue a best-effort cancel so no forward is leaked.
                if forwardResult.status == -1 {
                    let cancelArgs = T3CodeSSHTunnelCommand.cancelArguments(
                        controlSocket: controlSocket,
                        host: host,
                        localPort: localPort,
                        remotePort: remotePort
                    )
                    _ = await runControlCommand(arguments: cancelArgs, timeout: 3.0)
                }
                let detail = forwardResult.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                lastError = T3CodeEndpointError.tunnelFailed(
                    detail.isEmpty
                        ? "SSH forward failed (exit \(forwardResult.status))."
                        : detail
                )
                continue
            }

            let tunnel = T3CodeSSHTunnel(
                host: host,
                controlSocket: controlSocket,
                localPort: localPort,
                remotePort: remotePort,
                connection: connection
            )
            do {
                if try await waitUntilReachable(origin: tunnel.localOrigin, timeout: 4.0) {
                    if Task.isCancelled {
                        await tunnel.stop()
                        throw CancellationError()
                    }
                    return tunnel
                }
            } catch is CancellationError {
                await tunnel.stop()
                throw CancellationError()
            }

            // Cancel the unready forward before retrying so listeners are never leaked.
            let cancelArgs = T3CodeSSHTunnelCommand.cancelArguments(
                controlSocket: controlSocket,
                host: host,
                localPort: localPort,
                remotePort: remotePort
            )
            _ = await runControlCommand(arguments: cancelArgs, timeout: 5.0)
            lastError = T3CodeEndpointError.tunnelFailed(
                "T3 Code tunnel to \(host.hostname):\(remotePort) did not become ready."
            )
        }

        try? await connection.release()
        throw lastError
    }

    private static func runControlCommand(
        arguments: [String],
        timeout: TimeInterval
    ) async -> AccountCommandOutput {
        await BlockingTask.run {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh")
            process.arguments = arguments
            process.standardInput = FileHandle.nullDevice
            let stdoutPipe = Pipe()
            let stderrPipe = Pipe()
            process.standardOutput = stdoutPipe
            process.standardError = stderrPipe
            do {
                try process.run()
            } catch {
                return AccountCommandOutput(
                    status: 255,
                    stdout: "",
                    stderr: error.localizedDescription
                )
            }
            let deadline = Date().addingTimeInterval(timeout)
            while process.isRunning, Date() < deadline {
                usleep(10_000)
            }
            if process.isRunning {
                process.terminate()
                let killDeadline = Date().addingTimeInterval(0.5)
                while process.isRunning, Date() < killDeadline {
                    usleep(10_000)
                }
                if process.isRunning {
                    kill(process.processIdentifier, SIGKILL)
                }
                process.waitUntilExit()
                return AccountCommandOutput(
                    status: AccountCommandRunner.timedOutStatus,
                    stdout: "",
                    stderr: "SSH control command timed out."
                )
            }
            process.waitUntilExit()
            let stdout = String(
                data: stdoutPipe.fileHandleForReading.readDataToEndOfFile(),
                encoding: .utf8
            ) ?? ""
            let stderr = String(
                data: stderrPipe.fileHandleForReading.readDataToEndOfFile(),
                encoding: .utf8
            ) ?? ""
            return AccountCommandOutput(
                status: process.terminationStatus,
                stdout: stdout,
                stderr: stderr
            )
        }
    }

    private static func waitUntilReachable(
        origin: URL,
        timeout: TimeInterval
    ) async throws -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            try Task.checkCancellation()
            if try await probeEndpoint(origin: origin, timeout: 1.0) {
                return true
            }
            try await Task.sleep(for: .milliseconds(120))
        }
        return false
    }

    private static func probeEndpoint(origin: URL, timeout: TimeInterval) async throws -> Bool {
        try Task.checkCancellation()
        let probeURL = origin.appendingPathComponent(".well-known/t3/environment")
        var request = URLRequest(url: probeURL)
        request.timeoutInterval = timeout
        do {
            let (_, response) = try await T3CodeHostEndpoint.ephemeralURLSession.data(
                for: request
            )
            if let http = response as? HTTPURLResponse, http.statusCode == 200 {
                return true
            }
            return false
        } catch let error as URLError where error.code == .cancelled {
            throw CancellationError()
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            return false
        }
    }

    private static func reserveEphemeralLoopbackPort() -> Int? {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        var reuse: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bindResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindResult == 0 else { return nil }

        var boundAddr = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameResult = withUnsafeMutablePointer(to: &boundAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.getsockname(fd, sockPtr, &length)
            }
        }
        guard nameResult == 0 else { return nil }
        let port = Int(UInt16(bigEndian: boundAddr.sin_port))
        return port > 0 ? port : nil
    }
}

enum T3CodeEndpointError: LocalizedError, Sendable {
    case unsupportedHost
    case serverUnavailable
    case cliUnavailable
    case pairingFailed(String)
    case tokenMissing
    case sessionExchangeFailed(Int)
    case missingSessionCookie
    case tunnelFailed(String)

    var errorDescription: String? {
        switch self {
        case .unsupportedHost:
            "T3 Code hosting is supported on local and remote POSIX hosts."
        case .serverUnavailable:
            "No running T3 Code server was found on this host."
        case .cliUnavailable:
            "The `t3` CLI is unavailable on this host."
        case let .pairingFailed(detail):
            "T3 Code pairing failed: \(detail)"
        case .tokenMissing:
            "T3 Code pairing did not return a token."
        case let .sessionExchangeFailed(status):
            "T3 Code rejected the pairing token (HTTP \(status))."
        case .missingSessionCookie:
            "T3 Code did not issue a session cookie."
        case let .tunnelFailed(detail):
            detail
        }
    }
}

/// Persists T3 Code session cookies per durable host key under `~/.ghosthub/`
/// (`0600`) so Ghosthub reuses an existing session across launches and tunnel
/// port changes instead of minting a new 30-day session on every launch.
/// Serialized as an actor so concurrent hosts never overwrite each other's rows.
actor T3CodeSessionCookieStore {
    static let shared = T3CodeSessionCookieStore()

    struct StoredCookie: Codable, Equatable, Sendable {
        let name: String
        let value: String
        let domain: String
        let path: String
        let expiresAt: Date?
        let isSecure: Bool
        let isHTTPOnly: Bool
        let routeIdentity: String?
        let environmentID: String?

        init(cookie: HTTPCookie, routeIdentity: String, environmentID: String) {
            name = cookie.name
            value = cookie.value
            domain = cookie.domain
            path = cookie.path
            expiresAt = cookie.expiresDate
            isSecure = cookie.isSecure
            isHTTPOnly = cookie.isHTTPOnly
            self.routeIdentity = routeIdentity
            self.environmentID = environmentID
        }

        func makeHTTPCookie(for originURL: URL) -> HTTPCookie? {
            let host = originURL.host ?? domain
            var properties: [HTTPCookiePropertyKey: Any] = [
                .name: name,
                .value: value,
                .domain: host,
                .path: path.isEmpty ? "/" : path,
                .originURL: originURL,
            ]
            if let expiresAt {
                properties[.expires] = expiresAt
            }
            if isSecure {
                properties[.secure] = "TRUE"
            }
            if isHTTPOnly {
                properties[HTTPCookiePropertyKey("HttpOnly")] = "TRUE"
            }
            return HTTPCookie(properties: properties)
        }
    }

    private let fileURL: URL

    init(fileURL: URL = T3CodeSessionCookieStore.defaultFileURL()) {
        self.fileURL = fileURL
    }

    static func defaultFileURL() -> URL {
        StateHome.resolved()
            .appendingPathComponent("t3-sessions.json")
    }

    /// Returns the persisted `(routeIdentity, environmentID)` ownership for
    /// `hostKey` when an entry exists (with `nil` fields when a legacy entry
    /// lacks ownership metadata), or `nil` when no entry exists.
    func storedOwnership(
        forHostKey hostKey: String
    ) -> (routeIdentity: String?, environmentID: String?)? {
        guard let map = readMap(), let stored = map[hostKey] else {
            return nil
        }
        return (stored.routeIdentity, stored.environmentID)
    }

    func loadCookie(
        forHostKey hostKey: String,
        originURL: URL,
        expectedRouteIdentity: String,
        expectedEnvironmentID: String
    ) -> HTTPCookie? {
        guard let map = readMap(),
              let stored = map[hostKey]
        else {
            return nil
        }
        guard let storedRoute = stored.routeIdentity,
              !storedRoute.isEmpty,
              storedRoute == expectedRouteIdentity,
              let storedEnv = stored.environmentID,
              !storedEnv.isEmpty,
              storedEnv == expectedEnvironmentID
        else {
            return nil
        }
        if let expiresAt = stored.expiresAt, expiresAt <= Date() {
            return nil
        }
        return stored.makeHTTPCookie(for: originURL)
    }

    func saveCookie(
        _ cookie: HTTPCookie,
        forHostKey hostKey: String,
        routeIdentity: String,
        environmentID: String
    ) {
        var map = readMap() ?? [:]
        map[hostKey] = StoredCookie(
            cookie: cookie,
            routeIdentity: routeIdentity,
            environmentID: environmentID
        )
        writeMap(map)
    }

    func removeCookie(forHostKey hostKey: String) {
        guard var map = readMap(), map.removeValue(forKey: hostKey) != nil else {
            return
        }
        writeMap(map)
    }

    private func readMap() -> [String: StoredCookie]? {
        guard let data = try? Data(contentsOf: fileURL) else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try? decoder.decode([String: StoredCookie].self, from: data)
    }

    private func writeMap(_ map: [String: StoredCookie]) {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        guard let data = try? encoder.encode(map) else { return }
        T3CodeSecureFileWriter.writeAtomically(data, to: fileURL)
    }
}

/// Per-host T3 Code coordinator. Owns server probing, an optional SSH loopback
/// tunnel, ownership-verified persistent cookie reuse against
/// `~/.ghosthub/t3-sessions.json`, isolated WebKit cookie sync, and
/// single-flight pairing.
actor T3CodeHostEndpoint {
    private struct SessionStatusResponse: Decodable {
        let authenticated: Bool
    }

    private enum ShellFetchError: Error {
        case unauthorized
        case httpStatus(Int)
    }

    typealias TunnelOpener = @Sendable (
        _ host: SSHHostInfo,
        _ remotePort: Int,
        _ expectedRouteIdentity: String,
        _ commandLease: KwtSSHCommandLease
    ) async throws -> any T3CodeSSHTunneling

    typealias WebsiteDataStoreProvider = @MainActor @Sendable (UUID) -> WKWebsiteDataStore

    private struct ResolvedOrigin: Sendable {
        let origin: URL
        let tunnelGeneration: UInt64
    }

    private final class SharedAuthFlight {
        let id: UUID
        let key: String
        let task: Task<HTTPCookie, Error>
        var waiters: [UUID: CheckedContinuation<HTTPCookie, Error>] = [:]
        var result: Result<HTTPCookie, Error>?

        init(id: UUID, key: String, task: Task<HTTPCookie, Error>) {
            self.id = id
            self.key = key
            self.task = task
        }
    }

    let hostKey: String

    private let commandRunner: AccountCommandRunner
    private let commandLease: KwtSSHCommandLease
    private let cookieStore: T3CodeSessionCookieStore
    private let tunnelOpener: TunnelOpener
    private let usesWebKitCookieStore: Bool
    private let websiteDataStoreProvider: WebsiteDataStoreProvider

    private var activeTunnel: (any T3CodeSSHTunneling)?
    private var activeTunnelGeneration: UInt64 = 0
    private var activeDestinationKey: String?
    private var activeRouteIdentity: String?
    private var pendingTunnelTask: Task<
        (tunnel: any T3CodeSSHTunneling, generation: UInt64),
        Error
    >?
    private var pendingTunnelKey: String?
    private var pendingTunnelToken: UUID?
    private var cachedCookie: HTTPCookie?
    private var lastCommittedWebKitDataStoreIdentifier: UUID?
    private var lastCommittedWebKitCookieKey: String?
    private var cachedEnvironmentID: String?
    private var cachedLocalOrigin: URL?
    private var cachedLocalServerPID: Int32?
    private var cachedProjectNamesByID: [String: String] = [:]
    private var activeAuthFlight: SharedAuthFlight?

    init(
        hostKey: String,
        commandRunner: AccountCommandRunner = AccountCommandRunner(),
        commandLease: KwtSSHCommandLease = KwtSSHCommandLease(),
        cookieStore: T3CodeSessionCookieStore = .shared,
        tunnelOpener: @escaping TunnelOpener = T3CodeSSHTunnel.open,
        usesWebKitCookieStore: Bool = true,
        websiteDataStoreProvider: WebsiteDataStoreProvider? = nil
    ) {
        self.hostKey = hostKey
        self.commandRunner = commandRunner
        self.commandLease = commandLease
        self.cookieStore = cookieStore
        self.tunnelOpener = tunnelOpener
        self.usesWebKitCookieStore = usesWebKitCookieStore
        self.websiteDataStoreProvider = websiteDataStoreProvider ?? { identifier in
            T3CodeHostEndpointManager.websiteDataStore(forIdentifier: identifier)
        }
    }

    private func dataStoreIdentifier(
        routeIdentity: String,
        environmentID: String
    ) -> UUID {
        T3CodeHostDataStoreIdentifier.uuid(
            forHostKey: hostKey,
            routeIdentity: routeIdentity,
            environmentID: environmentID
        )
    }

    static func supports(_ host: CommandHost) -> Bool {
        switch host {
        case .local: true
        case let .ssh(info): info.platform == .posix
        }
    }

    private static func destinationKey(for host: CommandHost) -> String {
        switch host {
        case .local:
            return "local"
        case let .ssh(info):
            return T3CodeSSHTunnel.destinationKey(for: info)
        }
    }

    private static func isLocalPIDAlive(_ pid: Int32) -> Bool {
        guard pid > 0 else { return false }
        if Darwin.kill(pid, 0) == 0 {
            return true
        }
        return errno == EPERM
    }

    private func retireIfDestinationChanged(for commandHost: CommandHost) async {
        let nextKey = Self.destinationKey(for: commandHost)
        if let current = activeDestinationKey, current != nextKey {
            await retire(removePersistedCookie: false)
        }
        activeDestinationKey = nextKey
    }

    /// Discards any cached tunnel, cookie, and environment state when an SSH
    /// alias resolves to a different verified SSH route (for example, repointing
    /// `~/.ssh/config` from machine A to machine B), while preserving reuse when
    /// only the local forwarding port changes on the same route.
    private func retireIfRouteChanged(
        destinationKey: String,
        routeIdentity: String
    ) async {
        if let current = activeRouteIdentity {
            if current != routeIdentity {
                await retire(removePersistedCookie: true)
                activeDestinationKey = destinationKey
            }
        } else if let persisted = await cookieStore.storedOwnership(forHostKey: hostKey),
                  persisted.routeIdentity != routeIdentity {
            // Cold launch after an SSH alias was repointed (or an older stored
            // record without verified route ownership): discard both persisted
            // and previous scoped WebKit cookies before validation or navigation.
            await cookieStore.removeCookie(forHostKey: hostKey)
            if let oldRoute = persisted.routeIdentity,
               let oldEnv = persisted.environmentID,
               !oldRoute.isEmpty,
               !oldEnv.isEmpty {
                await clearWebKitCookiesIfEnabled(
                    forIdentifier: dataStoreIdentifier(
                        routeIdentity: oldRoute,
                        environmentID: oldEnv
                    )
                )
            }
        }
        activeRouteIdentity = routeIdentity
    }

    func discoverThreads(on commandHost: CommandHost) async -> T3CodeDiscoveryResult {
        guard Self.supports(commandHost) else { return .unavailable }
        guard !Task.isCancelled else { return .failure("Cancelled.") }
        await retireIfDestinationChanged(for: commandHost)

        let destinationKey = Self.destinationKey(for: commandHost)
        let observedGeneration = activeTunnelGeneration
        let probe = await probeRuntimeState(on: commandHost)
        let runtime: T3CodeRuntimeState
        switch probe.outcome {
        case let .running(state):
            runtime = state
        case .unavailable:
            guard !Task.isCancelled else { return .failure("Cancelled.") }
            await releaseTunnelIfGenerationMatches(observedGeneration)
            return .unavailable
        case let .failure(message):
            return .failure(message)
        }

        let routeIdentity = probe.routeIdentity ?? destinationKey
        await retireIfRouteChanged(destinationKey: destinationKey, routeIdentity: routeIdentity)

        do {
            try Task.checkCancellation()
            let resolved = try await resolveLocalOrigin(
                for: runtime,
                on: commandHost,
                expectedRouteIdentity: routeIdentity
            )
            let localOrigin = resolved.origin
            guard let descriptor = try await fetchEnvironmentDescriptor(originURL: localOrigin)
            else {
                guard !Task.isCancelled else { return .failure("Cancelled.") }
                await releaseTunnelIfMatching(
                    origin: localOrigin,
                    generation: resolved.tunnelGeneration
                )
                return .failure("T3 Code server did not respond.")
            }
            let serverProtocol = descriptor.orchestrationProtocolVersion
                ?? T3CodeShellParser.supportedProtocolVersion
            guard serverProtocol == T3CodeShellParser.supportedProtocolVersion else {
                return .failure("Unsupported T3 Code protocol version \(serverProtocol).")
            }
            let storeIdentifier = dataStoreIdentifier(
                routeIdentity: routeIdentity,
                environmentID: descriptor.environmentId
            )
            let protocolVersion = String(T3CodeShellParser.supportedProtocolVersion)
            let cookie = try await ensureAuthenticated(
                localOrigin: localOrigin,
                runtime: runtime,
                commandHost: commandHost,
                expectedRouteIdentity: routeIdentity,
                expectedEnvironmentID: descriptor.environmentId,
                dataStoreIdentifier: storeIdentifier,
                forceRePair: false
            )
            let data: Data
            do {
                data = try await fetchShellSnapshot(
                    originURL: localOrigin,
                    protocolVersion: protocolVersion,
                    cookie: cookie
                )
            } catch ShellFetchError.unauthorized {
                let refreshed = try await ensureAuthenticated(
                    localOrigin: localOrigin,
                    runtime: runtime,
                    commandHost: commandHost,
                    expectedRouteIdentity: routeIdentity,
                    expectedEnvironmentID: descriptor.environmentId,
                    dataStoreIdentifier: storeIdentifier,
                    forceRePair: true
                )
                data = try await fetchShellSnapshot(
                    originURL: localOrigin,
                    protocolVersion: protocolVersion,
                    cookie: refreshed
                )
            }
            let threads = try T3CodeShellParser.parse(
                data: data,
                environmentID: descriptor.environmentId,
                serverOrigin: localOrigin.absoluteString
            )
            cachedEnvironmentID = descriptor.environmentId
            cachedLocalOrigin = localOrigin
            cachedLocalServerPID = commandHost == .local ? runtime.pid : nil
            cachedProjectNamesByID = T3CodeSearchRPC.parseProjectNames(fromShellSnapshot: data)
            return .available(threads: threads, serverOrigin: localOrigin.absoluteString)
        } catch is CancellationError {
            return .failure("Cancelled.")
        } catch T3CodeEndpointError.cliUnavailable, T3CodeEndpointError.serverUnavailable {
            return .unavailable
        } catch {
            return .failure(error.localizedDescription)
        }
    }

    func prepareWebViewLoad(
        on commandHost: CommandHost,
        forceRepair: Bool,
        forceRePair: Bool = false
    ) async throws -> T3PreparedWebViewEndpoint {
        guard Self.supports(commandHost) else {
            throw T3CodeEndpointError.unsupportedHost
        }
        try Task.checkCancellation()
        await retireIfDestinationChanged(for: commandHost)

        let destinationKey = Self.destinationKey(for: commandHost)
        // Fast path: reuse an already-discovered local/tunneled origin,
        // environment ID, and authenticated cookie after verifying the local
        // server PID or SSH ControlMaster socket and verified route match.
        if !forceRepair,
           !forceRePair,
           activeDestinationKey == destinationKey,
           cachedLocalOrigin != nil,
           cachedEnvironmentID != nil,
           cachedCookie != nil {
            let verifiedRoute: String?
            let endpointReady: Bool
            switch commandHost {
            case .local:
                verifiedRoute = "local"
                endpointReady = cachedLocalServerPID.map(Self.isLocalPIDAlive) ?? false
            case .ssh:
                if let currentRoute = try? await commandLease.withConnection(
                    on: commandHost,
                    operation: { $0?.routeIdentity }
                ) {
                    await retireIfRouteChanged(
                        destinationKey: destinationKey,
                        routeIdentity: currentRoute
                    )
                    verifiedRoute = currentRoute
                    endpointReady = activeTunnel?.destinationKey == destinationKey
                        && activeTunnel?.routeIdentity == currentRoute
                        && activeTunnel?.isControlSocketAlive == true
                } else {
                    verifiedRoute = nil
                    endpointReady = false
                }
            }
            if endpointReady,
               let verifiedRoute,
               let origin = cachedLocalOrigin,
               let environmentID = cachedEnvironmentID,
               let cookie = cachedCookie {
                let storeIdentifier = dataStoreIdentifier(
                    routeIdentity: verifiedRoute,
                    environmentID: environmentID
                )
                await commitCookieToWebKitIfNeeded(
                    cookie,
                    forIdentifier: storeIdentifier,
                    force: false
                )
                return T3PreparedWebViewEndpoint(
                    origin: origin,
                    dataStoreIdentifier: storeIdentifier,
                    environmentID: environmentID,
                    usedFastPath: true
                )
            }
        }

        let observedGeneration = activeTunnelGeneration
        let probe = await probeRuntimeState(on: commandHost)
        let runtime: T3CodeRuntimeState
        switch probe.outcome {
        case let .running(state):
            runtime = state
        case .unavailable:
            try Task.checkCancellation()
            await releaseTunnelIfGenerationMatches(observedGeneration)
            throw T3CodeEndpointError.serverUnavailable
        case let .failure(message):
            try Task.checkCancellation()
            throw T3CodeEndpointError.tunnelFailed(message)
        }

        let routeIdentity = probe.routeIdentity ?? destinationKey
        await retireIfRouteChanged(destinationKey: destinationKey, routeIdentity: routeIdentity)

        let resolved = try await resolveLocalOrigin(
            for: runtime,
            on: commandHost,
            expectedRouteIdentity: routeIdentity
        )
        let localOrigin = resolved.origin
        guard let descriptor = try await fetchEnvironmentDescriptor(originURL: localOrigin) else {
            try Task.checkCancellation()
            await releaseTunnelIfMatching(
                origin: localOrigin,
                generation: resolved.tunnelGeneration
            )
            throw T3CodeEndpointError.tunnelFailed("T3 Code server did not respond.")
        }
        let storeIdentifier = dataStoreIdentifier(
            routeIdentity: routeIdentity,
            environmentID: descriptor.environmentId
        )
        _ = try await ensureAuthenticated(
            localOrigin: localOrigin,
            runtime: runtime,
            commandHost: commandHost,
            expectedRouteIdentity: routeIdentity,
            expectedEnvironmentID: descriptor.environmentId,
            dataStoreIdentifier: storeIdentifier,
            forceRePair: forceRePair,
            syncToWebKit: true
        )
        cachedLocalOrigin = localOrigin
        cachedLocalServerPID = commandHost == .local ? runtime.pid : nil
        cachedEnvironmentID = descriptor.environmentId
        return T3PreparedWebViewEndpoint(
            origin: localOrigin,
            dataStoreIdentifier: storeIdentifier,
            environmentID: descriptor.environmentId
        )
    }

    private func releaseTunnelIfGenerationMatches(_ generation: UInt64) async {
        guard pendingTunnelTask == nil,
              activeTunnelGeneration == generation
        else {
            return
        }
        await releaseTunnel()
    }

    private func releaseTunnelIfMatching(origin: URL, generation: UInt64) async {
        guard pendingTunnelTask == nil,
              activeTunnelGeneration == generation
        else {
            return
        }
        if let activeTunnel {
            guard activeTunnel.localOrigin == origin else { return }
        } else if let cachedLocalOrigin, cachedLocalOrigin != origin {
            return
        }
        await releaseTunnel()
    }

    func releaseTunnel() async {
        cachedLocalOrigin = nil
        cachedLocalServerPID = nil
        pendingTunnelToken = nil
        pendingTunnelKey = nil
        if let pending = pendingTunnelTask {
            pending.cancel()
            pendingTunnelTask = nil
        }
        if let tunnel = activeTunnel {
            activeTunnel = nil
            activeTunnelGeneration &+= 1
            await tunnel.stop()
        }
    }

    func retire(removePersistedCookie: Bool) async {
        cancelActiveAuthFlight()
        let previousStoreIdentifier = lastCommittedWebKitDataStoreIdentifier
            ?? activeRouteIdentity.flatMap { route in
                cachedEnvironmentID.map { env in
                    dataStoreIdentifier(routeIdentity: route, environmentID: env)
                }
            }
        cachedCookie = nil
        lastCommittedWebKitDataStoreIdentifier = nil
        lastCommittedWebKitCookieKey = nil
        cachedEnvironmentID = nil
        cachedProjectNamesByID = [:]
        activeDestinationKey = nil
        activeRouteIdentity = nil
        await releaseTunnel()
        if removePersistedCookie {
            await cookieStore.removeCookie(forHostKey: hostKey)
            if let previousStoreIdentifier {
                await clearWebKitCookiesIfEnabled(forIdentifier: previousStoreIdentifier)
            }
        }
    }

    private func probeRuntimeState(
        on commandHost: CommandHost
    ) async -> (outcome: T3CodeRuntimeProbe.RuntimeParseOutcome, routeIdentity: String?) {
        guard !Task.isCancelled else { return (.failure("Cancelled."), nil) }
        do {
            return try await commandLease.withConnection(on: commandHost) { connection in
                try Task.checkCancellation()
                let output = await self.runShellCommand(
                    T3CodeRuntimeProbe.runtimeStateCommand,
                    on: commandHost,
                    connection: connection,
                    timeout: 8
                )
                try Task.checkCancellation()
                let outcome = T3CodeRuntimeProbe.parseRuntimeState(
                    status: output.status,
                    stdout: output.stdout,
                    stderr: output.stderr
                )
                let route = commandHost == .local ? "local" : connection?.routeIdentity
                return (outcome, route)
            }
        } catch {
            return (.failure(error.localizedDescription), nil)
        }
    }

    private func commitTunnelReplacement(
        _ tunnel: any T3CodeSSHTunneling,
        token: UUID,
        expectedDestinationKey: String,
        expectedRouteIdentity: String
    ) async throws -> (tunnel: any T3CodeSSHTunneling, generation: UInt64) {
        guard pendingTunnelToken == token,
              activeDestinationKey == expectedDestinationKey,
              activeRouteIdentity == expectedRouteIdentity,
              tunnel.routeIdentity == expectedRouteIdentity
        else {
            await tunnel.stop()
            throw CancellationError()
        }
        pendingTunnelTask = nil
        pendingTunnelKey = nil
        pendingTunnelToken = nil
        if let previous = activeTunnel, previous !== tunnel {
            await previous.stop()
        }
        activeTunnel = tunnel
        activeTunnelGeneration &+= 1
        return (tunnel, activeTunnelGeneration)
    }

    private func clearPendingTunnel(token: UUID) {
        if pendingTunnelToken == token {
            pendingTunnelTask = nil
            pendingTunnelKey = nil
            pendingTunnelToken = nil
        }
    }

    private func resolveLocalOrigin(
        for runtime: T3CodeRuntimeState,
        on commandHost: CommandHost,
        expectedRouteIdentity: String
    ) async throws -> ResolvedOrigin {
        try Task.checkCancellation()
        switch commandHost {
        case .local:
            guard let url = URL(string: runtime.origin),
                  T3CodeRuntimeProbe.isLoopbackOrigin(url)
            else {
                throw T3CodeEndpointError.serverUnavailable
            }
            return ResolvedOrigin(origin: url, tunnelGeneration: activeTunnelGeneration)
        case let .ssh(info):
            let destKey = T3CodeSSHTunnel.destinationKey(for: info)
            let targetKey = "\(destKey)|\(expectedRouteIdentity)|\(runtime.port)"

            if let existingPending = pendingTunnelTask, pendingTunnelKey == targetKey {
                let committed = try await existingPending.value
                try Task.checkCancellation()
                return ResolvedOrigin(
                    origin: committed.tunnel.localOrigin,
                    tunnelGeneration: committed.generation
                )
            }

            let checkedTunnel = activeTunnel
            let checkedGeneration = activeTunnelGeneration
            if let tunnel = checkedTunnel,
               tunnel.destinationKey == destKey,
               tunnel.routeIdentity == expectedRouteIdentity,
               tunnel.remotePort == runtime.port,
               try await tunnel.isReachable() {
                return ResolvedOrigin(
                    origin: tunnel.localOrigin,
                    tunnelGeneration: checkedGeneration
                )
            }
            try Task.checkCancellation()

            // Re-check after awaiting `isReachable()`: another caller may have
            // already registered a replacement or installed a fresh live tunnel.
            if let existingPending = pendingTunnelTask, pendingTunnelKey == targetKey {
                let committed = try await existingPending.value
                try Task.checkCancellation()
                return ResolvedOrigin(
                    origin: committed.tunnel.localOrigin,
                    tunnelGeneration: committed.generation
                )
            }
            if let current = activeTunnel,
               current !== checkedTunnel,
               current.destinationKey == destKey,
               current.routeIdentity == expectedRouteIdentity,
               current.remotePort == runtime.port {
                return ResolvedOrigin(
                    origin: current.localOrigin,
                    tunnelGeneration: activeTunnelGeneration
                )
            }

            // Register one replacement operation synchronously BEFORE awaiting
            // teardown so concurrent callers share it rather than opening
            // duplicate tunnels or cancelling each other's replacement.
            let token = UUID()
            let tunnelToStop = activeTunnel
            activeTunnel = nil
            cachedLocalOrigin = nil
            let supersededPending = pendingTunnelTask
            supersededPending?.cancel()
            pendingTunnelKey = targetKey
            pendingTunnelToken = token

            let opener = tunnelOpener
            let lease = commandLease
            let openTask = Task<(tunnel: any T3CodeSSHTunneling, generation: UInt64), Error> {
                if let tunnelToStop {
                    await tunnelToStop.stop()
                }
                do {
                    let tunnel = try await opener(
                        info,
                        runtime.port,
                        expectedRouteIdentity,
                        lease
                    )
                    return try await self.commitTunnelReplacement(
                        tunnel,
                        token: token,
                        expectedDestinationKey: destKey,
                        expectedRouteIdentity: expectedRouteIdentity
                    )
                } catch {
                    self.clearPendingTunnel(token: token)
                    throw error
                }
            }
            pendingTunnelTask = openTask

            let committed = try await openTask.value
            try Task.checkCancellation()
            return ResolvedOrigin(
                origin: committed.tunnel.localOrigin,
                tunnelGeneration: committed.generation
            )
        }
    }

    private func ensureAuthenticated(
        localOrigin: URL,
        runtime: T3CodeRuntimeState,
        commandHost: CommandHost,
        expectedRouteIdentity: String,
        expectedEnvironmentID: String,
        dataStoreIdentifier: UUID,
        forceRePair: Bool,
        syncToWebKit: Bool = false
    ) async throws -> HTTPCookie {
        try Task.checkCancellation()
        if !forceRePair {
            if let cached = cachedCookie,
               activeRouteIdentity == expectedRouteIdentity,
               cachedEnvironmentID == expectedEnvironmentID,
               try await isSessionValid(originURL: localOrigin, cookie: cached) {
                if syncToWebKit {
                    await commitCookieToWebKit(cached, forIdentifier: dataStoreIdentifier)
                }
                return cached
            }
            if let persisted = try await loadValidPersistedCookie(
                originURL: localOrigin,
                expectedRouteIdentity: expectedRouteIdentity,
                expectedEnvironmentID: expectedEnvironmentID,
                dataStoreIdentifier: dataStoreIdentifier
            ) {
                cachedCookie = persisted
                if syncToWebKit {
                    await commitCookieToWebKit(persisted, forIdentifier: dataStoreIdentifier)
                }
                return persisted
            }
        } else {
            await clearWebKitCookiesIfEnabled(forIdentifier: dataStoreIdentifier)
        }

        try Task.checkCancellation()
        let authKey = "\(expectedRouteIdentity)|\(expectedEnvironmentID)"
        let flightID: UUID
        if let existing = activeAuthFlight, existing.key == authKey {
            flightID = existing.id
        } else {
            let newID = UUID()
            let task = Task<HTTPCookie, Error> {
                do {
                    let cookie = try await self.pairAndExchangeCookie(
                        localOrigin: localOrigin,
                        runtime: runtime,
                        commandHost: commandHost,
                        expectedRouteIdentity: expectedRouteIdentity
                    )
                    guard self.isActiveRoute(expectedRouteIdentity) else {
                        throw CancellationError()
                    }
                    await self.cookieStore.saveCookie(
                        cookie,
                        forHostKey: self.hostKey,
                        routeIdentity: expectedRouteIdentity,
                        environmentID: expectedEnvironmentID
                    )
                    self.finishAuthFlight(id: newID, result: .success(cookie))
                    return cookie
                } catch {
                    self.finishAuthFlight(id: newID, result: .failure(error))
                    throw error
                }
            }
            activeAuthFlight = SharedAuthFlight(id: newID, key: authKey, task: task)
            flightID = newID
        }

        let cookie = try await waitForAuthFlight(id: flightID)
        guard activeRouteIdentity == expectedRouteIdentity else {
            throw CancellationError()
        }
        cachedCookie = cookie
        if syncToWebKit {
            await commitCookieToWebKit(cookie, forIdentifier: dataStoreIdentifier)
        }
        return cookie
    }

    private func waitForAuthFlight(id: UUID) async throws -> HTTPCookie {
        let waiterID = UUID()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                guard let flight = activeAuthFlight, flight.id == id else {
                    continuation.resume(throwing: CancellationError())
                    return
                }
                if let completed = flight.result {
                    continuation.resume(with: completed)
                    return
                }
                if Task.isCancelled {
                    continuation.resume(throwing: CancellationError())
                    if flight.waiters.isEmpty {
                        flight.task.cancel()
                        activeAuthFlight = nil
                    }
                    return
                }
                flight.waiters[waiterID] = continuation
            }
        } onCancel: {
            Task { await self.cancelAuthWaiter(flightID: id, waiterID: waiterID) }
        }
    }

    private func cancelAuthWaiter(flightID: UUID, waiterID: UUID) {
        guard let flight = activeAuthFlight, flight.id == flightID else {
            return
        }
        if let continuation = flight.waiters.removeValue(forKey: waiterID) {
            continuation.resume(throwing: CancellationError())
        }
        if flight.waiters.isEmpty {
            flight.task.cancel()
            activeAuthFlight = nil
        }
    }

    private func finishAuthFlight(id: UUID, result: Result<HTTPCookie, Error>) {
        guard let flight = activeAuthFlight, flight.id == id else {
            return
        }
        flight.result = result
        let waiters = flight.waiters
        flight.waiters.removeAll()
        activeAuthFlight = nil
        for continuation in waiters.values {
            continuation.resume(with: result)
        }
    }

    private func cancelActiveAuthFlight() {
        guard let flight = activeAuthFlight else { return }
        activeAuthFlight = nil
        flight.task.cancel()
        let waiters = flight.waiters
        flight.waiters.removeAll()
        for continuation in waiters.values {
            continuation.resume(throwing: CancellationError())
        }
    }

    private func isActiveRoute(_ routeIdentity: String) -> Bool {
        activeRouteIdentity == routeIdentity
    }

    private func loadValidPersistedCookie(
        originURL: URL,
        expectedRouteIdentity: String,
        expectedEnvironmentID: String,
        dataStoreIdentifier: UUID
    ) async throws -> HTTPCookie? {
        try Task.checkCancellation()
        if let stored = await cookieStore.loadCookie(
            forHostKey: hostKey,
            originURL: originURL,
            expectedRouteIdentity: expectedRouteIdentity,
            expectedEnvironmentID: expectedEnvironmentID
        ),
            try await isSessionValid(originURL: originURL, cookie: stored) {
            return stored
        }
        // Reject missing, expired, server-revoked, or ownership-mismatched
        // cookies without falling back to unowned WebKit cookies. Purge both
        // stores so a stale browser cookie can never be sent to a repointed
        // peer during validation or WebView navigation.
        if let previous = await cookieStore.storedOwnership(forHostKey: hostKey),
           let oldRoute = previous.routeIdentity,
           let oldEnv = previous.environmentID,
           !oldRoute.isEmpty,
           !oldEnv.isEmpty {
            let oldIdentifier = self.dataStoreIdentifier(
                routeIdentity: oldRoute,
                environmentID: oldEnv
            )
            if oldIdentifier != dataStoreIdentifier {
                await clearWebKitCookiesIfEnabled(forIdentifier: oldIdentifier)
            }
        }
        await cookieStore.removeCookie(forHostKey: hostKey)
        await clearWebKitCookiesIfEnabled(forIdentifier: dataStoreIdentifier)
        return nil
    }

    private func isSessionValid(originURL: URL, cookie: HTTPCookie) async throws -> Bool {
        try Task.checkCancellation()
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
        } catch let error as URLError where error.code == .cancelled {
            throw CancellationError()
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            return false
        }
    }

    private func pairAndExchangeCookie(
        localOrigin: URL,
        runtime: T3CodeRuntimeState,
        commandHost: CommandHost,
        expectedRouteIdentity: String
    ) async throws -> HTTPCookie {
        let token = try await mintPairingToken(
            runtime: runtime,
            on: commandHost,
            expectedRouteIdentity: expectedRouteIdentity
        )
        // Re-verify that the local origin still belongs to the exact SSH route
        // that minted the pairing token before transmitting the credential.
        if case .ssh = commandHost {
            guard activeRouteIdentity == expectedRouteIdentity,
                  activeTunnel?.routeIdentity == expectedRouteIdentity,
                  activeTunnel?.localOrigin == localOrigin
            else {
                throw T3CodeEndpointError.tunnelFailed(
                    "SSH route changed before exchanging T3 Code pairing token."
                )
            }
        }
        let exchangeURL = localOrigin.appendingPathComponent("api/auth/browser-session")
        var request = URLRequest(url: exchangeURL)
        request.httpMethod = "POST"
        request.timeoutInterval = 8
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(["credential": token])

        let (_, response) = try await Self.ephemeralURLSession.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw T3CodeEndpointError.sessionExchangeFailed(0)
        }
        guard (200 ..< 300).contains(http.statusCode) else {
            throw T3CodeEndpointError.sessionExchangeFailed(http.statusCode)
        }
        let headerFields = http.allHeaderFields.reduce(into: [String: String]()) { partial, item in
            if let key = item.key as? String, let value = item.value as? String {
                partial[key] = value
            }
        }
        let cookies = HTTPCookie.cookies(withResponseHeaderFields: headerFields, for: localOrigin)
        guard let sessionCookie = cookies
            .first(where: { $0.name.hasPrefix("t3_session") }) ?? cookies.first else {
            throw T3CodeEndpointError.missingSessionCookie
        }
        return sessionCookie
    }

    private func mintPairingToken(
        runtime: T3CodeRuntimeState,
        on commandHost: CommandHost,
        expectedRouteIdentity: String
    ) async throws -> String {
        let command = T3CodeRuntimeProbe.pairCommand(runtime: runtime)
        let result = try await commandLease.withConnection(on: commandHost) { connection in
            if case .ssh = commandHost,
               let connection,
               connection.routeIdentity != expectedRouteIdentity {
                throw T3CodeEndpointError.tunnelFailed(
                    "SSH route changed before minting T3 Code pairing token."
                )
            }
            return await self.runShellCommand(
                command,
                on: commandHost,
                connection: connection,
                timeout: 15
            )
        }
        if result.status == 127 {
            throw T3CodeEndpointError.cliUnavailable
        }
        guard result.status == 0 else {
            let detail = result.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            throw T3CodeEndpointError
                .pairingFailed(detail.isEmpty ? "exit \(result.status)" : detail)
        }
        guard let token = T3CodePairOutputParser.parseToken(from: result.stdout) else {
            throw T3CodeEndpointError.tokenMissing
        }
        return token
    }

    private func runShellCommand(
        _ command: String,
        on commandHost: CommandHost,
        connection: KwtSSHConnection?,
        timeout: TimeInterval
    ) async -> AccountCommandOutput {
        let runner = commandRunner
        switch commandHost {
        case .local:
            return await BlockingTask.run {
                runner.runLocalLoginShell(command: command, timeout: timeout)
            }
        case let .ssh(info):
            return await commandLease.runCommand(using: connection) { arguments in
                runner.runRemoteLoginShell(
                    host: info,
                    connectionArguments: arguments,
                    command: command,
                    timeout: timeout,
                    retryPolicy: .never
                )
            }
        }
    }

    private func clearWebKitCookiesIfEnabled(forIdentifier identifier: UUID) async {
        if lastCommittedWebKitDataStoreIdentifier == identifier {
            lastCommittedWebKitDataStoreIdentifier = nil
            lastCommittedWebKitCookieKey = nil
        }
        guard usesWebKitCookieStore else { return }
        let provider = websiteDataStoreProvider
        await Self.clearWebKitCookies(identifier: identifier, storeProvider: provider)
    }

    /// Awaits WebKit's completion handler so the cookie is committed before
    /// any WKWebView starts navigating.
    private func commitCookieToWebKit(
        _ cookie: HTTPCookie,
        forIdentifier identifier: UUID
    ) async {
        await commitCookieToWebKitIfNeeded(cookie, forIdentifier: identifier, force: true)
    }

    private func commitCookieToWebKitIfNeeded(
        _ cookie: HTTPCookie,
        forIdentifier identifier: UUID,
        force: Bool
    ) async {
        guard usesWebKitCookieStore else { return }
        let key = "\(identifier.uuidString)|\(cookie.name)=\(cookie.value)"
        if !force,
           lastCommittedWebKitDataStoreIdentifier == identifier,
           lastCommittedWebKitCookieKey == key {
            return
        }
        let provider = websiteDataStoreProvider
        await Self.commitCookieToWebKit(
            cookie,
            identifier: identifier,
            storeProvider: provider
        )
        lastCommittedWebKitDataStoreIdentifier = identifier
        lastCommittedWebKitCookieKey = key
    }

    @MainActor
    private static func clearWebKitCookies(
        identifier: UUID,
        storeProvider: WebsiteDataStoreProvider
    ) async {
        let store = storeProvider(identifier)
        let cookies = await store.httpCookieStore.allCookies()
        for cookie in cookies {
            await store.httpCookieStore.deleteCookie(cookie)
        }
    }

    @MainActor
    private static func commitCookieToWebKit(
        _ cookie: HTTPCookie,
        identifier: UUID,
        storeProvider: WebsiteDataStoreProvider
    ) async {
        let store = storeProvider(identifier)
        await store.httpCookieStore.setCookie(cookie)
    }

    private func fetchEnvironmentDescriptor(
        originURL: URL
    ) async throws -> T3CodeEnvironmentDescriptor? {
        try Task.checkCancellation()
        let url = originURL.appendingPathComponent(".well-known/t3/environment")
        var request = URLRequest(url: url)
        request.timeoutInterval = 3
        do {
            let (data, response) = try await Self.ephemeralURLSession.data(for: request)
            guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                return nil
            }
            return try JSONDecoder().decode(T3CodeEnvironmentDescriptor.self, from: data)
        } catch let error as URLError where error.code == .cancelled {
            throw CancellationError()
        } catch is CancellationError {
            throw CancellationError()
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

        let (data, response) = try await Self.ephemeralURLSession.data(for: request)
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

    /// Queries T3 Code's `orchestration.searchThreads` WebSocket RPC against
    /// this host's active tunnel/loopback origin. Returns empty on timeout,
    /// disconnect, or protocol mismatch without failing local search.
    func searchThreads(
        query: String,
        hostID: UUID,
        hostName: String,
        limit: Int = 20
    ) async -> [T3ServerSearchHit] {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count >= 2,
              let origin = cachedLocalOrigin,
              let environmentID = cachedEnvironmentID,
              let cookie = cachedCookie,
              let wsURL = T3CodeSearchRPC.webSocketURL(forOrigin: origin)
        else {
            return []
        }

        let requestID = UUID().uuidString
        guard let frameText = T3CodeSearchRPC.encodeSearchRequest(
            requestID: requestID,
            query: trimmed,
            limit: limit
        ) else {
            return []
        }

        var request = URLRequest(url: wsURL)
        request.timeoutInterval = 4
        request.setValue("\(cookie.name)=\(cookie.value)", forHTTPHeaderField: "Cookie")

        let task = Self.ephemeralURLSession.webSocketTask(with: request)
        task.resume()
        let timeoutTask = Task {
            try? await Task.sleep(for: .milliseconds(3500))
            task.cancel(with: .goingAway, reason: nil)
        }
        defer {
            timeoutTask.cancel()
            task.cancel(with: .normalClosure, reason: nil)
        }

        do {
            try await withTaskCancellationHandler {
                try await task.send(.string(frameText))
            } onCancel: {
                task.cancel(with: .goingAway, reason: nil)
            }

            let deadline = Date().addingTimeInterval(3.5)
            while Date() < deadline, !Task.isCancelled {
                let message = try await withTaskCancellationHandler {
                    try await task.receive()
                } onCancel: {
                    task.cancel(with: .goingAway, reason: nil)
                }
                let data: Data
                switch message {
                case let .string(text):
                    data = Data(text.utf8)
                case let .data(raw):
                    data = raw
                @unknown default:
                    continue
                }
                if let hits = T3CodeSearchRPC.decodeSearchResponse(
                    data: data,
                    expectedRequestID: requestID,
                    hostID: hostID,
                    hostKey: hostKey,
                    hostName: hostName,
                    environmentID: environmentID,
                    projectNamesByID: cachedProjectNamesByID
                ) {
                    return hits
                }
            }
        } catch {
            return []
        }
        return []
    }

    fileprivate static let ephemeralURLSession: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieAcceptPolicy = .never
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        return URLSession(configuration: configuration)
    }()
}

/// App-wide registry of per-host T3 Code endpoints.
actor T3CodeHostEndpointManager {
    static let shared = T3CodeHostEndpointManager()

    @MainActor
    private static var retainedDataStoresByIdentifier: [UUID: WKWebsiteDataStore] = [:]

    private var endpointsByHostKey: [String: T3CodeHostEndpoint] = [:]

    @MainActor
    static func websiteDataStore(forIdentifier identifier: UUID) -> WKWebsiteDataStore {
        if let existing = retainedDataStoresByIdentifier[identifier] {
            return existing
        }
        let store = WKWebsiteDataStore(forIdentifier: identifier)
        retainedDataStoresByIdentifier[identifier] = store
        return store
    }

    func endpoint(forHostKey hostKey: String) -> T3CodeHostEndpoint {
        let key = hostKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalized = key.isEmpty ? "local" : key
        if let existing = endpointsByHostKey[normalized] {
            return existing
        }
        let created = T3CodeHostEndpoint(hostKey: normalized)
        endpointsByHostKey[normalized] = created
        return created
    }

    func discoverThreads(
        hostKey: String,
        on commandHost: CommandHost
    ) async -> T3CodeDiscoveryResult {
        await endpoint(forHostKey: hostKey).discoverThreads(on: commandHost)
    }

    func prepareWebViewLoad(
        hostKey: String,
        on commandHost: CommandHost,
        forceRepair: Bool,
        forceRePair: Bool = false
    ) async throws -> T3PreparedWebViewEndpoint {
        try await endpoint(forHostKey: hostKey).prepareWebViewLoad(
            on: commandHost,
            forceRepair: forceRepair,
            forceRePair: forceRePair
        )
    }

    func searchThreads(
        query: String,
        targets: [(hostID: UUID, hostKey: String, hostName: String)],
        limitPerHost: Int = 15
    ) async -> [T3ServerSearchHit] {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count >= 2, !targets.isEmpty else { return [] }
        let endpoints: [(UUID, String, String, T3CodeHostEndpoint)] = targets.compactMap { target in
            let key = target.hostKey.trimmingCharacters(in: .whitespacesAndNewlines)
            let normalized = key.isEmpty ? "local" : key
            guard let endpoint = endpointsByHostKey[normalized] else { return nil }
            return (target.hostID, normalized, target.hostName, endpoint)
        }
        guard !endpoints.isEmpty else { return [] }

        return await withTaskGroup(of: [T3ServerSearchHit].self) { group in
            for (hostID, _, hostName, endpoint) in endpoints {
                group.addTask {
                    await endpoint.searchThreads(
                        query: trimmed,
                        hostID: hostID,
                        hostName: hostName,
                        limit: limitPerHost
                    )
                }
            }
            var combined: [T3ServerSearchHit] = []
            for await hits in group {
                combined.append(contentsOf: hits)
            }
            return combined
        }
    }

    func releaseTunnel(forHostKey hostKey: String) async {
        let normalized = hostKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let endpoint = endpointsByHostKey[normalized.isEmpty ? "local" : normalized] else {
            return
        }
        await endpoint.releaseTunnel()
    }

    func retireHost(hostKey: String, removePersistedCookie: Bool) async {
        let normalized = hostKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let key = normalized.isEmpty ? "local" : normalized
        if let endpoint = endpointsByHostKey.removeValue(forKey: key) {
            await endpoint.retire(removePersistedCookie: removePersistedCookie)
        } else if removePersistedCookie {
            await T3CodeSessionCookieStore.shared.removeCookie(forHostKey: key)
        }
    }

    func shutdownAll() async {
        let endpoints = Array(endpointsByHostKey.values)
        await withTaskGroup(of: Void.self) { group in
            for endpoint in endpoints {
                group.addTask {
                    await endpoint.releaseTunnel()
                }
            }
        }
    }
}

/// Wire helpers for T3 Code's `orchestration.searchThreads` WebSocket RPC.
enum T3CodeSearchRPC {
    private struct RequestEnvelope: Encodable {
        let _tag = "Request"
        let id: String
        let tag = "orchestration.searchThreads"
        let payload: Payload
        let headers: [String] = []

        struct Payload: Encodable {
            let query: String
            let limit: Int
            let titlesOnly: Bool
        }
    }

    private struct ExitEnvelope: Decodable {
        let _tag: String
        let requestId: String?
        let exit: ExitOutcome?
    }

    private struct ExitOutcome: Decodable {
        let _tag: String
        let value: SearchResultValue?
    }

    private struct SearchResultValue: Decodable {
        let matches: [MatchRecord]?
        let threads: [ThreadStub]?
    }

    private struct MatchRecord: Decodable {
        let threadId: String
        let projectId: String?
        let snippet: String?
        let messageCreatedAt: String?
        let quality: Double?
        let hits: Int?
    }

    private struct ThreadStub: Decodable {
        let id: String
        let projectId: String?
        let title: String?
    }

    private struct ShellProjectsOnly: Decodable {
        let projects: [Project]?

        struct Project: Decodable {
            let id: String
            let title: String?
            let workspaceRoot: String?
        }
    }

    static func webSocketURL(forOrigin origin: URL) -> URL? {
        guard var components = URLComponents(url: origin, resolvingAgainstBaseURL: false) else {
            return nil
        }
        switch components.scheme?.lowercased() {
        case "http":
            components.scheme = "ws"
        case "https":
            components.scheme = "wss"
        default:
            return nil
        }
        components.path = "/ws"
        components.queryItems = [
            URLQueryItem(
                name: "orchestrationProtocol",
                value: String(T3CodeShellParser.supportedProtocolVersion)
            ),
        ]
        return components.url
    }

    static func encodeSearchRequest(
        requestID: String,
        query: String,
        limit: Int = 20,
        titlesOnly: Bool = false
    ) -> String? {
        let clampedLimit = min(max(limit, 1), 50)
        let envelope = RequestEnvelope(
            id: requestID,
            payload: .init(query: query, limit: clampedLimit, titlesOnly: titlesOnly)
        )
        guard let data = try? JSONEncoder().encode(envelope) else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    static func decodeSearchResponse(
        data: Data,
        expectedRequestID: String,
        hostID: UUID,
        hostKey: String,
        hostName: String,
        environmentID: String,
        projectNamesByID: [String: String] = [:]
    ) -> [T3ServerSearchHit]? {
        guard let envelope = try? JSONDecoder().decode(ExitEnvelope.self, from: data),
              envelope._tag == "Exit",
              envelope.requestId == expectedRequestID
        else {
            return nil
        }
        guard envelope.exit?._tag == "Success",
              let value = envelope.exit?.value
        else {
            return []
        }

        let stubsByThreadID = Dictionary(
            (value.threads ?? []).map { ($0.id, $0) },
            uniquingKeysWith: { first, _ in first }
        )

        var seen = Set<String>()
        var hits: [T3ServerSearchHit] = []
        for match in value.matches ?? [] {
            guard seen.insert(match.threadId).inserted else { continue }
            let stub = stubsByThreadID[match.threadId]
            let projectID = match.projectId ?? stub?.projectId
            let cleanedSnippet = match.snippet?
                .trimmingCharacters(in: .whitespacesAndNewlines)
            hits.append(
                T3ServerSearchHit(
                    hostID: hostID,
                    hostKey: hostKey,
                    hostName: hostName,
                    environmentID: environmentID,
                    threadID: match.threadId,
                    title: stub?.title,
                    projectName: projectID.flatMap { projectNamesByID[$0] },
                    snippet: cleanedSnippet.flatMap { $0.isEmpty ? nil : $0 },
                    messageCreatedAt: match.messageCreatedAt,
                    quality: match.quality ?? 0,
                    hits: match.hits ?? 0
                )
            )
        }
        return hits
    }

    static func parseProjectNames(fromShellSnapshot data: Data) -> [String: String] {
        guard let decoded = try? JSONDecoder().decode(ShellProjectsOnly.self, from: data) else {
            return [:]
        }
        var names: [String: String] = [:]
        for project in decoded.projects ?? [] {
            let title = project.title?.trimmingCharacters(in: .whitespacesAndNewlines)
            if let title, !title.isEmpty {
                names[project.id] = title
            } else if let root = project.workspaceRoot, !root.isEmpty {
                names[project.id] = URL(fileURLWithPath: root).lastPathComponent
            }
        }
        return names
    }
}
