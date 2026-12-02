import Foundation
import GhosthubUI
import GhosthubWorkspace
import Testing
@testable import GhosthubApp

@Suite("T3 Code inventory, navigation security, and per-host endpoints")
struct T3CodeInventoryTests {
    @Test("Extracts pairing token from t3 pair output")
    func parsesPairingToken() {
        let output = """
        Pairing with host-a (http://127.0.0.1:3773).

        Pairing URL: http://127.0.0.1:3773/pair#token=TESTTOKEN123
        Token: TESTTOKEN123
        Expires: 2026-12-01T21:49:14.261Z
        """
        #expect(T3CodePairOutputParser.parseToken(from: output) == "TESTTOKEN123")
        #expect(T3CodePairOutputParser.parseToken(from: "No token here") == nil)
    }

    @Test("Derives distinct deterministic WebKit data store UUIDs per host")
    func perHostDataStoreIdentifiers() {
        let localA = T3CodeHostDataStoreIdentifier.uuid(forHostKey: "local")
        let localB = T3CodeHostDataStoreIdentifier.uuid(forHostKey: "local")
        let remoteA = T3CodeHostDataStoreIdentifier.uuid(forHostKey: "ssh:host-a.example")
        let remoteB = T3CodeHostDataStoreIdentifier.uuid(forHostKey: "ssh:host-b.example")

        #expect(localA == localB)
        #expect(localA != remoteA)
        #expect(remoteA != remoteB)
    }

    @Test("Allows only loopback origins for T3 Code endpoints")
    func loopbackOriginValidation() {
        #expect(T3CodeRuntimeProbe.isLoopbackOrigin(URL(string: "http://127.0.0.1:3773")!))
        #expect(T3CodeRuntimeProbe.isLoopbackOrigin(URL(string: "http://localhost:3773")!))
        #expect(T3CodeRuntimeProbe.isLoopbackOrigin(URL(string: "http://[::1]:3773")!))
        #expect(!T3CodeRuntimeProbe.isLoopbackOrigin(URL(string: "http://192.0.2.10:3773")!))
        #expect(!T3CodeRuntimeProbe.isLoopbackOrigin(URL(string: "https://example.com")!))
        #expect(!T3CodeRuntimeProbe.isLoopbackOrigin(URL(string: "file:///tmp/index.html")!))
    }

    @Test("Parses marked runtime JSON and ignores shell profile noise")
    func parsesMarkedRuntimeProbe() {
        let stdout = """
        welcome banner
        \(T3CodeRuntimeProbe.beginMarker)
        {"version":1,"pid":4242,"host":"127.0.0.1","port":3773,"origin":"http://127.0.0.1:3773","serverVersion":"0.1.13"}
        \(T3CodeRuntimeProbe.endMarker)
        """
        let outcome = T3CodeRuntimeProbe.parseRuntimeState(status: 0, stdout: stdout, stderr: "")
        guard case let .running(state) = outcome else {
            Issue.record("Expected running state, got \(outcome)")
            return
        }
        #expect(state.pid == 4242)
        #expect(state.port == 3773)
        #expect(state.serverVersion == "0.1.13")

        #expect(
            T3CodeRuntimeProbe.parseRuntimeState(status: 10, stdout: "", stderr: "")
                == .unavailable
        )
        #expect(
            T3CodeRuntimeProbe.parseRuntimeState(status: 12, stdout: "", stderr: "")
                == .unavailable
        )

        let nonLoopback = """
        \(T3CodeRuntimeProbe.beginMarker)
        {"version":1,"pid":4242,"host":"192.0.2.10","port":3773,"origin":"http://192.0.2.10:3773"}
        \(T3CodeRuntimeProbe.endMarker)
        """
        #expect(
            T3CodeRuntimeProbe.parseRuntimeState(status: 0, stdout: nonLoopback, stderr: "")
                == .unavailable
        )
    }

    @Test("Sanitizes server versions before constructing remote runtime binary paths")
    func sanitizesVersionStrings() {
        #expect(T3CodeRuntimeProbe.sanitizedVersion("0.1.13") == "0.1.13")
        #expect(T3CodeRuntimeProbe.sanitizedVersion("0.1.14-nightly.1") == "0.1.14-nightly.1")
        #expect(T3CodeRuntimeProbe.sanitizedVersion("../evil") == nil)
        #expect(T3CodeRuntimeProbe.sanitizedVersion("0.1.13; rm -rf /") == nil)
        #expect(T3CodeRuntimeProbe.sanitizedVersion("  ") == nil)
    }

    @Test(
        "Treats terminal run statuses as not running and active run statuses as running",
        arguments: [
            ("preparing", true),
            ("queued", true),
            ("starting", true),
            ("running", true),
            ("waiting", true),
            ("idle", false),
            ("completed", false),
            ("interrupted", false),
            ("failed", false),
            ("cancelled", false),
            ("rolled_back", false),
        ]
    )
    func runStatusClassification(status: String, expectedRunning: Bool) throws {
        let payload = """
        {
          "projects": [],
          "threads": [
            {
              "id": "thread-1",
              "title": "Status check",
              "activityRunStatus": "\(status)",
              "updatedAt": "2026-12-01T12:00:00Z"
            }
          ]
        }
        """
        let parsed = try T3CodeShellParser.parse(
            data: Data(payload.utf8),
            environmentID: "env-1",
            serverOrigin: "http://127.0.0.1:3773"
        )
        #expect(parsed.count == 1)
        #expect(parsed[0].isRunning == expectedRunning)
    }

    @Test(
        "Filters subagents and settled imports, and orders pinned, active, then recent native threads"
    )
    func parsesAndOrdersShellThreads() throws {
        let payload = """
        {
          "projects": [
            {"id": "proj-1", "title": "project-a", "workspaceRoot": "/tmp/project-a"}
          ],
          "threads": [
            {
              "id": "import:claudeAgent:old-settled",
              "projectId": "proj-1",
              "title": "Old imported session",
              "settledAt": "2026-11-20T00:00:00Z",
              "updatedAt": "2026-11-20T00:00:00Z"
            },
            {
              "id": "subagent-1",
              "projectId": "proj-1",
              "title": "Child helper",
              "lineage": {"parentThreadId": "active-1"},
              "updatedAt": "2026-12-01T12:00:00Z"
            },
            {
              "id": "archived-1",
              "projectId": "proj-1",
              "title": "Archived thread",
              "archivedAt": "2026-12-01T12:00:00Z",
              "updatedAt": "2026-12-01T12:00:00Z"
            },
            {
              "id": "settled-native-1",
              "projectId": "proj-1",
              "title": "Finished PR thread",
              "activityRunStatus": "completed",
              "settledAt": "2026-12-01T10:00:00Z",
              "updatedAt": "2026-12-01T10:00:00Z",
              "pullRequests": [{"number": 42}]
            },
            {
              "id": "active-1",
              "projectId": "proj-1",
              "title": "Running investigation",
              "activeRunId": "run-1",
              "activityRunStatus": "running",
              "updatedAt": "2026-12-01T11:00:00Z"
            },
            {
              "id": "pinned-1",
              "projectId": "proj-1",
              "title": "Pinned thread",
              "pinnedAt": "2026-12-01T09:00:00Z",
              "pinOrderKey": "a",
              "pendingRuntimeRequest": {"id": "req-1"},
              "updatedAt": "2026-12-01T09:30:00Z"
            }
          ]
        }
        """

        let parsed = try T3CodeShellParser.parse(
            data: Data(payload.utf8),
            environmentID: "env-1",
            serverOrigin: "http://127.0.0.1:3773"
        )

        #expect(parsed.map(\.threadID) == ["pinned-1", "active-1", "settled-native-1"])
        #expect(parsed[0].needsApproval)
        #expect(parsed[0].isPinned)
        #expect(parsed[0].detail == "project-a · needs input")
        #expect(parsed[1].isRunning)
        #expect(parsed[1].detail == "project-a · running")
        #expect(!parsed[2].isRunning)
        #expect(parsed[2].pullRequestCount == 1)
        #expect(parsed[2].isSettled)
        #expect(parsed[2].detail == "project-a · 1 PR · settled")
        #expect(parsed[0].threadURL?.absoluteString == "http://127.0.0.1:3773/env-1/pinned-1")
    }

    @Test("Blocks unsafe schemes and non-click external redirects in navigation policy")
    func navigationPolicySecurity() {
        let origin = URL(string: "http://127.0.0.1:41234")!

        // Same-origin thread route is allowed; same-origin /pair triggers repair.
        #expect(
            T3ThreadNavigationPolicy.navigationDecision(
                targetURL: URL(string: "http://127.0.0.1:41234/env-1/thread-1"),
                serverOrigin: origin,
                isMainFrame: true,
                isLinkActivated: false
            ) == .allow
        )
        #expect(
            T3ThreadNavigationPolicy.navigationDecision(
                targetURL: URL(string: "http://127.0.0.1:41234/pair"),
                serverOrigin: origin,
                isMainFrame: true,
                isLinkActivated: false
            ) == .triggerRepair
        )

        // Cross-origin http(s) opens externally ONLY on user link click in main frame.
        let externalHTTPS = URL(string: "https://example.com/pull/42")!
        #expect(
            T3ThreadNavigationPolicy.navigationDecision(
                targetURL: externalHTTPS,
                serverOrigin: origin,
                isMainFrame: true,
                isLinkActivated: true
            ) == .openExternal(externalHTTPS)
        )
        #expect(
            T3ThreadNavigationPolicy.navigationDecision(
                targetURL: externalHTTPS,
                serverOrigin: origin,
                isMainFrame: true,
                isLinkActivated: false
            ) == .cancel
        )

        // Embedded iframes stay inline and never open external browser tabs.
        #expect(
            T3ThreadNavigationPolicy.navigationDecision(
                targetURL: externalHTTPS,
                serverOrigin: origin,
                isMainFrame: false,
                isLinkActivated: false
            ) == .allow
        )
        #expect(
            T3ThreadNavigationPolicy.navigationDecision(
                targetURL: URL(string: "about:blank"),
                serverOrigin: origin,
                isMainFrame: false,
                isLinkActivated: false
            ) == .allow
        )

        // Non-web schemes are blocked everywhere (main frame, subframe, and popups).
        for unsafe in ["ssh://host.example", "file:///etc/passwd", "vscode://file/tmp/a"] {
            let url = URL(string: unsafe)!
            #expect(
                T3ThreadNavigationPolicy.navigationDecision(
                    targetURL: url,
                    serverOrigin: origin,
                    isMainFrame: true,
                    isLinkActivated: true
                ) == .cancel
            )
            #expect(
                T3ThreadNavigationPolicy.navigationDecision(
                    targetURL: url,
                    serverOrigin: origin,
                    isMainFrame: false,
                    isLinkActivated: true
                ) == .cancel
            )
            #expect(
                T3ThreadNavigationPolicy.popupDecision(
                    targetURL: url,
                    isLinkActivated: true
                ) == .cancel
            )
        }

        // Popups require both link activation and http(s).
        #expect(
            T3ThreadNavigationPolicy.popupDecision(
                targetURL: externalHTTPS,
                isLinkActivated: true
            ) == .openExternal(externalHTTPS)
        )
        #expect(
            T3ThreadNavigationPolicy.popupDecision(
                targetURL: externalHTTPS,
                isLinkActivated: false
            ) == .cancel
        )
    }

    @Test(
        "Re-appearing mid-load does not restart in-flight preparation and reload uses fresh origin"
    )
    @MainActor
    func webViewModelLoadLifecycleAndDynamicOrigin() async throws {
        let counter = LoadCallCounter()
        let hostID = UUID()
        let selection = WorkspaceT3ThreadSelection(
            hostID: hostID,
            environmentID: "env-1",
            threadID: "thread-1"
        )
        let model = T3ThreadWebViewModel(
            selection: selection,
            hostKey: "ssh:host-a.example",
            title: "Test thread",
            prepareEndpoint: { _ in
                let call = counter.next()
                try await Task.sleep(for: .milliseconds(80))
                let port = 51000 + call
                return T3PreparedWebViewEndpoint(
                    origin: URL(string: "http://127.0.0.1:\(port)")!,
                    dataStoreIdentifier: T3CodeHostDataStoreIdentifier.uuid(
                        forHostKey: "ssh:host-a.example"
                    ),
                    environmentID: "env-1"
                )
            }
        )

        model.ensureLoaded()
        model.ensureLoaded()
        model.ensureLoaded()
        try await Task.sleep(for: .milliseconds(160))
        #expect(counter.count == 1)

        // Explicit reload resolves a new dynamic port rather than reusing the old one.
        model.reload(forceRepair: false)
        try await Task.sleep(for: .milliseconds(160))
        #expect(counter.count == 2)

        model.shutdown()
    }

    @Test("Percent-encodes colon-delimited imported thread IDs in thread URL")
    func encodesSpecialThreadIDCharacters() {
        let thread = T3ThreadSummary(
            environmentID: "env-1",
            threadID: "import:claudeAgent:abc-123",
            title: "Imported",
            serverOrigin: "http://127.0.0.1:3773"
        )
        #expect(
            thread.threadURL?.absoluteString
                == "http://127.0.0.1:3773/env-1/import%3AclaudeAgent%3Aabc-123"
        )
    }

    @Test("Persists per-host session cookies with 0600 permissions and isolates hosts")
    func sessionCookieStorePersistenceAndIsolation() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent(
                "ghosthub-t3-cookie-unit-\(UUID().uuidString)",
                isDirectory: true
            )
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let store = T3CodeSessionCookieStore(
            fileURL: tempDir.appendingPathComponent("t3-sessions.json")
        )

        let future = Date().addingTimeInterval(3600)
        let cookieA = try #require(HTTPCookie(properties: [
            .name: "t3_session_3773_same",
            .value: "token-host-a",
            .domain: "127.0.0.1",
            .path: "/",
            .expires: future,
        ]))
        let cookieB = try #require(HTTPCookie(properties: [
            .name: "t3_session_3773_same",
            .value: "token-host-b",
            .domain: "127.0.0.1",
            .path: "/",
            .expires: future,
        ]))

        store.saveCookie(cookieA, forHostKey: "ssh:host-a.example")
        store.saveCookie(cookieB, forHostKey: "ssh:host-b.example")

        let attrs = try FileManager.default.attributesOfItem(
            atPath: tempDir.appendingPathComponent("t3-sessions.json").path
        )
        #expect((attrs[.posixPermissions] as? NSNumber)?.intValue == 0o600)

        // Loading against a new ephemeral tunnel port preserves each host's own cookie.
        let loadedA = store.loadCookie(
            forHostKey: "ssh:host-a.example",
            originURL: URL(string: "http://127.0.0.1:54111")!
        )
        let loadedB = store.loadCookie(
            forHostKey: "ssh:host-b.example",
            originURL: URL(string: "http://127.0.0.1:54222")!
        )
        #expect(loadedA?.value == "token-host-a")
        #expect(loadedB?.value == "token-host-b")

        // Expired cookies are ignored.
        let expired = try #require(HTTPCookie(properties: [
            .name: "t3_session_3773_same",
            .value: "stale",
            .domain: "127.0.0.1",
            .path: "/",
            .expires: Date().addingTimeInterval(-60),
        ]))
        store.saveCookie(expired, forHostKey: "ssh:host-a.example")
        #expect(
            store.loadCookie(
                forHostKey: "ssh:host-a.example",
                originURL: URL(string: "http://127.0.0.1:54111")!
            ) == nil
        )
    }

    @Test("Sidebar, titlebar, and restoration handle T3 Code threads")
    func sidebarTitlebarAndRestorationIntegration() {
        let hostID = UUID()
        let thread = T3ThreadSummary(
            environmentID: "env-1",
            threadID: "thread-1",
            title: "Fix sidebar layout",
            projectName: "project-a",
            serverOrigin: "http://127.0.0.1:3773",
            isPinned: true,
            pullRequestCount: 1
        )
        let host = HostSummary(
            id: hostID,
            configKey: "local",
            name: "Local Mac",
            kind: .selfHost,
            platform: .macOS,
            t3Threads: [thread]
        )
        let snapshot = WorkspaceSnapshot(hosts: [host], projects: [], worktrees: [])
        let selection = WorkspaceT3ThreadSelection(
            hostID: hostID,
            environmentID: "env-1",
            threadID: "thread-1"
        )

        let sections = WorkspaceSidebarModel.sections(in: snapshot)
        #expect(sections.count == 1)
        let t3Rows = sections[0].sessionRows(for: .t3Thread)
        #expect(t3Rows.count == 1)
        #expect(t3Rows[0].title == "Fix sidebar layout")
        #expect(t3Rows[0].sessionBackend == .t3Thread)
        #expect(t3Rows[0].sessionDetail == "project-a · 1 PR · pinned")

        let titlebar = SessionTitlebarPresentation.resolve(
            activeTmuxSession: nil,
            activeHerdrSession: nil,
            activeZellijSession: nil,
            activeBackendTerminal: nil,
            activeT3Thread: selection,
            in: snapshot
        )
        #expect(titlebar?.title == "Fix sidebar layout · Local Mac")
        #expect(titlebar?.icon == .t3Thread)

        let captured = WorkspaceWindowState.capture(
            windowID: UUID(),
            selection: WorkspaceSelection(selectedHostID: hostID),
            activeTmux: nil,
            activeT3Thread: selection,
            snapshot: snapshot
        )
        #expect(captured.t3Thread?.threadID == "thread-1")

        let pending = WorkspaceWindowRestorationResolver.resolve(
            captured,
            in: snapshot,
            t3ThreadFreshHostIDs: []
        )
        if case .pending = pending {} else {
            Issue.record("Expected pending restoration before fresh T3 discovery")
        }

        let ready = WorkspaceWindowRestorationResolver.resolve(
            captured,
            in: snapshot,
            t3ThreadFreshHostIDs: [hostID]
        )
        #expect(
            ready == .ready(
                selection: WorkspaceSelection(selectedHostID: hostID),
                presentation: .t3Thread(selection)
            )
        )
    }
}

private final class LoadCallCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var value = 0

    func next() -> Int {
        lock.withLock {
            value += 1
            return value
        }
    }

    var count: Int {
        lock.withLock { value }
    }
}
