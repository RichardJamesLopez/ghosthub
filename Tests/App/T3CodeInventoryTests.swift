import AppKit
import Foundation
import GhosthubSettings
import GhosthubTerminalSupport
import GhosthubTransport
import GhosthubUI
import GhosthubWorkspace
import Testing
import WebKit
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

        // Scoped identifiers stay identical across forwarding port changes on the same
        // route + environment, and diverge whenever either route or environment changes.
        let scopedA1 = T3CodeHostDataStoreIdentifier.uuid(
            forHostKey: "ssh:alias",
            routeIdentity: "route-A",
            environmentID: "env-A"
        )
        let scopedA2 = T3CodeHostDataStoreIdentifier.uuid(
            forHostKey: "ssh:alias",
            routeIdentity: "route-A",
            environmentID: "env-A"
        )
        let scopedDifferentRoute = T3CodeHostDataStoreIdentifier.uuid(
            forHostKey: "ssh:alias",
            routeIdentity: "route-B",
            environmentID: "env-A"
        )
        let scopedDifferentEnv = T3CodeHostDataStoreIdentifier.uuid(
            forHostKey: "ssh:alias",
            routeIdentity: "route-A",
            environmentID: "env-B"
        )
        #expect(scopedA1 == scopedA2)
        #expect(scopedA1 != scopedDifferentRoute)
        #expect(scopedA1 != scopedDifferentEnv)
        #expect(scopedDifferentRoute != scopedDifferentEnv)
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
        "Parses full thread catalog excluding subagents and archived threads, tagging settled and imported"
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
              "id": "settled-pinned-1",
              "projectId": "proj-1",
              "title": "Pinned but settled thread",
              "pinnedAt": "2026-12-01T08:00:00Z",
              "settledAt": "2026-12-01T10:30:00Z",
              "updatedAt": "2026-12-01T10:30:00Z"
            },
            {
              "id": "active-idle-1",
              "projectId": "proj-1",
              "title": "Open PR thread",
              "activityRunStatus": "completed",
              "activeOrderKey": "b",
              "updatedAt": "2026-12-01T10:00:00Z",
              "pullRequests": [{"number": 42}]
            },
            {
              "id": "active-1",
              "projectId": "proj-1",
              "title": "Running investigation",
              "activeRunId": "run-1",
              "activityRunStatus": "running",
              "activeOrderKey": "a",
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

        #expect(parsed.map(\.threadID) == [
            "pinned-1",
            "active-1",
            "active-idle-1",
            "settled-pinned-1",
            "settled-native-1",
            "import:claudeAgent:old-settled",
        ])
        #expect(parsed[0].needsApproval)
        #expect(parsed[0].isPinned)
        #expect(!parsed[0].isImported)
        #expect(parsed[0].detail == "project-a · needs input")
        #expect(parsed[1].isRunning)
        #expect(parsed[1].detail == "project-a · running")
        #expect(!parsed[2].isRunning)
        #expect(parsed[2].pullRequestCount == 1)
        #expect(!parsed[2].isSettled)
        #expect(parsed[2].detail == "project-a · 1 PR")
        #expect(parsed[4].isSettled)
        #expect(!parsed[4].isImported)
        #expect(parsed[5].isSettled)
        #expect(parsed[5].isImported)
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
                T3ThreadNavigationPolicy.popupDecision(targetURL: url) == .cancel
            )
        }

        // Subframes on a DIFFERENT loopback port must be blocked so another local
        // listener cannot receive the host's T3 session cookie, while same-origin
        // loopback and non-loopback https subframes remain allowed.
        let otherLoopback = URL(string: "http://127.0.0.1:9999/frame")!
        #expect(
            T3ThreadNavigationPolicy.navigationDecision(
                targetURL: otherLoopback,
                serverOrigin: origin,
                isMainFrame: false,
                isLinkActivated: false
            ) == .cancel
        )
        #expect(
            T3ThreadNavigationPolicy.navigationDecision(
                targetURL: URL(string: "http://127.0.0.1:41234/preview")!,
                serverOrigin: origin,
                isMainFrame: false,
                isLinkActivated: false
            ) == .allow
        )
        #expect(
            T3ThreadNavigationPolicy.navigationDecision(
                targetURL: externalHTTPS,
                serverOrigin: origin,
                isMainFrame: false,
                isLinkActivated: false
            ) == .allow
        )

        // User-gesture popups (such as T3's window.open PR links) allow http(s)
        // and block non-web schemes.
        #expect(
            T3ThreadNavigationPolicy.popupDecision(targetURL: externalHTTPS)
                == .openExternal(externalHTTPS)
        )
        #expect(
            T3ThreadNavigationPolicy.isPairingURL(
                URL(string: "http://127.0.0.1:41234/pair"),
                serverOrigin: origin
            )
        )
        #expect(
            !T3ThreadNavigationPolicy.isPairingURL(
                URL(string: "https://example.com/pair"),
                serverOrigin: origin
            )
        )
    }

    @Test("Builds OpenSSH control forward and cancel commands from kwt lease arguments")
    func sshTunnelControlCommands() {
        let leaseArgs = [
            "-S", "/tmp/kwt-master.sock",
            "-o", "ControlMaster=no",
            "-o", "BatchMode=yes",
        ]
        let socket = T3CodeSSHTunnelCommand.controlSocket(in: leaseArgs)
        #expect(socket == "/tmp/kwt-master.sock")
        #expect(T3CodeSSHTunnelCommand.controlSocket(in: ["-o", "BatchMode=yes"]) == nil)

        let host = SSHHostInfo(user: "user-a", hostname: "host-a.example", port: 2222)
        let forward = T3CodeSSHTunnelCommand.forwardArguments(
            controlSocket: "/tmp/kwt-master.sock",
            host: host,
            localPort: 54321,
            remotePort: 3773
        )
        #expect(
            forward == [
                "-F", "/dev/null",
                "-S", "/tmp/kwt-master.sock",
                "-O", "forward",
                "-p", "2222",
                "-L", "127.0.0.1:54321:127.0.0.1:3773",
                "--", "user-a@host-a.example",
            ]
        )

        let cancel = T3CodeSSHTunnelCommand.cancelArguments(
            controlSocket: "/tmp/kwt-master.sock",
            host: host,
            localPort: 54321,
            remotePort: 3773
        )
        #expect(
            cancel == [
                "-F", "/dev/null",
                "-S", "/tmp/kwt-master.sock",
                "-O", "cancel",
                "-p", "2222",
                "-L", "127.0.0.1:54321:127.0.0.1:3773",
                "--", "user-a@host-a.example",
            ]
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
            websiteDataStoreProvider: { _ in .nonPersistent() },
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
        #expect(model.webView?.configuration.preferences
            .javaScriptCanOpenWindowsAutomatically == false)

        // Explicit reload resolves a new dynamic port rather than reusing the old one.
        model.reload(forceRepair: false)
        try await Task.sleep(for: .milliseconds(160))
        #expect(counter.count == 2)

        model.shutdown()
    }

    @Test("Detects client-side SPA history.replaceState(/pair) and triggers automatic repair")
    @MainActor
    func detectsClientSideSpaPairRedirect() async throws {
        // Serve a tiny local loopback page that mimics TanStack Router's
        // client-side `history.replaceState(null, "", "/pair")` on first load.
        let server = try LocalSPATestServer()
        defer { server.stop() }

        let repairFlags = RepairFlagRecorder()
        let selection = WorkspaceT3ThreadSelection(
            hostID: UUID(),
            environmentID: "env-1",
            threadID: "thread-1"
        )
        let model = T3ThreadWebViewModel(
            selection: selection,
            hostKey: "spa-test-\(UUID().uuidString)",
            title: "SPA test",
            websiteDataStoreProvider: { _ in .nonPersistent() },
            prepareEndpoint: { forceRepair in
                repairFlags.record(forceRepair)
                return T3PreparedWebViewEndpoint(
                    origin: server.origin,
                    dataStoreIdentifier: T3CodeHostDataStoreIdentifier.uuid(
                        forHostKey: "spa-test"
                    ),
                    environmentID: "env-1"
                )
            }
        )
        defer { model.shutdown() }

        model.ensureLoaded()

        let deadline = Date().addingTimeInterval(8)
        while Date() < deadline {
            if repairFlags.snapshot.count >= 2, model.loadState == .ready {
                break
            }
            try await Task.sleep(for: .milliseconds(50))
        }

        #expect(repairFlags.snapshot == [false, true])
        #expect(model.loadState == .ready)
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

    @Test("Persists per-host session cookies with 0600 permissions and isolates concurrent hosts")
    func sessionCookieStorePersistenceAndIsolation() async throws {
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
        // Save 4 hosts concurrently to verify actor serialization preserves every entry.
        try await withThrowingTaskGroup(of: Void.self) { group in
            for idx in 1 ... 4 {
                let cookie = try #require(HTTPCookie(properties: [
                    .name: "t3_session_3773_same",
                    .value: "token-host-\(idx)",
                    .domain: "127.0.0.1",
                    .path: "/",
                    .expires: future,
                ]))
                group.addTask {
                    await store.saveCookie(
                        cookie,
                        forHostKey: "ssh:host-\(idx).example",
                        routeIdentity: "route-\(idx)",
                        environmentID: "env-\(idx)"
                    )
                }
            }
            try await group.waitForAll()
        }

        let attrs = try FileManager.default.attributesOfItem(
            atPath: tempDir.appendingPathComponent("t3-sessions.json").path
        )
        #expect((attrs[.posixPermissions] as? NSNumber)?.intValue == 0o600)

        // Loading against new ephemeral tunnel ports preserves every host's cookie
        // when verified route and environment ownership match.
        for idx in 1 ... 4 {
            let loaded = await store.loadCookie(
                forHostKey: "ssh:host-\(idx).example",
                originURL: URL(string: "http://127.0.0.1:\(54000 + idx)")!,
                expectedRouteIdentity: "route-\(idx)",
                expectedEnvironmentID: "env-\(idx)"
            )
            #expect(loaded?.value == "token-host-\(idx)")
            // Mismatched route or environment ownership is rejected.
            #expect(
                await store.loadCookie(
                    forHostKey: "ssh:host-\(idx).example",
                    originURL: URL(string: "http://127.0.0.1:\(54000 + idx)")!,
                    expectedRouteIdentity: "route-other",
                    expectedEnvironmentID: "env-\(idx)"
                ) == nil
            )
            #expect(
                await store.loadCookie(
                    forHostKey: "ssh:host-\(idx).example",
                    originURL: URL(string: "http://127.0.0.1:\(54000 + idx)")!,
                    expectedRouteIdentity: "route-\(idx)",
                    expectedEnvironmentID: "env-other"
                ) == nil
            )
        }

        // Expired cookies are ignored.
        let expired = try #require(HTTPCookie(properties: [
            .name: "t3_session_3773_same",
            .value: "stale",
            .domain: "127.0.0.1",
            .path: "/",
            .expires: Date().addingTimeInterval(-60),
        ]))
        await store.saveCookie(
            expired,
            forHostKey: "ssh:host-1.example",
            routeIdentity: "route-1",
            environmentID: "env-1"
        )
        #expect(
            await store.loadCookie(
                forHostKey: "ssh:host-1.example",
                originURL: URL(string: "http://127.0.0.1:54111")!,
                expectedRouteIdentity: "route-1",
                expectedEnvironmentID: "env-1"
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

    @Test("Persists watched T3 threads with 0600 permissions and preserves offline rows")
    func watchlistStorePersistenceAndOfflineProjection() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("t3-watchlist-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let fileURL = dir.appendingPathComponent("t3-watchlist.json")
        let store = T3CodeWatchlistStore(fileURL: fileURL)

        let entry = WatchedT3Thread(
            hostKey: "remote-box",
            environmentID: "env-remote",
            threadID: "thread-99",
            title: "Build pipeline investigation",
            projectName: "acme-app",
            branch: "fix/ci"
        )
        store.watch(entry)
        store.flush()

        let attrs = try FileManager.default.attributesOfItem(atPath: fileURL.path)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue
        #expect(perms == 0o600)

        let reloaded = T3CodeWatchlistStore(fileURL: fileURL)
        #expect(reloaded.allWatched().count == 1)
        #expect(reloaded.allWatched()[0].threadID == "thread-99")

        let offlineRow = reloaded.allWatched()[0].sidebarSummary(
            liveMatch: nil,
            hostIsOnline: false
        )
        #expect(offlineRow.isOffline)
        #expect(offlineRow.detail == "acme-app · offline")

        let liveSettled = T3ThreadSummary(
            environmentID: "env-remote",
            threadID: "thread-99",
            title: "Build pipeline fixed",
            projectName: "acme-app",
            serverOrigin: "http://127.0.0.1:50123",
            isSettled: true,
            pullRequestCount: 1
        )
        reloaded.refreshMetadata(forHostKey: "remote-box", from: [liveSettled])
        #expect(reloaded.allWatched()[0].title == "Build pipeline fixed")
        let onlineRow = reloaded.allWatched()[0].sidebarSummary(
            liveMatch: liveSettled,
            hostIsOnline: true
        )
        #expect(!onlineRow.isOffline)
        #expect(onlineRow.isSettled)
        #expect(onlineRow.detail == "acme-app · 1 PR · settled")

        reloaded.remove(
            hostKey: "remote-box",
            environmentID: "env-remote",
            threadID: "thread-99"
        )
        reloaded.flush()
        #expect(T3CodeWatchlistStore(fileURL: fileURL).allWatched().isEmpty)
    }

    @Test(
        "Finder merges cross-host threads, hides bulk imports by default, and merges server search hits"
    )
    func finderRankingAndServerSearchMerge() {
        let localHostID = UUID()
        let remoteHostID = UUID()

        let localCatalog = T3ThreadFinderModel.HostCatalog(
            hostID: localHostID,
            hostKey: "local",
            hostName: "laptop",
            threads: [
                T3ThreadSummary(
                    environmentID: "env-local",
                    threadID: "t-settled-native",
                    title: "Fix release script",
                    projectName: "app",
                    serverOrigin: "http://127.0.0.1:3773",
                    isSettled: true,
                    updatedAt: "2026-12-01T12:00:00Z",
                    isImported: false
                ),
                T3ThreadSummary(
                    environmentID: "env-local",
                    threadID: "import:claude:noise",
                    title: "Imported history session",
                    projectName: "app",
                    serverOrigin: "http://127.0.0.1:3773",
                    isSettled: true,
                    updatedAt: "2026-12-01T13:00:00Z",
                    isImported: true
                ),
            ],
            isOnline: true
        )
        let remoteCatalog = T3ThreadFinderModel.HostCatalog(
            hostID: remoteHostID,
            hostKey: "remote-a",
            hostName: "build-box",
            threads: [
                T3ThreadSummary(
                    environmentID: "env-remote",
                    threadID: "t-approval",
                    title: "Deploy staging",
                    projectName: "infra",
                    serverOrigin: "http://127.0.0.1:41000",
                    needsApproval: true,
                    updatedAt: "2026-12-01T11:00:00Z"
                ),
                T3ThreadSummary(
                    environmentID: "env-remote",
                    threadID: "t-working",
                    title: "Refactor parser",
                    projectName: "core",
                    serverOrigin: "http://127.0.0.1:41000",
                    isRunning: true,
                    updatedAt: "2026-12-01T11:30:00Z"
                ),
            ],
            isOnline: true
        )

        let watched = [
            WatchedT3Thread(
                hostKey: "remote-a",
                environmentID: "env-remote",
                threadID: "t-working",
                title: "Refactor parser"
            ),
        ]

        let defaultItems = T3ThreadFinderModel.items(
            catalogs: [localCatalog, remoteCatalog],
            watched: watched,
            query: ""
        )
        #expect(defaultItems.map(\.thread.threadID) == [
            "t-approval",
            "t-working",
            "t-settled-native",
        ])
        #expect(defaultItems[0].section == .active)
        #expect(defaultItems[1].isWatched)
        #expect(defaultItems[2].section == .recent)

        #expect(T3ThreadFinderModel.unwatchedAttentionCount(
            catalogs: [localCatalog, remoteCatalog],
            watched: watched
        ) == 1)

        let importMatches = T3ThreadFinderModel.items(
            catalogs: [localCatalog, remoteCatalog],
            watched: watched,
            query: "imported history"
        )
        #expect(importMatches.map(\.thread.threadID) == ["import:claude:noise"])

        let serverHits = [
            T3ServerSearchHit(
                hostID: localHostID,
                hostKey: "local",
                hostName: "laptop",
                environmentID: "env-local",
                threadID: "t-settled-native",
                snippet: "...updated release checklist...",
                quality: 0.9,
                hits: 2
            ),
            T3ServerSearchHit(
                hostID: remoteHostID,
                hostKey: "remote-a",
                hostName: "build-box",
                environmentID: "env-remote",
                threadID: "t-older-body-hit",
                title: "Older migration thread",
                projectName: "core",
                snippet: "...release checklist ran cleanly...",
                quality: 0.8,
                hits: 1
            ),
        ]
        let merged = T3ThreadFinderModel.items(
            catalogs: [localCatalog, remoteCatalog],
            watched: watched,
            query: "release",
            serverHits: serverHits
        )
        #expect(merged.map(\.thread.threadID) == ["t-settled-native", "t-older-body-hit"])
        #expect(merged[0].matchSnippet == "...updated release checklist...")
        #expect(merged[1].matchSnippet == "...release checklist ran cleanly...")
    }

    @Test("Encodes and decodes T3 orchestration.searchThreads WebSocket RPC frames")
    func encodesAndDecodesSearchRPC() throws {
        let wsURL = try #require(
            T3CodeSearchRPC.webSocketURL(forOrigin: URL(string: "http://127.0.0.1:41234")!)
        )
        #expect(wsURL.absoluteString == "ws://127.0.0.1:41234/ws?orchestrationProtocol=2")

        let encoded = try #require(
            T3CodeSearchRPC.encodeSearchRequest(requestID: "req-42", query: "usage", limit: 10)
        )
        #expect(encoded.contains("\"orchestration.searchThreads\""))
        #expect(encoded.contains("\"req-42\""))

        let hostID = UUID()
        let responseJSON = """
        {
          "_tag": "Exit",
          "requestId": "req-42",
          "exit": {
            "_tag": "Success",
            "value": {
              "matches": [
                {
                  "threadId": "thread-1",
                  "projectId": "proj-1",
                  "snippet": "...usage pane is slow...",
                  "messageCreatedAt": "2026-12-01T10:00:00Z",
                  "quality": 1.0,
                  "hits": 3
                }
              ],
              "threads": [
                {"id": "thread-1", "projectId": "proj-1", "title": "Usage pane investigation"}
              ]
            }
          }
        }
        """

        #expect(T3CodeSearchRPC.decodeSearchResponse(
            data: Data(responseJSON.utf8),
            expectedRequestID: "other-req",
            hostID: hostID,
            hostKey: "local",
            hostName: "laptop",
            environmentID: "env-1"
        ) == nil)

        let hits = try #require(T3CodeSearchRPC.decodeSearchResponse(
            data: Data(responseJSON.utf8),
            expectedRequestID: "req-42",
            hostID: hostID,
            hostKey: "local",
            hostName: "laptop",
            environmentID: "env-1",
            projectNamesByID: ["proj-1": "project-a"]
        ))
        #expect(hits.count == 1)
        #expect(hits[0].threadID == "thread-1")
        #expect(hits[0].title == "Usage pane investigation")
        #expect(hits[0].projectName == "project-a")
        #expect(hits[0].snippet == "...usage pane is slow...")
    }

    @Test("Automatically reloads open webview when host tunnel origin changes")
    @MainActor
    func webViewReconcilesChangedTunnelOrigin() async throws {
        let serverA = try LocalSPATestServer(mode: .normalSPA)
        defer { serverA.stop() }
        let serverB = try LocalSPATestServer(mode: .normalSPA)
        defer { serverB.stop() }

        let hostID = UUID()
        let selection = WorkspaceT3ThreadSelection(
            hostID: hostID,
            environmentID: "env-1",
            threadID: "thread-1"
        )
        let callCounter = LoadCallCounter()
        let model = T3ThreadWebViewModel(
            selection: selection,
            hostKey: "remote-reconnect",
            title: "Reconnect Thread",
            websiteDataStoreProvider: { _ in .nonPersistent() }
        ) { _ in
            let attempt = callCounter.next()
            let origin = attempt == 1 ? serverA.origin : serverB.origin
            return T3PreparedWebViewEndpoint(
                origin: origin,
                dataStoreIdentifier: T3CodeHostDataStoreIdentifier
                    .uuid(forHostKey: "remote-reconnect"),
                environmentID: "env-1"
            )
        }
        defer { model.shutdown() }

        model.ensureLoaded()
        let readyA = Date().addingTimeInterval(10.0)
        while Date() < readyA, model.loadState != .ready {
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(model.loadState == .ready)
        #expect(callCounter.count == 1)
        #expect(model.loadedOrigin == serverA.origin)
        #expect(
            model.webView?.url
                == T3ThreadSummary.threadURL(
                    origin: serverA.origin,
                    environmentID: "env-1",
                    threadID: "thread-1"
                )
        )
        #expect(serverA.totalRequests >= 1)

        model.reconcileServerOrigin(serverA.origin)
        try await Task.sleep(for: .milliseconds(50))
        #expect(callCounter.count == 1)

        model.reconcileServerOrigin(serverB.origin)
        let readyB = Date().addingTimeInterval(10.0)
        while Date() < readyB, model.loadedOrigin != serverB.origin || model.loadState != .ready {
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(model.loadState == .ready)
        #expect(callCounter.count == 2)
        #expect(model.loadedOrigin == serverB.origin)
        #expect(
            model.webView?.url
                == T3ThreadSummary.threadURL(
                    origin: serverB.origin,
                    environmentID: "env-1",
                    threadID: "thread-1"
                )
        )
        #expect(serverB.totalRequests >= 1)
    }

    @Test(
        "Navigates between threads on the same host via history.pushState without reloading the SPA"
    )
    @MainActor
    func navigatesSameHostThreadsWithoutSPAReload() async throws {
        let server = try LocalSPATestServer(redirectFirstRequestToPair: false)
        defer { server.stop() }

        let hostID = UUID()
        let threadA = WorkspaceT3ThreadSelection(
            hostID: hostID,
            environmentID: "env-1",
            threadID: "thread-a"
        )
        let threadB = WorkspaceT3ThreadSelection(
            hostID: hostID,
            environmentID: "env-1",
            threadID: "thread-b"
        )

        let prepareCounter = LoadCallCounter()
        let model = T3ThreadWebViewModel(
            selection: threadA,
            hostKey: "spa-nav-\(UUID().uuidString)",
            title: "Thread A",
            websiteDataStoreProvider: { _ in .nonPersistent() }
        ) { _ in
            _ = prepareCounter.next()
            return T3PreparedWebViewEndpoint(
                origin: server.origin,
                dataStoreIdentifier: T3CodeHostDataStoreIdentifier.uuid(forHostKey: "spa-nav-test"),
                environmentID: "env-1"
            )
        }
        defer { model.shutdown() }

        model.ensureLoaded()
        let readyDeadline = Date().addingTimeInterval(4.0)
        while Date() < readyDeadline, model.loadState != .ready {
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(model.loadState == .ready)
        #expect(prepareCounter.count == 1)
        #expect(server.totalRequests == 1)

        // Switching to thread B on the same host pushes the route client-side
        // without calling prepareEndpoint or requesting a new HTML document.
        model.navigate(to: threadB, title: "Thread B")
        let navDeadline = Date().addingTimeInterval(2.0)
        while Date() < navDeadline, model.webView?.url?.path != "/env-1/thread-b" {
            try await Task.sleep(for: .milliseconds(20))
        }
        #expect(model.selection == threadB)
        #expect(model.title == "Thread B")
        #expect(model.webView?.url?.path == "/env-1/thread-b")
        let renderedPath = try await model.webView?.evaluateJavaScript(
            "document.querySelector('main')?.textContent"
        ) as? String
        #expect(renderedPath == "/env-1/thread-b")
        #expect(prepareCounter.count == 1)
        #expect(server.totalRequests == 1)
    }

    @Test(
        "Seeds T3 appearance at document start and live-updates open webviews without SPA reload"
    )
    @MainActor
    func injectsAndLiveUpdatesT3AppearanceWithoutSPAReload() async throws {
        let server = try LocalSPATestServer(redirectFirstRequestToPair: false)
        defer { server.stop() }

        let initialPayload = T3ResolvedAppearancePayload(
            appearanceMode: "dark",
            clientSettingsPatchJSON: #"{"chatWidth":"full","fontSizeInterface":15}"#
        )
        let selection = WorkspaceT3ThreadSelection(
            hostID: UUID(),
            environmentID: "env-1",
            threadID: "thread-appearance"
        )
        let model = T3ThreadWebViewModel(
            selection: selection,
            hostKey: "appearance-test-\(UUID().uuidString)",
            title: "Appearance Thread",
            appearancePayloadProvider: { initialPayload },
            websiteDataStoreProvider: { _ in .nonPersistent() }
        ) { _ in
            T3PreparedWebViewEndpoint(
                origin: server.origin,
                dataStoreIdentifier: T3CodeHostDataStoreIdentifier
                    .uuid(forHostKey: "appearance-test"),
                environmentID: "env-1"
            )
        }
        defer { model.shutdown() }

        model.ensureLoaded()
        let readyDeadline = Date().addingTimeInterval(4.0)
        while Date() < readyDeadline, model.loadState != .ready {
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(model.loadState == .ready)
        let webView = try #require(model.webView)

        let initialState = try await webView.evaluateJavaScript(
            """
            (() => {
              const boot = window.__bootAppearance || {};
              const s = JSON.parse(localStorage.getItem("t3code:client-settings:v1") || "{}");
              window.__ghosthubStorageKeys = [];
              window.addEventListener("storage", (e) => {
                window.__ghosthubStorageKeys.push(e.key);
              });
              // Preserve an unrelated key inside client-settings to prove merge semantics.
              localStorage.setItem("t3code:client-settings:v1", JSON.stringify({ ...s, customKeep: "yes" }));
              return {
                bootChatWidth: boot.chatWidth,
                bootFontSizeInterface: boot.fontSizeInterface,
                bootMode: boot.mode,
                bootFollowSystem: boot.followSystem,
                chatWidth: s.chatWidth,
                fontSizeInterface: s.fontSizeInterface,
                mode: localStorage.getItem("t3code:theme-appearance-mode"),
                followSystem: localStorage.getItem("t3code:theme-follow-system")
              };
            })();
            """
        ) as? [String: Any]
        // Assert values captured by the page's very first <head> script, proving
        // `.atDocumentStart` ran before page scripts booted.
        #expect(initialState?["bootChatWidth"] as? String == "full")
        #expect(initialState?["bootFontSizeInterface"] as? Int == 15)
        #expect(initialState?["bootMode"] as? String == "dark")
        #expect(initialState?["bootFollowSystem"] as? String == "false")
        #expect(initialState?["chatWidth"] as? String == "full")
        #expect(initialState?["fontSizeInterface"] as? Int == 15)
        #expect(initialState?["mode"] as? String == "dark")
        #expect(initialState?["followSystem"] as? String == "false")

        let updatedPayload = T3ResolvedAppearancePayload(
            appearanceMode: "light",
            clientSettingsPatchJSON: #"{"chatWidth":"wide","fontSizeInterface":17}"#
        )
        model.applyAppearance(updatedPayload)
        try await Task.sleep(for: .milliseconds(80))

        let updatedState = try await webView.evaluateJavaScript(
            """
            (() => {
              const s = JSON.parse(localStorage.getItem("t3code:client-settings:v1") || "{}");
              return {
                chatWidth: s.chatWidth,
                fontSizeInterface: s.fontSizeInterface,
                customKeep: s.customKeep,
                mode: localStorage.getItem("t3code:theme-appearance-mode"),
                events: window.__ghosthubStorageKeys
              };
            })();
            """
        ) as? [String: Any]
        #expect(updatedState?["chatWidth"] as? String == "wide")
        #expect(updatedState?["fontSizeInterface"] as? Int == 17)
        #expect(updatedState?["customKeep"] as? String == "yes")
        #expect(updatedState?["mode"] as? String == "light")
        let events = try #require(updatedState?["events"] as? [String])
        #expect(events.contains("t3code:client-settings:v1"))
        #expect(events.contains("t3code:theme-appearance-mode"))
        #expect(server.totalRequests == 1)
    }

    @Test(
        "Reserves Ghosthub app/window/sidebar shortcuts in T3 webview while keeping editing and T3-native shortcuts"
    )
    @MainActor
    func routesGhosthubShortcutsPastT3WebView() throws {
        let defaults = ApplicationShortcutCatalog.compiledDefaults

        // Ghosthub window, tab, sidebar, and Command Palette shortcuts must yield to AppKit.
        #expect(T3WebViewKeyRoutingPolicy.isReservedForGhosthub(
            flags: [.command], chars: "b", keyCode: 11, shortcuts: defaults
        ))
        #expect(T3WebViewKeyRoutingPolicy.isReservedForGhosthub(
            flags: [.command], chars: "n", keyCode: 45, shortcuts: defaults
        ))
        #expect(T3WebViewKeyRoutingPolicy.isReservedForGhosthub(
            flags: [.command], chars: "t", keyCode: 17, shortcuts: defaults
        ))
        #expect(T3WebViewKeyRoutingPolicy.isReservedForGhosthub(
            flags: [.command], chars: "w", keyCode: 13, shortcuts: defaults
        ))
        #expect(T3WebViewKeyRoutingPolicy.isReservedForGhosthub(
            flags: [.command], chars: ",", keyCode: 43, shortcuts: defaults
        ))
        #expect(T3WebViewKeyRoutingPolicy.isReservedForGhosthub(
            flags: [.command, .shift], chars: "p", keyCode: 35, shortcuts: defaults
        ))
        #expect(T3WebViewKeyRoutingPolicy.isReservedForGhosthub(
            flags: [.command], chars: "1", keyCode: 18, shortcuts: defaults
        ))

        // Text editing and T3-native shortcuts must stay inside T3 Code.
        #expect(!T3WebViewKeyRoutingPolicy.isReservedForGhosthub(
            flags: [.command], chars: "c", keyCode: 8, shortcuts: defaults
        ))
        #expect(!T3WebViewKeyRoutingPolicy.isReservedForGhosthub(
            flags: [.command], chars: "v", keyCode: 9, shortcuts: defaults
        ))
        #expect(!T3WebViewKeyRoutingPolicy.isReservedForGhosthub(
            flags: [.command], chars: "z", keyCode: 6, shortcuts: defaults
        ))
        #expect(!T3WebViewKeyRoutingPolicy.isReservedForGhosthub(
            flags: [.command], chars: "a", keyCode: 0, shortcuts: defaults
        ))
        #expect(!T3WebViewKeyRoutingPolicy.isReservedForGhosthub(
            flags: [.command], chars: "d", keyCode: 2, shortcuts: defaults
        ))
        #expect(!T3WebViewKeyRoutingPolicy.isReservedForGhosthub(
            flags: [.command], chars: "j", keyCode: 38, shortcuts: defaults
        ))
        #expect(!T3WebViewKeyRoutingPolicy.isReservedForGhosthub(
            flags: [.command], chars: "k", keyCode: 40, shortcuts: defaults
        ))
        #expect(!T3WebViewKeyRoutingPolicy.isReservedForGhosthub(
            flags: [.command], chars: "f", keyCode: 3, shortcuts: defaults
        ))

        // Rebinding Toggle Sidebar releases Cmd-B to T3 and reserves the new shortcut.
        let customBinding = try ApplicationKeyBinding(parsing: "cmd+opt+b")
        let rebound = try ApplicationShortcutCatalog.resolve(
            overrides: [.toggleSidebar: .binding(customBinding)]
        )
        #expect(!T3WebViewKeyRoutingPolicy.isReservedForGhosthub(
            flags: [.command], chars: "b", keyCode: 11, shortcuts: rebound
        ))
        #expect(T3WebViewKeyRoutingPolicy.isReservedForGhosthub(
            flags: [.command, .option], chars: "b", keyCode: 11, shortcuts: rebound
        ))

        // Host both a plain WKWebView (control) and T3ThreadWKWebView in a real
        // NSWindow with keyboard focus and window-bound NSEvents to prove
        // ordinary WebKit handling captures Cmd-B/Cmd-N while T3ThreadWKWebView
        // yields them to AppKit's main menu.
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 400, height: 300),
            styleMask: [.titled],
            backing: .buffered,
            defer: false
        )
        window.isReleasedWhenClosed = false
        defer {
            window.contentView = nil
            window.orderOut(nil)
            window.close()
        }

        func makeKeyEvent(_ chars: String, keyCode: UInt16) throws -> NSEvent {
            try #require(NSEvent.keyEvent(
                with: .keyDown,
                location: NSPoint(x: 10, y: 10),
                modifierFlags: [.command],
                timestamp: 0,
                windowNumber: window.windowNumber,
                context: nil,
                characters: chars,
                charactersIgnoringModifiers: chars,
                isARepeat: false,
                keyCode: keyCode
            ))
        }

        let cmdB = try makeKeyEvent("b", keyCode: 11)
        let cmdN = try makeKeyEvent("n", keyCode: 45)

        let plainConfig = WKWebViewConfiguration()
        plainConfig.websiteDataStore = .nonPersistent()
        let plainWebView = WKWebView(
            frame: window.contentView?.bounds ?? .zero,
            configuration: plainConfig
        )
        window.contentView = plainWebView
        #expect(window.makeFirstResponder(plainWebView))
        #expect(plainWebView.performKeyEquivalent(with: cmdB) == true)
        #expect(plainWebView.performKeyEquivalent(with: cmdN) == true)

        let t3Config = WKWebViewConfiguration()
        t3Config.websiteDataStore = .nonPersistent()
        let webView = T3ThreadWKWebView(
            frame: window.contentView?.bounds ?? .zero,
            configuration: t3Config,
            shortcutsProvider: { defaults }
        )
        window.contentView = webView
        #expect(window.makeFirstResponder(webView))
        #expect(webView.performKeyEquivalent(with: cmdB) == false)
        #expect(webView.performKeyEquivalent(with: cmdN) == false)
    }

    @Test("Keeps local Mac key disjoint from an SSH host alias literally named local")
    func keepsLocalAndSSHAliasNamedLocalDisjoint() {
        let localHost = HostSummary(
            id: UUID(),
            configKey: "local",
            name: "Mac",
            kind: .selfHost,
            platform: .macOS
        )
        let sshHostNamedLocal = HostSummary(
            id: UUID(),
            configKey: "local",
            name: "local",
            kind: .remote,
            platform: .linux,
            sshDestination: "local"
        )
        #expect(T3CodeHostKey.key(for: localHost) == "local")
        #expect(T3CodeHostKey.key(for: sshHostNamedLocal) == "ssh:local")
        #expect(
            T3CodeHostDataStoreIdentifier.uuid(forHostKey: T3CodeHostKey.key(for: localHost))
                != T3CodeHostDataStoreIdentifier.uuid(
                    forHostKey: T3CodeHostKey.key(for: sshHostNamedLocal)
                )
        )
    }

    @Test("Stops automatic pairing repair after one retry when delayed /pair redirect repeats")
    @MainActor
    func capsDelayedPostFinishPairRedirectLoop() async throws {
        let server = try LocalSPATestServer(mode: .alwaysDelayedRedirectToPair)
        defer { server.stop() }

        let repairFlags = RepairFlagRecorder()
        let selection = WorkspaceT3ThreadSelection(
            hostID: UUID(),
            environmentID: "env-1",
            threadID: "thread-loop"
        )
        let model = T3ThreadWebViewModel(
            selection: selection,
            hostKey: "delayed-pair-\(UUID().uuidString)",
            title: "Loop test",
            websiteDataStoreProvider: { _ in .nonPersistent() },
            prepareEndpoint: { _, forceRePair in
                repairFlags.record(forceRePair)
                return T3PreparedWebViewEndpoint(
                    origin: server.origin,
                    dataStoreIdentifier: T3CodeHostDataStoreIdentifier.uuid(forHostKey: "loop"),
                    environmentID: "env-1"
                )
            }
        )
        defer { model.shutdown() }

        model.ensureLoaded()
        let deadline = Date().addingTimeInterval(5.0)
        while Date() < deadline {
            if case .failed = model.loadState {
                break
            }
            try await Task.sleep(for: .milliseconds(40))
        }

        // Initial load (false) + exactly one automatic re-pair (true), then fails closed.
        #expect(repairFlags.snapshot == [false, true])
        if case let .failed(message) = model.loadState {
            #expect(message.contains("expired"))
        } else {
            Issue
                .record(
                    "Expected failed loadState after repeated delayed /pair redirects, got \(model.loadState)"
                )
        }
    }

    @Test(
        "Rejects a saved watch when the host's T3 environment ID changed and retries failed panes on recovery"
    )
    @MainActor
    func rejectsMismatchedEnvironmentAndRetriesFailedPaneOnRecovery() async throws {
        let selection = WorkspaceT3ThreadSelection(
            hostID: UUID(),
            environmentID: "env-old",
            threadID: "thread-1"
        )
        let mismatchModel = T3ThreadWebViewModel(
            selection: selection,
            hostKey: "env-mismatch-\(UUID().uuidString)",
            title: "Old Env Thread",
            websiteDataStoreProvider: { _ in .nonPersistent() }
        ) { _ in
            T3PreparedWebViewEndpoint(
                origin: URL(string: "http://127.0.0.1:45100")!,
                dataStoreIdentifier: T3CodeHostDataStoreIdentifier.uuid(forHostKey: "mismatch"),
                environmentID: "env-new"
            )
        }
        defer { mismatchModel.shutdown() }

        mismatchModel.ensureLoaded()
        try await Task.sleep(for: .milliseconds(80))
        if case let .failed(message) = mismatchModel.loadState {
            #expect(message.contains("environment changed"))
        } else {
            Issue.record("Expected environment-change failure, got \(mismatchModel.loadState)")
        }

        // A pane whose initial load failed while offline (loadedOrigin == nil)
        // must automatically retry once reconcileServerOrigin reports a live origin.
        let attempts = LoadCallCounter()
        let recoveryModel = T3ThreadWebViewModel(
            selection: selection,
            hostKey: "offline-recovery-\(UUID().uuidString)",
            title: "Offline Thread",
            websiteDataStoreProvider: { _ in .nonPersistent() }
        ) { _ in
            let attempt = attempts.next()
            if attempt == 1 {
                throw T3CodeEndpointError.serverUnavailable
            }
            return T3PreparedWebViewEndpoint(
                origin: URL(string: "http://127.0.0.1:45200")!,
                dataStoreIdentifier: T3CodeHostDataStoreIdentifier.uuid(forHostKey: "recovery"),
                environmentID: "env-old"
            )
        }
        defer { recoveryModel.shutdown() }

        recoveryModel.ensureLoaded()
        try await Task.sleep(for: .milliseconds(80))
        #expect(attempts.count == 1)
        #expect(recoveryModel.loadedOrigin == nil)

        recoveryModel.reconcileServerOrigin(URL(string: "http://127.0.0.1:45200")!)
        try await Task.sleep(for: .milliseconds(80))
        #expect(attempts.count == 2)
        #expect(recoveryModel.loadedOrigin?.absoluteString == "http://127.0.0.1:45200")
    }

    @Test("Marks cached threads offline in Thread Finder when their host is offline")
    func marksOfflineHostCachedThreadsOfflineInFinder() {
        let hostID = UUID()
        let cachedRunning = T3ThreadSummary(
            environmentID: "env-remote",
            threadID: "t-running",
            title: "Long build migration",
            projectName: "core",
            serverOrigin: "http://127.0.0.1:41001",
            isRunning: true,
            needsApproval: true,
            updatedAt: "2026-12-02T12:00:00Z"
        )
        let offlineCatalog = T3ThreadFinderModel.HostCatalog(
            hostID: hostID,
            hostKey: "ssh:build-box",
            hostName: "build-box",
            threads: [cachedRunning],
            isOnline: false
        )
        let watched = [
            WatchedT3Thread(
                hostKey: "ssh:build-box",
                environmentID: "env-remote",
                threadID: "t-running",
                title: "Long build migration",
                projectName: "core",
                lastOpenedAt: Date()
            ),
        ]

        let defaultItems = T3ThreadFinderModel.items(
            catalogs: [offlineCatalog],
            watched: watched,
            query: ""
        )
        #expect(defaultItems.count == 1)
        #expect(defaultItems[0].section == .recent)
        #expect(defaultItems[0].thread.isOffline == true)
        #expect(defaultItems[0].thread.isRunning == false)
        #expect(defaultItems[0].thread.needsApproval == false)
        #expect(defaultItems[0].thread.detail?.contains("offline") == true)

        let searchItems = T3ThreadFinderModel.items(
            catalogs: [offlineCatalog],
            watched: watched,
            query: "migration"
        )
        #expect(searchItems.count == 1)
        #expect(searchItems[0].thread.isOffline == true)
        #expect(searchItems[0].thread.title == "Long build migration")
    }

    @Test("Restores a remote T3 thread window even when the SSH host configKey is literally local")
    func restoresRemoteT3WindowWhenSSHHostConfigKeyIsLocal() {
        let macHost = HostSummary(
            id: UUID(),
            configKey: "local",
            name: "Mac",
            kind: .selfHost,
            platform: .macOS
        )
        let remoteHost = HostSummary(
            id: UUID(),
            configKey: "local",
            name: "Remote Alias Local",
            kind: .remote,
            platform: .linux,
            sshDestination: "local",
            t3Threads: [
                T3ThreadSummary(
                    environmentID: "env-remote",
                    threadID: "thread-remote-1",
                    title: "Remote Thread",
                    serverOrigin: "http://127.0.0.1:41009"
                ),
            ]
        )
        let snapshot = WorkspaceSnapshot(
            hosts: [macHost, remoteHost],
            projects: [],
            worktrees: [],
            sessions: []
        )
        let selection = WorkspaceSelection(selectedHostID: remoteHost.id)
        let activeThread = WorkspaceT3ThreadSelection(
            hostID: remoteHost.id,
            environmentID: "env-remote",
            threadID: "thread-remote-1"
        )

        let captured = WorkspaceWindowState.capture(
            windowID: UUID(),
            selection: selection,
            activeTmux: nil,
            activeHerdr: nil,
            activeZellij: nil,
            activeBackendTerminal: nil,
            activeT3Thread: activeThread,
            snapshot: snapshot
        )
        #expect(captured.t3Thread?.hostKey == "local")
        #expect(captured.t3Thread?.hostKind == .remote)

        let resolution = WorkspaceWindowRestorationResolver.resolve(
            captured,
            in: snapshot,
            t3ThreadFreshHostIDs: [remoteHost.id]
        )
        guard case let .ready(restoredSelection, presentation) = resolution else {
            Issue
                .record(
                    "Expected ready restoration for remote host with configKey=local, got \(resolution)"
                )
            return
        }
        #expect(restoredSelection.selectedHostID == remoteHost.id)
        #expect(presentation == .t3Thread(activeThread))
    }

    @Test(
        "Recovers a failed document load when T3 restarts on the same port or the user reselects it"
    )
    @MainActor
    func recoversFailedDocumentLoadOnSamePortAndReselect() async throws {
        let server = try LocalSPATestServer(mode: .normalSPA, initiallyDropping: true)
        defer { server.stop() }

        let selection = WorkspaceT3ThreadSelection(
            hostID: UUID(),
            environmentID: "env-1",
            threadID: "thread-same-port"
        )
        let loadCounter = LoadCallCounter()
        let model = T3ThreadWebViewModel(
            selection: selection,
            hostKey: "same-port-\(UUID().uuidString)",
            title: "Same Port Thread",
            websiteDataStoreProvider: { _ in .nonPersistent() }
        ) { _ in
            _ = loadCounter.next()
            return T3PreparedWebViewEndpoint(
                origin: server.origin,
                dataStoreIdentifier: T3CodeHostDataStoreIdentifier.uuid(forHostKey: "same-port"),
                environmentID: "env-1"
            )
        }
        defer { model.shutdown() }

        model.ensureLoaded()
        let failDeadline = Date().addingTimeInterval(10.0)
        while Date() < failDeadline {
            if case .failed = model.loadState {
                break
            }
            try await Task.sleep(for: .milliseconds(25))
        }
        if case .failed = model.loadState {
            // Expected: first request failed with connection reset after loadedOrigin was recorded.
        } else {
            Issue
                .record(
                    "Expected failed loadState after first dropped connection, got \(model.loadState)"
                )
        }
        #expect(model.loadedOrigin == server.origin)
        #expect(loadCounter.count == 1)

        // Server restarts on the exact same port; discovery confirms it is reachable -> recovers to
        // .ready.
        server.setDroppingConnections(false)
        model.reconcileServerOrigin(server.origin, hostJustRecovered: true)
        let recoverDeadline = Date().addingTimeInterval(10.0)
        while Date() < recoverDeadline, model.loadState != .ready {
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(model.loadState == .ready)
        #expect(loadCounter.count == 2)

        // Also verify re-selecting a failed thread via navigate(to: sameThread) retries.
        let failOnceMore = try LocalSPATestServer(mode: .normalSPA, initiallyDropping: true)
        defer { failOnceMore.stop() }
        let reselectCounter = LoadCallCounter()
        let reselectModel = T3ThreadWebViewModel(
            selection: selection,
            hostKey: "reselect-\(UUID().uuidString)",
            title: "Reselect Thread",
            websiteDataStoreProvider: { _ in .nonPersistent() }
        ) { _ in
            _ = reselectCounter.next()
            return T3PreparedWebViewEndpoint(
                origin: failOnceMore.origin,
                dataStoreIdentifier: T3CodeHostDataStoreIdentifier.uuid(forHostKey: "reselect"),
                environmentID: "env-1"
            )
        }
        defer { reselectModel.shutdown() }

        reselectModel.ensureLoaded()
        let reselectFailDeadline = Date().addingTimeInterval(10.0)
        while Date() < reselectFailDeadline {
            if case .failed = reselectModel.loadState {
                break
            }
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(reselectCounter.count == 1)

        failOnceMore.setDroppingConnections(false)
        reselectModel.navigate(to: selection, title: "Reselect Thread")
        let reselectReadyDeadline = Date().addingTimeInterval(10.0)
        while Date() < reselectReadyDeadline, reselectModel.loadState != .ready {
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(reselectModel.loadState == .ready)
        #expect(reselectCounter.count == 2)
    }

    @Test(
        "Retires tunnel and credentials when an SSH alias repoints to a different verified route on the same port"
    )
    func retiresTunnelAndCredentialsWhenSSHRouteChangesOnSameAliasAndPort() async throws {
        let serverA = try FakeT3BackendServer(
            environmentID: "env-A",
            threadID: "thread-A",
            title: "Host A Thread",
            expectedToken: "token-A",
            cookieValue: "cookie-A"
        )
        defer { serverA.stop() }

        let serverB = try FakeT3BackendServer(
            environmentID: "env-B",
            threadID: "thread-B",
            title: "Host B Thread",
            expectedToken: "token-B",
            cookieValue: "cookie-B"
        )
        defer { serverB.stop() }

        let aliasHostInfo = SSHHostInfo(user: nil, hostname: "alias-box", port: nil)
        let activeRoute = LockedBox("route-A")
        let tunnelA = FakeSSHTunnel(
            destinationKey: T3CodeSSHTunnel.destinationKey(for: aliasHostInfo),
            routeIdentity: "route-A",
            remotePort: 3773,
            localOrigin: serverA.origin
        )
        let tunnelB1 = FakeSSHTunnel(
            destinationKey: T3CodeSSHTunnel.destinationKey(for: aliasHostInfo),
            routeIdentity: "route-B",
            remotePort: 3773,
            localOrigin: serverB.origin
        )
        let tunnelB2 = FakeSSHTunnel(
            destinationKey: T3CodeSSHTunnel.destinationKey(for: aliasHostInfo),
            routeIdentity: "route-B",
            remotePort: 3773,
            localOrigin: serverB.origin
        )

        let openCounts = LockedBox<[String: Int]>([:])
        let pairCounts = LockedBox<[String: Int]>([:])

        let lease = KwtSSHCommandLease { _ in
            let route = activeRoute.get()
            return KwtSSHConnection(
                arguments: ["-S", "/tmp/fake-\(route).sock"],
                routeIdentity: route,
                generation: 1
            )
        }
        let runner = AccountCommandRunner(processRunner: { _, arguments, _, _ in
            let route = activeRoute.get()
            let cmd = arguments.last ?? ""
            if cmd.contains("server-runtime.json") {
                return AccountCommandOutput(
                    status: 0,
                    stdout: """
                    \(T3CodeRuntimeProbe.beginMarker)
                    {"version":1,"pid":1234,"host":"127.0.0.1","port":3773,"origin":"http://127.0.0.1:3773"}
                    \(T3CodeRuntimeProbe.endMarker)
                    """,
                    stderr: ""
                )
            }
            if cmd.contains("pair") {
                pairCounts.modify { $0[route, default: 0] += 1 }
                let token = route == "route-A" ? "token-A" : "token-B"
                return AccountCommandOutput(status: 0, stdout: "Token: \(token)\n", stderr: "")
            }
            return AccountCommandOutput(status: 1, stdout: "", stderr: "unexpected")
        })

        let cookieFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("t3-route-test-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: cookieFile) }

        let endpoint = T3CodeHostEndpoint(
            hostKey: "ssh:alias-box",
            commandRunner: runner,
            commandLease: lease,
            cookieStore: T3CodeSessionCookieStore(fileURL: cookieFile),
            tunnelOpener: { _, _, expectedRoute, _ in
                let count = openCounts.modify { counts -> Int in
                    counts[expectedRoute, default: 0] += 1
                    return counts[expectedRoute, default: 0]
                }
                if expectedRoute == "route-A" {
                    return tunnelA
                }
                return count == 1 ? tunnelB1 : tunnelB2
            },
            usesWebKitCookieStore: false
        )

        let host = CommandHost.ssh(aliasHostInfo)
        let first = await endpoint.discoverThreads(on: host)
        guard case let .available(threadsA, _) = first else {
            Issue.record("Expected route-A discovery to succeed, got \(first)")
            return
        }
        #expect(threadsA.map(\.threadID) == ["thread-A"])
        #expect(serverA.receivedPairingTokens == ["token-A"])

        // Repoint alias-box from route-A to route-B while server A's tunnel is still alive
        // and both remote T3 servers use port 3773.
        activeRoute.set("route-B")
        let second = await endpoint.discoverThreads(on: host)
        guard case let .available(threadsB, _) = second else {
            Issue.record("Expected route-B discovery to succeed, got \(second)")
            return
        }
        #expect(threadsB.map(\.threadID) == ["thread-B"])
        #expect(tunnelA.stopCount == 1)
        #expect(serverA.receivedPairingTokens == ["token-A"])
        #expect(serverB.receivedPairingTokens == ["token-B"])
        #expect(pairCounts.get()["route-B"] == 1)

        // Replacing only the local tunnel on the SAME verified route-B preserves cookie reuse
        // without running `t3 pair` again.
        tunnelB1.setReachable(false)
        let third = await endpoint.discoverThreads(on: host)
        guard case let .available(threadsBReused, _) = third else {
            Issue.record("Expected same-route tunnel replacement to succeed, got \(third)")
            return
        }
        #expect(threadsBReused.map(\.threadID) == ["thread-B"])
        #expect(tunnelB1.stopCount == 1)
        #expect(pairCounts.get()["route-B"] == 1)
    }

    @Test(
        "Rejects missing or mismatched cookie ownership across relaunch without leaking browser cookies to a repointed SSH peer"
    )
    func rejectsUnownedOrMismatchedCookiesAcrossRelaunchAndPreservesSameRoutePortReuse(
    ) async throws {
        let serverA1 = try FakeT3BackendServer(
            environmentID: "env-A",
            threadID: "thread-A",
            title: "Host A Thread",
            expectedToken: "token-A",
            cookieValue: "secret-cookie-A"
        )
        defer { serverA1.stop() }
        // Second local forwarding port for the exact same Host A (same route + env + session).
        let serverA2 = try FakeT3BackendServer(
            environmentID: "env-A",
            threadID: "thread-A",
            title: "Host A Thread",
            expectedToken: "token-A",
            cookieValue: "secret-cookie-A"
        )
        defer { serverA2.stop() }
        // Repointed peer B using the same cookie name and omitting `sessionCookieName`.
        let serverB = try FakeT3BackendServer(
            environmentID: "env-B",
            threadID: "thread-B",
            title: "Host B Thread",
            expectedToken: "token-B",
            cookieValue: "secret-cookie-B",
            omitSessionCookieName: true
        )
        defer { serverB.stop() }
        let serverB2 = try FakeT3BackendServer(
            environmentID: "env-B",
            threadID: "thread-B",
            title: "Host B Thread",
            expectedToken: "token-B",
            cookieValue: "secret-cookie-B2",
            omitSessionCookieName: true
        )
        defer { serverB2.stop() }

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("t3-relaunch-cookie-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let cookieFile = tempDir.appendingPathComponent("t3-sessions.json")
        let cookieStore = T3CodeSessionCookieStore(fileURL: cookieFile)
        let webKitStore = await MainActor.run { WKWebsiteDataStore.nonPersistent() }

        let aliasHostInfo = SSHHostInfo(user: nil, hostname: "relaunch-alias", port: nil)
        let host = CommandHost.ssh(aliasHostInfo)
        let destKey = T3CodeSSHTunnel.destinationKey(for: aliasHostInfo)
        let pairCounts = LockedBox<[String: Int]>([:])

        func makeEndpoint(
            routeIdentity: String,
            serverOrigin: URL,
            token: String
        ) -> T3CodeHostEndpoint {
            let lease = KwtSSHCommandLease { _ in
                KwtSSHConnection(
                    arguments: ["-S", "/tmp/fake-\(routeIdentity).sock"],
                    routeIdentity: routeIdentity,
                    generation: 1
                )
            }
            let runner = AccountCommandRunner { _, arguments, _, _ in
                let cmd = arguments.last ?? ""
                if cmd.contains("server-runtime.json") {
                    return AccountCommandOutput(
                        status: 0,
                        stdout: """
                        \(T3CodeRuntimeProbe.beginMarker)
                        {"version":1,"pid":101,"host":"127.0.0.1","port":3773,"origin":"http://127.0.0.1:3773"}
                        \(T3CodeRuntimeProbe.endMarker)
                        """,
                        stderr: ""
                    )
                }
                if cmd.contains("pair") {
                    pairCounts.modify { $0[routeIdentity, default: 0] += 1 }
                    return AccountCommandOutput(
                        status: 0,
                        stdout: "Token: \(token)\n",
                        stderr: ""
                    )
                }
                return AccountCommandOutput(status: 1, stdout: "", stderr: "unexpected")
            }
            return T3CodeHostEndpoint(
                hostKey: "ssh:relaunch-alias",
                commandRunner: runner,
                commandLease: lease,
                cookieStore: cookieStore,
                tunnelOpener: { _, _, expectedRoute, _ in
                    FakeSSHTunnel(
                        destinationKey: destKey,
                        routeIdentity: expectedRoute,
                        remotePort: 3773,
                        localOrigin: serverOrigin
                    )
                },
                usesWebKitCookieStore: true,
                websiteDataStoreProvider: { _ in webKitStore }
            )
        }

        @MainActor
        func allWebKitCookies() async -> [HTTPCookie] {
            await webKitStore.httpCookieStore.allCookies()
        }

        @MainActor
        func setWebKitCookie(_ cookie: HTTPCookie) async {
            await webKitStore.httpCookieStore.setCookie(cookie)
        }

        // 1. Initial launch against Host A pairs and commits A's cookie to both stores.
        let launch1 = makeEndpoint(
            routeIdentity: "route-A",
            serverOrigin: serverA1.origin,
            token: "token-A"
        )
        _ = try await launch1.prepareWebViewLoad(on: host, forceRepair: false)
        #expect(pairCounts.get()["route-A"] == 1)
        let cookiesAfterA = await allWebKitCookies()
        #expect(cookiesAfterA.contains(where: { $0.value == "secret-cookie-A" }))

        // 2. Relaunch against the SAME Host A on a different local forwarding port:
        //    reuses A's owned cookie without re-pairing.
        let launch2SameHostNewPort = makeEndpoint(
            routeIdentity: "route-A",
            serverOrigin: serverA2.origin,
            token: "token-A"
        )
        let discoveryA2 = await launch2SameHostNewPort.discoverThreads(on: host)
        guard case let .available(threadsA2, _) = discoveryA2 else {
            Issue.record("Expected same-route relaunch on new port to succeed, got \(discoveryA2)")
            return
        }
        #expect(threadsA2.map(\.threadID) == ["thread-A"])
        #expect(pairCounts.get()["route-A"] == 1)

        // 3. Quit, repoint alias A -> B, and relaunch. A's persisted and WebKit cookies
        //    must be rejected and purged before B receives any validation or navigation.
        let launch3RepointedB = makeEndpoint(
            routeIdentity: "route-B",
            serverOrigin: serverB.origin,
            token: "token-B"
        )
        let discoveryB = await launch3RepointedB.discoverThreads(on: host)
        guard case let .available(threadsB, _) = discoveryB else {
            Issue.record("Expected repointed relaunch against B to succeed, got \(discoveryB)")
            return
        }
        #expect(threadsB.map(\.threadID) == ["thread-B"])
        #expect(
            !serverB.receivedCookies.contains(where: { $0.contains("secret-cookie-A") }),
            "Host B must never receive Host A's cookie during validation"
        )
        #expect(serverB.receivedPairingTokens == ["token-B"])
        _ = try await launch3RepointedB.prepareWebViewLoad(on: host, forceRepair: false)
        let cookiesAfterB = await allWebKitCookies()
        #expect(!cookiesAfterB.contains(where: { $0.value == "secret-cookie-A" }))
        #expect(cookiesAfterB.contains(where: { $0.value == "secret-cookie-B" }))

        // 4. Legacy/unowned t3-sessions.json entry (no routeIdentity/environmentID) plus a
        //    stale browser cookie must also be rejected and purged before validation.
        let legacyJSON = """
        {
          "ssh:relaunch-alias": {
            "name": "t3_session",
            "value": "secret-cookie-A",
            "domain": "127.0.0.1",
            "path": "/",
            "isSecure": false,
            "isHTTPOnly": true
          }
        }
        """
        try Data(legacyJSON.utf8).write(to: cookieFile)
        let staleCookie = try #require(HTTPCookie(properties: [
            .name: "t3_session",
            .value: "secret-cookie-A",
            .domain: "127.0.0.1",
            .path: "/",
            .originURL: serverA1.origin,
        ]))
        await setWebKitCookie(staleCookie)

        let launch4Legacy = makeEndpoint(
            routeIdentity: "route-B",
            serverOrigin: serverB2.origin,
            token: "token-B"
        )
        _ = try await launch4Legacy.prepareWebViewLoad(on: host, forceRepair: false)
        #expect(
            !serverB2.receivedCookies.contains(where: { $0.contains("secret-cookie-A") }),
            "Unowned legacy persisted/WebKit cookies must never be sent to B"
        )
        let cookiesAfterLegacy = await allWebKitCookies()
        #expect(!cookiesAfterLegacy.contains(where: { $0.value == "secret-cookie-A" }))
        #expect(cookiesAfterLegacy.contains(where: { $0.value == "secret-cookie-B2" }))
    }

    @Test(
        "Isolates WebKit storage by route and environment and tears down retained views so persistent requests cannot leak replacement cookies"
    )
    @MainActor
    func isolatesWebKitStorageByRouteAndEnvironmentSoPersistentRequestsCannotLeakReplacementCookies(
    )
        async throws {
        let serverA = try FakeT3BackendServer(
            environmentID: "env-A",
            threadID: "thread-A",
            title: "Host A Thread",
            expectedToken: "token-A",
            cookieValue: "secret-cookie-A"
        )
        defer { serverA.stop() }
        let serverB1 = try FakeT3BackendServer(
            environmentID: "env-B",
            threadID: "thread-B",
            title: "Host B Thread",
            expectedToken: "token-B",
            cookieValue: "secret-cookie-B"
        )
        defer { serverB1.stop() }
        // Second local forwarding port for the exact same Host B (route-B + env-B).
        let serverB2 = try FakeT3BackendServer(
            environmentID: "env-B",
            threadID: "thread-B",
            title: "Host B Thread",
            expectedToken: "token-B",
            cookieValue: "secret-cookie-B"
        )
        defer { serverB2.stop() }

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("t3-webkit-isolation-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let cookieStore = T3CodeSessionCookieStore(
            fileURL: tempDir.appendingPathComponent("t3-sessions.json")
        )

        var storesByID: [UUID: WKWebsiteDataStore] = [:]
        let storeProvider: @MainActor @Sendable (UUID) -> WKWebsiteDataStore = { id in
            if let existing = storesByID[id] {
                return existing
            }
            let created = WKWebsiteDataStore.nonPersistent()
            storesByID[id] = created
            return created
        }

        let aliasHostInfo = SSHHostInfo(user: nil, hostname: "repoint-webkit-box", port: nil)
        let host = CommandHost.ssh(aliasHostInfo)
        let destKey = T3CodeSSHTunnel.destinationKey(for: aliasHostInfo)
        let activeRoute = LockedBox("route-A")
        let pairCounts = LockedBox<[String: Int]>([:])
        let openCounts = LockedBox<[String: Int]>([:])

        let tunnelA = FakeSSHTunnel(
            destinationKey: destKey,
            routeIdentity: "route-A",
            remotePort: 3773,
            localOrigin: serverA.origin
        )
        let tunnelB1 = FakeSSHTunnel(
            destinationKey: destKey,
            routeIdentity: "route-B",
            remotePort: 3773,
            localOrigin: serverB1.origin
        )
        let tunnelB2 = FakeSSHTunnel(
            destinationKey: destKey,
            routeIdentity: "route-B",
            remotePort: 3773,
            localOrigin: serverB2.origin
        )

        let lease = KwtSSHCommandLease { _ in
            let route = activeRoute.get()
            return KwtSSHConnection(
                arguments: ["-S", "/tmp/fake-\(route).sock"],
                routeIdentity: route,
                generation: 1
            )
        }
        let runner = AccountCommandRunner { _, arguments, _, _ in
            let route = activeRoute.get()
            let cmd = arguments.last ?? ""
            if cmd.contains("server-runtime.json") {
                return AccountCommandOutput(
                    status: 0,
                    stdout: """
                    \(T3CodeRuntimeProbe.beginMarker)
                    {"version":1,"pid":202,"host":"127.0.0.1","port":3773,"origin":"http://127.0.0.1:3773"}
                    \(T3CodeRuntimeProbe.endMarker)
                    """,
                    stderr: ""
                )
            }
            if cmd.contains("pair") {
                pairCounts.modify { $0[route, default: 0] += 1 }
                let token = route == "route-A" ? "token-A" : "token-B"
                return AccountCommandOutput(status: 0, stdout: "Token: \(token)\n", stderr: "")
            }
            return AccountCommandOutput(status: 1, stdout: "", stderr: "unexpected")
        }

        let endpoint = T3CodeHostEndpoint(
            hostKey: "ssh:repoint-webkit-box",
            commandRunner: runner,
            commandLease: lease,
            cookieStore: cookieStore,
            tunnelOpener: { _, _, expectedRoute, _ in
                let count = openCounts.modify { counts -> Int in
                    counts[expectedRoute, default: 0] += 1
                    return counts[expectedRoute, default: 0]
                }
                if expectedRoute == "route-A" {
                    return tunnelA
                }
                return count == 1 ? tunnelB1 : tunnelB2
            },
            usesWebKitCookieStore: true,
            websiteDataStoreProvider: storeProvider
        )

        let hostID = UUID()
        let threadA = WorkspaceT3ThreadSelection(
            hostID: hostID,
            environmentID: "env-A",
            threadID: "thread-A"
        )
        let threadB = WorkspaceT3ThreadSelection(
            hostID: hostID,
            environmentID: "env-B",
            threadID: "thread-B"
        )

        let model = T3ThreadWebViewModel(
            selection: threadA,
            hostKey: "ssh:repoint-webkit-box",
            title: "Host A Thread",
            websiteDataStoreProvider: storeProvider
        ) { forceRepair, forceRePair in
            try await endpoint.prepareWebViewLoad(
                on: host,
                forceRepair: forceRepair,
                forceRePair: forceRePair
            )
        }
        defer { model.shutdown() }

        // 1. Load Host A's page and wait for its persistent /poll loop to send A's cookie.
        model.ensureLoaded()
        let pollDeadline = Date().addingTimeInterval(10.0)
        while Date() < pollDeadline,
              model.loadState != .ready
              || !serverA.receivedPollCookies.contains(where: { $0.contains("secret-cookie-A") }) {
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(model.loadState == .ready)
        let webViewA = try #require(model.webView)
        #expect(serverA.receivedPollCookies.contains(where: { $0.contains("secret-cookie-A") }))

        // 2. Repoint SSH alias A -> B while serverA remains reachable (simulating another
        //    terminal retaining A's SSH connection). Even BEFORE model reconciles, preparing
        //    Host B installs B's cookie only into B's distinct route+env WKWebsiteDataStore.
        activeRoute.set("route-B")
        let preparedB1 = try await endpoint.prepareWebViewLoad(on: host, forceRepair: false)
        #expect(preparedB1.environmentID == "env-B")
        #expect(pairCounts.get()["route-B"] == 1)

        // Let Host A's still-loaded page run several persistent /poll intervals.
        try await Task.sleep(for: .milliseconds(200))
        #expect(
            !serverA.receivedCookies.contains(where: { $0.contains("secret-cookie-B") }),
            "Persistent requests from Host A's page must never receive Host B's session cookie"
        )

        // 3. Reconciling model against Host B tears down A's retained WKWebView immediately
        //    instead of keeping A's page alive behind the environment-changed error overlay.
        model.reconcileServerOrigin(
            preparedB1.origin,
            hostJustRecovered: false,
            discoveredEnvironmentID: "env-B"
        )
        #expect(model.webView == nil)
        if case .failed = model.loadState {
            // Expected environment-mismatch error with torn-down WebView.
        } else {
            Issue.record("Expected environment-changed failure, got \(model.loadState)")
        }

        // 4. Navigating to a Host B thread recreates a fresh WKWebView backed by B's isolated
        // store.
        model.navigate(to: threadB, title: "Host B Thread")
        let readyBDeadline = Date().addingTimeInterval(10.0)
        while Date() < readyBDeadline,
              model.loadState != .ready
              || !serverB1.receivedPollCookies.contains(where: { $0.contains("secret-cookie-B") }) {
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(model.loadState == .ready)
        let webViewB = try #require(model.webView)
        #expect(webViewB !== webViewA)
        #expect(!serverA.receivedCookies.contains(where: { $0.contains("secret-cookie-B") }))

        // 5. Replacing ONLY the local forwarding port on Host B preserves both the
        //    WKWebsiteDataStore identifier and cookie reuse without re-pairing.
        tunnelB1.setReachable(false)
        let preparedB2 = try await endpoint.prepareWebViewLoad(on: host, forceRepair: true)
        #expect(preparedB2.origin == serverB2.origin)
        #expect(preparedB2.dataStoreIdentifier == preparedB1.dataStoreIdentifier)
        #expect(pairCounts.get()["route-B"] == 1)
    }

    @Test("Stale discovery failure on an old tunnel does not cancel a newer replacement tunnel")
    func staleDiscoveryTimeoutDoesNotCancelNewerReplacementTunnel() async throws {
        let slowFailingServer = try FakeT3BackendServer(
            environmentID: "env-1",
            threadID: "thread-1",
            title: "Thread 1",
            expectedToken: "token-1",
            cookieValue: "cookie-1",
            delayedEnvironmentFailMilliseconds: 350
        )
        defer { slowFailingServer.stop() }
        let healthyServer = try FakeT3BackendServer(
            environmentID: "env-1",
            threadID: "thread-1",
            title: "Thread 1",
            expectedToken: "token-1",
            cookieValue: "cookie-1"
        )
        defer { healthyServer.stop() }

        let hostInfo = SSHHostInfo(user: nil, hostname: "overlap-box", port: nil)
        let host = CommandHost.ssh(hostInfo)
        let destKey = T3CodeSSHTunnel.destinationKey(for: hostInfo)

        let tunnel1 = FakeSSHTunnel(
            destinationKey: destKey,
            routeIdentity: "route-overlap",
            remotePort: 3773,
            localOrigin: slowFailingServer.origin
        )
        let tunnel2 = FakeSSHTunnel(
            destinationKey: destKey,
            routeIdentity: "route-overlap",
            remotePort: 3773,
            localOrigin: healthyServer.origin
        )
        let openCount = LockedBox(0)

        let lease = KwtSSHCommandLease { _ in
            KwtSSHConnection(
                arguments: ["-S", "/tmp/fake-overlap.sock"],
                routeIdentity: "route-overlap",
                generation: 1
            )
        }
        let runner = AccountCommandRunner { _, arguments, _, _ in
            let cmd = arguments.last ?? ""
            if cmd.contains("server-runtime.json") {
                return AccountCommandOutput(
                    status: 0,
                    stdout: """
                    \(T3CodeRuntimeProbe.beginMarker)
                    {"version":1,"pid":303,"host":"127.0.0.1","port":3773,"origin":"http://127.0.0.1:3773"}
                    \(T3CodeRuntimeProbe.endMarker)
                    """,
                    stderr: ""
                )
            }
            if cmd.contains("pair") {
                return AccountCommandOutput(status: 0, stdout: "Token: token-1\n", stderr: "")
            }
            return AccountCommandOutput(status: 1, stdout: "", stderr: "unexpected")
        }

        let cookieFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("t3-overlap-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: cookieFile) }

        let endpoint = T3CodeHostEndpoint(
            hostKey: "ssh:overlap-box",
            commandRunner: runner,
            commandLease: lease,
            cookieStore: T3CodeSessionCookieStore(fileURL: cookieFile),
            tunnelOpener: { _, _, _, _ in
                let call = openCount.modify { count -> Int in
                    count += 1
                    return count
                }
                return call == 1 ? tunnel1 : tunnel2
            },
            usesWebKitCookieStore: false
        )

        // Window 1 opens tunnel1 and blocks inside fetchEnvironmentDescriptor (350ms -> 503).
        let window1Task = Task { await endpoint.discoverThreads(on: host) }
        let openDeadline = Date().addingTimeInterval(3.0)
        while Date() < openDeadline, openCount.get() < 1 {
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(openCount.get() == 1)

        // While Window 1 is still waiting on tunnel1, tunnel1 becomes unreachable and
        // Window 2 replaces it with healthy tunnel2.
        tunnel1.setReachable(false)
        let window2Result = await endpoint.discoverThreads(on: host)
        guard case let .available(threads2, _) = window2Result else {
            Issue.record("Expected Window 2 replacement to succeed, got \(window2Result)")
            return
        }
        #expect(threads2.map(\.threadID) == ["thread-1"])
        #expect(openCount.get() == 2)

        // Now wait for Window 1's stale environment probe on tunnel1 to fail.
        let window1Result = await window1Task.value
        if case .failure = window1Result {
            // Expected failure for Window 1's stale tunnel1 probe.
        } else {
            Issue.record("Expected Window 1 stale probe to fail, got \(window1Result)")
        }

        // Window 1's failure must NOT have stopped Window 2's live replacement tunnel2.
        #expect(tunnel2.stopCount == 0)
        let followUp = await endpoint.discoverThreads(on: host)
        guard case let .available(threadsFollowUp, _) = followUp else {
            Issue.record("Expected follow-up discovery to reuse tunnel2, got \(followUp)")
            return
        }
        #expect(threadsFollowUp.map(\.threadID) == ["thread-1"])
        #expect(openCount.get() == 2)
        #expect(tunnel2.stopCount == 0)
    }

    @Test(
        "Cancelling the initiating caller does not cancel shared authentication for remaining callers"
    )
    func cancellingInitiatingAuthCallerDoesNotCancelSharedAuthenticationForRemainingCallers()
        async throws {
        let server = try FakeT3BackendServer(
            environmentID: "env-auth",
            threadID: "thread-auth",
            title: "Auth Thread",
            expectedToken: "token-auth",
            cookieValue: "cookie-auth"
        )
        defer { server.stop() }

        let hostInfo = SSHHostInfo(user: nil, hostname: "shared-auth-box", port: nil)
        let host = CommandHost.ssh(hostInfo)
        let destKey = T3CodeSSHTunnel.destinationKey(for: hostInfo)
        let tunnel = FakeSSHTunnel(
            destinationKey: destKey,
            routeIdentity: "route-auth",
            remotePort: 3773,
            localOrigin: server.origin
        )
        let pairStarted = LockedBox(false)
        let pairCount = LockedBox(0)

        let lease = KwtSSHCommandLease { _ in
            KwtSSHConnection(
                arguments: ["-S", "/tmp/fake-auth.sock"],
                routeIdentity: "route-auth",
                generation: 1
            )
        }
        let runner = AccountCommandRunner { _, arguments, _, _ in
            let cmd = arguments.last ?? ""
            if cmd.contains("server-runtime.json") {
                return AccountCommandOutput(
                    status: 0,
                    stdout: """
                    \(T3CodeRuntimeProbe.beginMarker)
                    {"version":1,"pid":404,"host":"127.0.0.1","port":3773,"origin":"http://127.0.0.1:3773"}
                    \(T3CodeRuntimeProbe.endMarker)
                    """,
                    stderr: ""
                )
            }
            if cmd.contains("pair") {
                pairCount.modify { $0 += 1 }
                pairStarted.set(true)
                Thread.sleep(forTimeInterval: 0.25)
                return AccountCommandOutput(status: 0, stdout: "Token: token-auth\n", stderr: "")
            }
            return AccountCommandOutput(status: 1, stdout: "", stderr: "unexpected")
        }

        let cookieFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("t3-shared-auth-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: cookieFile) }

        let endpoint = T3CodeHostEndpoint(
            hostKey: "ssh:shared-auth-box",
            commandRunner: runner,
            commandLease: lease,
            cookieStore: T3CodeSessionCookieStore(fileURL: cookieFile),
            tunnelOpener: { _, _, _, _ in tunnel },
            usesWebKitCookieStore: false
        )

        // Start Caller 1 (initiates pairing) and Caller 2 (joins the shared auth flight).
        let caller1 = Task { await endpoint.discoverThreads(on: host) }
        let startDeadline = Date().addingTimeInterval(3.0)
        while Date() < startDeadline, !pairStarted.get() {
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(pairStarted.get())

        let caller2 = Task { await endpoint.discoverThreads(on: host) }
        // Give Caller 2 time to register as a waiter on the in-flight authentication.
        try await Task.sleep(for: .milliseconds(50))

        // Cancel Caller 1 while pairing is still running; Caller 2 must still succeed.
        caller1.cancel()
        let result1 = await caller1.value
        #expect(result1 == .failure("Cancelled."))

        let result2 = await caller2.value
        guard case let .available(threads2, _) = result2 else {
            Issue.record("Expected Caller 2 to succeed after Caller 1 cancelled, got \(result2)")
            return
        }
        #expect(threads2.map(\.threadID) == ["thread-auth"])
        #expect(pairCount.get() == 1)
    }

    @Test("Coalesces concurrent unreachable SSH tunnel replacements into one shared open")
    func coalescesConcurrentUnreachableTunnelReplacements() async throws {
        let server = try FakeT3BackendServer(
            environmentID: "env-shared",
            threadID: "thread-shared",
            title: "Shared Thread",
            expectedToken: "token-shared",
            cookieValue: "cookie-shared"
        )
        defer { server.stop() }

        let hostInfo = SSHHostInfo(user: nil, hostname: "shared-box", port: nil)
        let destKey = T3CodeSSHTunnel.destinationKey(for: hostInfo)
        let initialTunnel = FakeSSHTunnel(
            destinationKey: destKey,
            routeIdentity: "route-shared",
            remotePort: 3773,
            localOrigin: server.origin,
            stopDelayMilliseconds: 100
        )
        let replacementTunnel = FakeSSHTunnel(
            destinationKey: destKey,
            routeIdentity: "route-shared",
            remotePort: 3773,
            localOrigin: server.origin
        )

        let openCounter = LoadCallCounter()
        let lease = KwtSSHCommandLease { _ in
            KwtSSHConnection(
                arguments: ["-S", "/tmp/fake-shared.sock"],
                routeIdentity: "route-shared",
                generation: 1
            )
        }
        let runner = AccountCommandRunner(processRunner: { _, arguments, _, _ in
            let cmd = arguments.last ?? ""
            if cmd.contains("server-runtime.json") {
                return AccountCommandOutput(
                    status: 0,
                    stdout: """
                    \(T3CodeRuntimeProbe.beginMarker)
                    {"version":1,"pid":1234,"host":"127.0.0.1","port":3773,"origin":"http://127.0.0.1:3773"}
                    \(T3CodeRuntimeProbe.endMarker)
                    """,
                    stderr: ""
                )
            }
            if cmd.contains("pair") {
                return AccountCommandOutput(status: 0, stdout: "Token: token-shared\n", stderr: "")
            }
            return AccountCommandOutput(status: 1, stdout: "", stderr: "unexpected")
        })

        let cookieFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("t3-concurrent-test-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: cookieFile) }

        let endpoint = T3CodeHostEndpoint(
            hostKey: "ssh:shared-box",
            commandRunner: runner,
            commandLease: lease,
            cookieStore: T3CodeSessionCookieStore(fileURL: cookieFile),
            tunnelOpener: { _, _, _, _ in
                let call = openCounter.next()
                if call == 1 {
                    return initialTunnel
                }
                try await Task.sleep(for: .milliseconds(80))
                return replacementTunnel
            },
            usesWebKitCookieStore: false
        )

        let host = CommandHost.ssh(hostInfo)
        let initial = await endpoint.discoverThreads(on: host)
        guard case .available = initial else {
            Issue.record("Expected initial discovery to succeed, got \(initial)")
            return
        }
        #expect(openCounter.count == 1)

        // Make the existing tunnel unreachable and launch two concurrent discoveries.
        initialTunnel.setReachable(false)
        async let call1 = endpoint.discoverThreads(on: host)
        async let call2 = endpoint.discoverThreads(on: host)
        let (result1, result2) = await (call1, call2)

        guard case .available = result1, case .available = result2 else {
            Issue
                .record(
                    "Expected both concurrent replacements to succeed, got \(result1) and \(result2)"
                )
            return
        }
        #expect(openCounter.count == 2)
        #expect(initialTunnel.stopCount == 1)
        #expect(replacementTunnel.stopCount == 0)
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

private final class RepairFlagRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var flags: [Bool] = []

    func record(_ flag: Bool) {
        lock.withLock { flags.append(flag) }
    }

    var snapshot: [Bool] {
        lock.withLock { flags }
    }
}

/// Minimal loopback HTTP server for testing WKWebView SPA redirect detection.
/// First request serves an HTML page that calls `history.replaceState(null, "", "/pair")`;
/// subsequent requests serve a normal thread page.
private final class LocalSPATestServer: @unchecked Sendable {
    enum Mode {
        case redirectFirstRequestToPair
        case normalSPA
        case alwaysDelayedRedirectToPair
    }

    let origin: URL
    private let listenFD: Int32
    private let mode: Mode
    private let queue = DispatchQueue(label: "t3.spa.test.server")
    private let lock = NSLock()
    private var stopped = false
    private var droppingConnections: Bool
    private var requestCount = 0

    var totalRequests: Int {
        lock.withLock { requestCount }
    }

    convenience init(redirectFirstRequestToPair: Bool = true) throws {
        try self.init(mode: redirectFirstRequestToPair ? .redirectFirstRequestToPair : .normalSPA)
    }

    init(mode: Mode, initiallyDropping: Bool = false) throws {
        self.mode = mode
        droppingConnections = initiallyDropping
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
        var reuse: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bound = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, Darwin.listen(fd, 8) == 0 else {
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }

        var actual = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &actual) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.getsockname(fd, sockPtr, &len)
            }
        }
        let port = Int(UInt16(bigEndian: actual.sin_port))
        listenFD = fd
        origin = URL(string: "http://127.0.0.1:\(port)")!
        startAccepting()
    }

    func setDroppingConnections(_ value: Bool) {
        lock.withLock { droppingConnections = value }
    }

    func stop() {
        lock.withLock { stopped = true }
        Darwin.shutdown(listenFD, SHUT_RDWR)
        Darwin.close(listenFD)
    }

    private func startAccepting() {
        queue.async { [weak self] in
            while let self {
                if lock.withLock({ self.stopped }) {
                    break
                }
                let clientFD = Darwin.accept(listenFD, nil, nil)
                if clientFD < 0 {
                    break
                }
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    self?.handleClient(clientFD)
                }
            }
        }
    }

    private func handleClient(_ clientFD: Int32) {
        defer { Darwin.close(clientFD) }
        var noSigPipe: Int32 = 1
        _ = setsockopt(
            clientFD,
            SOL_SOCKET,
            SO_NOSIGPIPE,
            &noSigPipe,
            socklen_t(MemoryLayout<Int32>.size)
        )
        var timeout = timeval(tv_sec: 1, tv_usec: 0)
        _ = setsockopt(
            clientFD,
            SOL_SOCKET,
            SO_RCVTIMEO,
            &timeout,
            socklen_t(MemoryLayout<timeval>.size)
        )
        var buffer = [UInt8](repeating: 0, count: 4096)
        let bytesRead = Darwin.read(clientFD, &buffer, buffer.count)
        guard bytesRead > 0 else {
            return
        }

        let (count, shouldDrop) = lock.withLock { () -> (Int, Bool) in
            self.requestCount += 1
            return (self.requestCount, self.droppingConnections)
        }
        if shouldDrop {
            var lingerOpt = linger(l_onoff: 1, l_linger: 0)
            _ = setsockopt(
                clientFD,
                SOL_SOCKET,
                SO_LINGER,
                &lingerOpt,
                socklen_t(MemoryLayout<linger>.size)
            )
            return
        }
        let body = switch mode {
        case .redirectFirstRequestToPair where count == 1:
            "<!doctype html><html><body><script>history.replaceState(null,'','/pair');</script></body></html>"
        case .alwaysDelayedRedirectToPair:
            "<!doctype html><html><body><main>booting</main><script>setTimeout(() => history.replaceState(null,'','/pair'), 60);</script></body></html>"
        default:
            """
            <!doctype html><html><head><script>
            (() => {
              const s = JSON.parse(localStorage.getItem("t3code:client-settings:v1") || "{}");
              window.__bootAppearance = {
                chatWidth: s.chatWidth,
                fontSizeInterface: s.fontSizeInterface,
                mode: localStorage.getItem("t3code:theme-appearance-mode"),
                followSystem: localStorage.getItem("t3code:theme-follow-system")
              };
            })();
            </script></head><body><main></main><script>
            const render = () => { document.querySelector('main').textContent = location.pathname; };
            const origPush = history.pushState.bind(history);
            history.pushState = function(s, t, u) { origPush(s, t, u); render(); };
            render();
            </script></body></html>
            """
        }
        let response = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
        _ = response.withCString { ptr in
            Darwin.write(clientFD, ptr, strlen(ptr))
        }
    }
}

private final class LockedBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T

    init(_ value: T) {
        self.value = value
    }

    func get() -> T {
        lock.withLock { value }
    }

    func set(_ newValue: T) {
        lock.withLock { value = newValue }
    }

    @discardableResult
    func modify<R>(_ transform: (inout T) -> R) -> R {
        lock.withLock { transform(&value) }
    }
}

private final class FakeSSHTunnel: T3CodeSSHTunneling, @unchecked Sendable {
    let localPort: Int
    let remotePort: Int
    let routeIdentity: String
    let destinationKey: String
    let localOrigin: URL

    private let lock = NSLock()
    private var reachable = true
    private var stops = 0
    private let stopDelayMilliseconds: Int

    var isControlSocketAlive: Bool {
        lock.withLock { reachable }
    }

    var stopCount: Int {
        lock.withLock { stops }
    }

    init(
        destinationKey: String,
        routeIdentity: String,
        remotePort: Int,
        localOrigin: URL,
        stopDelayMilliseconds: Int = 0
    ) {
        self.destinationKey = destinationKey
        self.routeIdentity = routeIdentity
        self.remotePort = remotePort
        self.localOrigin = localOrigin
        localPort = localOrigin.port ?? 0
        self.stopDelayMilliseconds = stopDelayMilliseconds
    }

    func setReachable(_ value: Bool) {
        lock.withLock { reachable = value }
    }

    func isReachable() async throws -> Bool {
        lock.withLock { reachable }
    }

    func stop() async {
        if stopDelayMilliseconds > 0 {
            try? await Task.sleep(for: .milliseconds(stopDelayMilliseconds))
        }
        lock.withLock {
            reachable = false
            stops += 1
        }
    }
}

/// Minimal loopback HTTP server simulating a T3 Code backend for endpoint tests
/// (`/.well-known/t3/environment`, `/api/auth/session`, `/api/auth/browser-session`,
/// and `/api/orchestration/shell`).
private final class FakeT3BackendServer: @unchecked Sendable {
    let origin: URL
    private let listenFD: Int32
    private let environmentID: String
    private let threadID: String
    private let title: String
    private let expectedToken: String
    private let cookieValue: String
    private let omitSessionCookieName: Bool
    private let delayedEnvironmentFailMilliseconds: Int
    private let queue = DispatchQueue(label: "t3.backend.test.server")
    private let lock = NSLock()
    private var stopped = false
    private var pairingTokens: [String] = []
    private var cookies: [String] = []
    private var pollCookies: [String] = []

    var receivedPairingTokens: [String] {
        lock.withLock { pairingTokens }
    }

    var receivedCookies: [String] {
        lock.withLock { cookies }
    }

    var receivedPollCookies: [String] {
        lock.withLock { pollCookies }
    }

    init(
        environmentID: String,
        threadID: String,
        title: String,
        expectedToken: String,
        cookieValue: String,
        omitSessionCookieName: Bool = false,
        delayedEnvironmentFailMilliseconds: Int = 0
    ) throws {
        self.environmentID = environmentID
        self.threadID = threadID
        self.title = title
        self.expectedToken = expectedToken
        self.cookieValue = cookieValue
        self.omitSessionCookieName = omitSessionCookieName
        self.delayedEnvironmentFailMilliseconds = delayedEnvironmentFailMilliseconds

        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno)) }
        var reuse: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bound = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, Darwin.listen(fd, 16) == 0 else {
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }

        var actual = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &actual) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.getsockname(fd, sockPtr, &len)
            }
        }
        let port = Int(UInt16(bigEndian: actual.sin_port))
        listenFD = fd
        origin = URL(string: "http://127.0.0.1:\(port)")!
        startAccepting()
    }

    func stop() {
        lock.withLock { stopped = true }
        Darwin.shutdown(listenFD, SHUT_RDWR)
        Darwin.close(listenFD)
    }

    private func startAccepting() {
        queue.async { [weak self] in
            while let self {
                if lock.withLock({ self.stopped }) {
                    break
                }
                let clientFD = Darwin.accept(listenFD, nil, nil)
                if clientFD < 0 {
                    break
                }
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    self?.handleClient(clientFD)
                }
            }
        }
    }

    private func handleClient(_ clientFD: Int32) {
        defer { Darwin.close(clientFD) }
        var noSigPipe: Int32 = 1
        _ = setsockopt(
            clientFD,
            SOL_SOCKET,
            SO_NOSIGPIPE,
            &noSigPipe,
            socklen_t(MemoryLayout<Int32>.size)
        )
        var timeout = timeval(tv_sec: 1, tv_usec: 0)
        _ = setsockopt(
            clientFD,
            SOL_SOCKET,
            SO_RCVTIMEO,
            &timeout,
            socklen_t(MemoryLayout<timeval>.size)
        )
        var requestData = Data()
        var buffer = [UInt8](repeating: 0, count: 8192)
        while true {
            let bytesRead = Darwin.read(clientFD, &buffer, buffer.count)
            if bytesRead <= 0 {
                break
            }
            requestData.append(buffer, count: bytesRead)
            if let text = String(data: requestData, encoding: .utf8),
               let headerEnd = text.range(of: "\r\n\r\n") {
                let headerBlock = text[..<headerEnd.lowerBound]
                let bodyCount = text[headerEnd.upperBound...].utf8.count
                let expectedLength = headerBlock
                    .split(separator: "\r\n")
                    .compactMap { line -> Int? in
                        let lower = line.lowercased()
                        guard lower.hasPrefix("content-length:") else { return nil }
                        return Int(
                            line.dropFirst("content-length:".count)
                                .trimmingCharacters(in: .whitespaces)
                        )
                    }
                    .first ?? 0
                if bodyCount >= expectedLength {
                    break
                }
            }
        }
        guard !requestData.isEmpty else { return }
        let requestText = String(data: requestData, encoding: .utf8) ?? ""
        let headerLines = requestText.components(separatedBy: "\r\n\r\n").first?
            .components(separatedBy: "\r\n") ?? []
        var requestCookieValues: [String] = []
        for line in headerLines where line.lowercased().hasPrefix("cookie:") {
            let value = line.dropFirst("cookie:".count).trimmingCharacters(in: .whitespaces)
            requestCookieValues.append(value)
            lock.withLock { cookies.append(value) }
        }
        let firstLine = requestText.split(separator: "\r\n", maxSplits: 1).first ?? ""
        let parts = firstLine.split(separator: " ")
        let path = parts.count >= 2 ? String(parts[1]) : "/"
        let hasValidCookie = requestText.contains("t3_session=\(cookieValue)")

        let response: String
        if path == "/.well-known/t3/environment" {
            if delayedEnvironmentFailMilliseconds > 0 {
                Thread.sleep(
                    forTimeInterval: Double(delayedEnvironmentFailMilliseconds) / 1000.0
                )
                response = Self.httpResponse(
                    status: "503 Service Unavailable",
                    body: #"{"error":"stale tunnel"}"#
                )
            } else {
                let body = #"{"environmentId":"\#(environmentID)","orchestrationProtocolVersion":2}"#
                response = Self.httpResponse(status: "200 OK", body: body)
            }
        } else if path == "/poll" {
            lock.withLock { pollCookies.append(contentsOf: requestCookieValues) }
            response = Self.httpResponse(status: "200 OK", body: #"{"ok":true}"#)
        } else if path == "/\(environmentID)/\(threadID)" {
            let html = """
            <!doctype html><html><body><main>\(title)</main><script>
            const ping = () => fetch("/poll", { credentials: "include" }).catch(() => {});
            ping();
            setInterval(ping, 25);
            </script></body></html>
            """
            response = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: \(html.utf8.count)\r\nConnection: close\r\n\r\n\(html)"
        } else if path == "/api/auth/session" {
            let authField = omitSessionCookieName
                ? "{}"
                : #"{"sessionCookieName":"t3_session"}"#
            let body = #"{"authenticated":\#(hasValidCookie ? "true" : "false"),"auth":\#(authField)}"#
            response = Self.httpResponse(status: "200 OK", body: body)
        } else if path == "/api/auth/browser-session" {
            let bodyPart = requestText.components(separatedBy: "\r\n\r\n").last ?? ""
            if let data = bodyPart.data(using: .utf8),
               let parsed = try? JSONSerialization
               .jsonObject(with: data) as? [String: String],
               let credential = parsed["credential"] {
                lock.withLock { pairingTokens.append(credential) }
                if credential == expectedToken {
                    response = Self.httpResponse(
                        status: "200 OK",
                        headers: [
                            "Set-Cookie: t3_session=\(cookieValue); Path=/; HttpOnly",
                        ],
                        body: #"{"ok":true}"#
                    )
                } else {
                    response = Self.httpResponse(
                        status: "401 Unauthorized",
                        body: #"{"error":"bad token"}"#
                    )
                }
            } else {
                response = Self.httpResponse(
                    status: "400 Bad Request",
                    body: #"{"error":"missing body"}"#
                )
            }
        } else if path == "/api/orchestration/shell" {
            if hasValidCookie {
                let body = """
                {"projects":[],"threads":[{"id":"\(threadID)","title":"\(title)","updatedAt":"2026-12-02T12:00:00Z"}]}
                """
                response = Self.httpResponse(status: "200 OK", body: body)
            } else {
                response = Self.httpResponse(
                    status: "401 Unauthorized",
                    body: #"{"error":"unauthorized"}"#
                )
            }
        } else {
            response = Self.httpResponse(status: "404 Not Found", body: "{}")
        }
        _ = response.withCString { ptr in
            Darwin.write(clientFD, ptr, strlen(ptr))
        }
    }

    private static func httpResponse(
        status: String,
        headers: [String] = [],
        body: String
    ) -> String {
        let extra = headers.isEmpty ? "" : headers.joined(separator: "\r\n") + "\r\n"
        return "HTTP/1.1 \(status)\r\nContent-Type: application/json\r\n\(extra)Content-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
    }
}
