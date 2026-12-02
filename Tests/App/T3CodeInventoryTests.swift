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
            websiteDataStoreProvider: { .nonPersistent() },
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
        #expect(model.webView?.configuration.preferences
            .javaScriptCanOpenWindowsAutomatically == false)
        try await Task.sleep(for: .milliseconds(160))
        #expect(counter.count == 1)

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
            websiteDataStoreProvider: { .nonPersistent() },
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
                    await store.saveCookie(cookie, forHostKey: "ssh:host-\(idx).example")
                }
            }
            try await group.waitForAll()
        }

        let attrs = try FileManager.default.attributesOfItem(
            atPath: tempDir.appendingPathComponent("t3-sessions.json").path
        )
        #expect((attrs[.posixPermissions] as? NSNumber)?.intValue == 0o600)

        // Loading against new ephemeral tunnel ports preserves every host's cookie.
        for idx in 1 ... 4 {
            let loaded = await store.loadCookie(
                forHostKey: "ssh:host-\(idx).example",
                originURL: URL(string: "http://127.0.0.1:\(54000 + idx)")!
            )
            #expect(loaded?.value == "token-host-\(idx)")
        }

        // Expired cookies are ignored.
        let expired = try #require(HTTPCookie(properties: [
            .name: "t3_session_3773_same",
            .value: "stale",
            .domain: "127.0.0.1",
            .path: "/",
            .expires: Date().addingTimeInterval(-60),
        ]))
        await store.saveCookie(expired, forHostKey: "ssh:host-1.example")
        #expect(
            await store.loadCookie(
                forHostKey: "ssh:host-1.example",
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
            websiteDataStoreProvider: { .nonPersistent() }
        ) { _ in
            let attempt = callCounter.next()
            let port = attempt == 1 ? 45001 : 45002
            return T3PreparedWebViewEndpoint(
                origin: URL(string: "http://127.0.0.1:\(port)")!,
                dataStoreIdentifier: T3CodeHostDataStoreIdentifier
                    .uuid(forHostKey: "remote-reconnect"),
                environmentID: "env-1"
            )
        }
        defer { model.shutdown() }

        model.ensureLoaded()
        try await Task.sleep(for: .milliseconds(80))
        #expect(callCounter.count == 1)
        #expect(model.loadedOrigin?.absoluteString == "http://127.0.0.1:45001")

        model.reconcileServerOrigin(URL(string: "http://127.0.0.1:45001")!)
        try await Task.sleep(for: .milliseconds(50))
        #expect(callCounter.count == 1)

        model.reconcileServerOrigin(URL(string: "http://127.0.0.1:45002")!)
        try await Task.sleep(for: .milliseconds(80))
        #expect(callCounter.count == 2)
        #expect(model.loadedOrigin?.absoluteString == "http://127.0.0.1:45002")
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
            websiteDataStoreProvider: { .nonPersistent() }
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
            websiteDataStoreProvider: { .nonPersistent() }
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
              const s = JSON.parse(localStorage.getItem("t3code:client-settings:v1") || "{}");
              window.__ghosthubStorageKeys = [];
              window.addEventListener("storage", (e) => {
                window.__ghosthubStorageKeys.push(e.key);
              });
              // Preserve an unrelated key inside client-settings to prove merge semantics.
              localStorage.setItem("t3code:client-settings:v1", JSON.stringify({ ...s, customKeep: "yes" }));
              return {
                chatWidth: s.chatWidth,
                fontSizeInterface: s.fontSizeInterface,
                mode: localStorage.getItem("t3code:theme-appearance-mode"),
                followSystem: localStorage.getItem("t3code:theme-follow-system")
              };
            })();
            """
        ) as? [String: Any]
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

        // Verify the WKWebView subclass actually returns false from performKeyEquivalent for Cmd-B
        // and Cmd-N.
        let webView = T3ThreadWKWebView(
            frame: .zero,
            configuration: WKWebViewConfiguration(),
            shortcutsProvider: { defaults }
        )
        let cmdB = try #require(NSEvent.keyEvent(
            with: .keyDown,
            location: .zero,
            modifierFlags: [.command],
            timestamp: 0,
            windowNumber: 0,
            context: nil,
            characters: "b",
            charactersIgnoringModifiers: "b",
            isARepeat: false,
            keyCode: 11
        ))
        let cmdN = try #require(NSEvent.keyEvent(
            with: .keyDown,
            location: .zero,
            modifierFlags: [.command],
            timestamp: 0,
            windowNumber: 0,
            context: nil,
            characters: "n",
            charactersIgnoringModifiers: "n",
            isARepeat: false,
            keyCode: 45
        ))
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
            websiteDataStoreProvider: { .nonPersistent() },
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
            websiteDataStoreProvider: { .nonPersistent() }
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
            websiteDataStoreProvider: { .nonPersistent() }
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
    private var requestCount = 0

    var totalRequests: Int {
        lock.withLock { requestCount }
    }

    convenience init(redirectFirstRequestToPair: Bool = true) throws {
        try self.init(mode: redirectFirstRequestToPair ? .redirectFirstRequestToPair : .normalSPA)
    }

    init(mode: Mode) throws {
        self.mode = mode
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
                var buffer = [UInt8](repeating: 0, count: 4096)
                _ = Darwin.read(clientFD, &buffer, buffer.count)

                let count = lock.withLock { () -> Int in
                    self.requestCount += 1
                    return self.requestCount
                }
                let body = switch mode {
                case .redirectFirstRequestToPair where count == 1:
                    "<!doctype html><html><body><script>history.replaceState(null,'','/pair');</script></body></html>"
                case .alwaysDelayedRedirectToPair:
                    "<!doctype html><html><body><main>booting</main><script>setTimeout(() => history.replaceState(null,'','/pair'), 60);</script></body></html>"
                default:
                    """
                    <!doctype html><html><body><main></main><script>
                    const render = () => { document.querySelector('main').textContent = location.pathname; };
                    const origPush = history.pushState.bind(history);
                    history.pushState = function(s, t, u) { origPush(s, t, u); render(); };
                    render();
                    </script></body></html>
                    """
                }
                let response = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
                _ = response.withCString { ptr in
                    Darwin.write(clientFD, ptr, strlen(ptr))
                }
                Darwin.close(clientFD)
            }
        }
    }
}
