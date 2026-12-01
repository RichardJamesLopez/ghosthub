import Foundation
import GhosthubUI
import GhosthubWorkspace
import Testing
@testable import GhosthubApp

@Suite("T3 Code inventory and thread hosting")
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

    @Test("Allows only loopback origins for local T3 Code auth")
    func loopbackOriginValidation() {
        #expect(T3CodeSessionAuthStore.isLoopbackOrigin(URL(string: "http://127.0.0.1:3773")!))
        #expect(T3CodeSessionAuthStore.isLoopbackOrigin(URL(string: "http://localhost:3773")!))
        #expect(T3CodeSessionAuthStore.isLoopbackOrigin(URL(string: "http://[::1]:3773")!))
        #expect(!T3CodeSessionAuthStore.isLoopbackOrigin(URL(string: "http://192.0.2.10:3773")!))
        #expect(!T3CodeSessionAuthStore.isLoopbackOrigin(URL(string: "https://example.com")!))
        #expect(!T3CodeSessionAuthStore.isLoopbackOrigin(URL(string: "file:///tmp/index.html")!))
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
        #expect(parsed[2].pullRequestCount == 1)
        #expect(parsed[2].isSettled)
        #expect(parsed[2].detail == "project-a · 1 PR · settled")
        #expect(parsed[0].threadURL?.absoluteString == "http://127.0.0.1:3773/env-1/pinned-1")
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
