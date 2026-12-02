import AppKit
import Foundation
import GhosthubSettings
import GhosthubTerminalSupport
import GhosthubTransport
import GhosthubWorkspace
import SwiftUI
import WebKit

/// Pure navigation policy for embedded T3 Code thread webviews.
enum T3ThreadNavigationPolicy {
    enum Action: Equatable, Sendable {
        case allow
        case cancel
        case openExternal(URL)
        case triggerRepair
    }

    private static let externalBrowserSchemes: Set<String> = ["http", "https"]
    private static let allowedSubframeSchemes: Set<String> = [
        "http",
        "https",
        "about",
        "blob",
        "data",
    ]

    static func navigationDecision(
        targetURL: URL?,
        serverOrigin: URL?,
        isMainFrame: Bool,
        isLinkActivated: Bool
    ) -> Action {
        guard let targetURL else { return .cancel }
        guard let scheme = targetURL.scheme?.lowercased() else { return .cancel }

        if !isMainFrame {
            return allowedSubframeSchemes.contains(scheme) ? .allow : .cancel
        }

        if isSameOrigin(targetURL, serverOrigin: serverOrigin) {
            if targetURL.path == "/pair" {
                return .triggerRepair
            }
            return .allow
        }

        // Only open cross-origin http(s) URLs in the external browser when the
        // user explicitly clicked a link. Script redirects, meta refreshes,
        // and non-web schemes (file://, ssh://, vscode://, etc.) are blocked.
        if isLinkActivated, externalBrowserSchemes.contains(scheme) {
            return .openExternal(targetURL)
        }
        return .cancel
    }

    /// Popups are gated by WebKit's `javaScriptCanOpenWindowsAutomatically = false`
    /// user-gesture check, because T3 Code opens external and PR links via
    /// `window.open` (reported by WebKit as `.other`, not `.linkActivated`).
    /// Only `http` and `https` schemes may open in the default browser.
    static func popupDecision(
        targetURL: URL?
    ) -> Action {
        guard let targetURL,
              let scheme = targetURL.scheme?.lowercased(),
              externalBrowserSchemes.contains(scheme)
        else {
            return .cancel
        }
        return .openExternal(targetURL)
    }

    static func isPairingURL(_ url: URL?, serverOrigin: URL?) -> Bool {
        guard let url,
              isSameOrigin(url, serverOrigin: serverOrigin)
        else {
            return false
        }
        return url.path == "/pair"
    }

    static func isSameOrigin(_ url: URL, serverOrigin: URL?) -> Bool {
        guard let serverOrigin else { return false }
        return url.scheme?.lowercased() == serverOrigin.scheme?.lowercased()
            && url.host?.lowercased() == serverOrigin.host?.lowercased()
            && url.port == serverOrigin.port
    }
}

/// Decides which key equivalents Ghosthub owns so an embedded T3 Code webview
/// cannot steal Ghosthub window, tab, sidebar, or Command Palette shortcuts,
/// while keeping text editing and T3-native shortcuts inside the webview.
enum T3WebViewKeyRoutingPolicy {
    private static let textEditingFixedBindings: Set<ApplicationKeyBinding> = Set(
        ["cmd+z", "cmd+shift+z", "cmd+x", "cmd+c", "cmd+v", "cmd+a"]
            .map { try! ApplicationKeyBinding(parsing: $0) }
    )

    private static let reservedFixedBindings: Set<ApplicationKeyBinding> = Set(
        (ApplicationShortcutCatalog.fixedShortcuts
            + ApplicationShortcutCatalog.nativeTabFallbackShortcuts)
            .map(\.binding)
            .filter { !textEditingFixedBindings.contains($0) }
    )

    static func isReservedForGhosthub(
        flags: NSEvent.ModifierFlags,
        chars: String?,
        keyCode: UInt16,
        shortcuts: ResolvedApplicationShortcuts
    ) -> Bool {
        guard let binding = ApplicationKeyBinding(
            appKitModifierFlags: flags,
            charactersIgnoringModifiers: chars,
            keyCode: keyCode
        ) else {
            return false
        }

        if reservedFixedBindings.contains(binding) {
            return true
        }

        if let action = shortcuts.action(for: binding),
           ApplicationShortcutMenuModel.menuOwnedActions.contains(action) {
            return true
        }

        return false
    }
}

/// WKWebView subclass that yields Ghosthub's menu-owned and fixed app/window
/// key equivalents back to AppKit so `NSApp.mainMenu` and native tab shortcuts
/// always win over T3 Code's JavaScript keydown handlers.
final class T3ThreadWKWebView: WKWebView {
    private let shortcutsProvider: @MainActor () -> ResolvedApplicationShortcuts

    init(
        frame: CGRect,
        configuration: WKWebViewConfiguration,
        shortcutsProvider: @escaping @MainActor () -> ResolvedApplicationShortcuts = {
            SettingsStore.shared.shortcutPreferences.resolved
        }
    ) {
        self.shortcutsProvider = shortcutsProvider
        super.init(frame: frame, configuration: configuration)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override func performKeyEquivalent(with event: NSEvent) -> Bool {
        guard event.type == .keyDown else {
            return super.performKeyEquivalent(with: event)
        }
        if T3WebViewKeyRoutingPolicy.isReservedForGhosthub(
            flags: event.modifierFlags.intersection(.deviceIndependentFlagsMask),
            chars: event.charactersIgnoringModifiers?.lowercased(),
            keyCode: event.keyCode,
            shortcuts: shortcutsProvider()
        ) {
            return false
        }
        return super.performKeyEquivalent(with: event)
    }
}

/// Hosts a single pinned T3 Code thread inside an isolated WKWebView backed by
/// that host's dedicated persistent WebKit data store.
@MainActor
final class T3ThreadWebViewModel: ObservableObject {
    enum LoadState: Equatable {
        case loading
        case ready
        case failed(String)
    }

    typealias EndpointPreparer = @Sendable (_ forceRepair: Bool) async throws
        -> T3PreparedWebViewEndpoint
    typealias AppearancePayloadProvider = @MainActor () -> T3ResolvedAppearancePayload

    @Published private(set) var loadState: LoadState = .loading
    @Published private(set) var selection: WorkspaceT3ThreadSelection
    @Published private(set) var title: String

    let hostKey: String

    private let prepareEndpoint: EndpointPreparer
    private let appearancePayloadProvider: AppearancePayloadProvider

    private(set) var webView: WKWebView?
    private(set) var loadedOrigin: URL?
    private var coordinator: NavigationCoordinator?
    private var loadTask: Task<Void, Never>?
    private var hasStartedLoad = false
    private var hasAttemptedRepair = false
    private var hasAttemptedLoadRecovery = false
    private var lastLoadUsedFastPath = false

    init(
        selection: WorkspaceT3ThreadSelection,
        hostKey: String,
        commandHost: CommandHost,
        title: String,
        appearancePayloadProvider: @escaping AppearancePayloadProvider = {
            SettingsStore.shared.resolvedT3AppearancePayload
        }
    ) {
        self.selection = selection
        self.hostKey = hostKey
        self.title = title
        self.appearancePayloadProvider = appearancePayloadProvider
        prepareEndpoint = { forceRepair in
            try await T3CodeHostEndpointManager.shared.prepareWebViewLoad(
                hostKey: hostKey,
                on: commandHost,
                forceRepair: forceRepair
            )
        }
    }

    init(
        selection: WorkspaceT3ThreadSelection,
        hostKey: String,
        title: String,
        appearancePayloadProvider: @escaping AppearancePayloadProvider = {
            T3DesktopClientSettingsReader.resolvedPayload(
                preferences: T3AppearancePreferences(),
                interfaceAppearance: .system
            )
        },
        prepareEndpoint: @escaping EndpointPreparer
    ) {
        self.selection = selection
        self.hostKey = hostKey
        self.title = title
        self.appearancePayloadProvider = appearancePayloadProvider
        self.prepareEndpoint = prepareEndpoint
    }

    func ensureLoaded() {
        guard !hasStartedLoad else { return }
        startLoad(forceRepair: false)
    }

    /// Switches to another thread on the same host. When the T3 SPA is already
    /// booted and ready on the same origin, navigates client-side via
    /// `history.pushState` (triggering TanStack Router's push listener) so
    /// switching threads takes milliseconds with zero SPA reload.
    func navigate(
        to newSelection: WorkspaceT3ThreadSelection,
        title newTitle: String
    ) {
        let sameThread = selection == newSelection
        selection = newSelection
        title = newTitle

        if sameThread {
            ensureLoaded()
            return
        }

        guard loadState == .ready,
              loadTask == nil,
              let webView,
              let loadedOrigin,
              webView.url?.host?.lowercased() == loadedOrigin.host?.lowercased(),
              webView.url?.port == loadedOrigin.port,
              let encodedPath = T3ThreadSummary.encodedThreadPath(
                  environmentID: newSelection.environmentID,
                  threadID: newSelection.threadID
              ),
              let script = Self.spaNavigateScript(encodedPath: encodedPath)
        else {
            startLoad(forceRepair: false)
            return
        }

        webView.evaluateJavaScript(script) { [weak self] _, error in
            guard let self, error != nil else { return }
            Task { @MainActor [weak self] in
                guard let self, selection == newSelection else { return }
                startLoad(forceRepair: false)
            }
        }
    }

    private static func spaNavigateScript(encodedPath: String) -> String? {
        guard let jsonPathData = try? JSONEncoder().encode(encodedPath),
              let jsonPath = String(data: jsonPathData, encoding: .utf8)
        else {
            return nil
        }
        return """
        (() => {
          const next = \(jsonPath);
          if (window.location.pathname === next) return true;
          const current = (window.history.state && typeof window.history.state === "object")
            ? window.history.state
            : {};
          const nextIndex = typeof current.__TSR_index === "number"
            ? current.__TSR_index + 1
            : 1;
          window.history.pushState({ ...current, __TSR_index: nextIndex }, "", next);
          return true;
        })();
        """
    }

    func reload(forceRepair: Bool = false) {
        hasAttemptedRepair = forceRepair
        hasAttemptedLoadRecovery = forceRepair
        if let webView {
            installUserScripts(
                on: webView.configuration.userContentController,
                appearancePayload: appearancePayloadProvider()
            )
        }
        startLoad(forceRepair: forceRepair)
    }

    /// Updates the document-start scripts and live-applies T3 appearance
    /// settings to the active webview without reloading the SPA.
    func applyAppearance(_ payload: T3ResolvedAppearancePayload) {
        guard let webView else { return }
        installUserScripts(
            on: webView.configuration.userContentController,
            appearancePayload: payload
        )
        guard loadState == .ready,
              let scheme = webView.url?.scheme?.lowercased(),
              scheme == "http" || scheme == "https"
        else {
            return
        }
        let script = Self.appearanceApplyScript(
            for: payload,
            dispatchStorageEvents: true
        )
        webView.evaluateJavaScript(script) { _, _ in }
    }

    /// Automatically reloads the webview when a remote host's SSH tunnel
    /// reconnects on a new loopback port (for example, after laptop sleep or
    /// a network drop).
    func reconcileServerOrigin(_ origin: URL) {
        guard hasStartedLoad,
              loadTask == nil,
              let loadedOrigin,
              loadedOrigin != origin
        else {
            return
        }
        reload(forceRepair: false)
    }

    func shutdown() {
        loadTask?.cancel()
        loadTask = nil
        hasStartedLoad = false
        loadedOrigin = nil
        coordinator?.invalidate()
        if let webView {
            webView.stopLoading()
            webView.navigationDelegate = nil
            webView.uiDelegate = nil
        }
        webView = nil
        coordinator = nil
    }

    private func startLoad(forceRepair: Bool) {
        loadTask?.cancel()
        hasStartedLoad = true
        loadState = .loading
        // Create the WKWebView immediately so SwiftUI attaches it with a
        // real non-zero frame before the initial navigation starts.
        let view = ensureWebView()

        let prepare = prepareEndpoint
        let environmentID = selection.environmentID
        let threadID = selection.threadID

        loadTask = Task { @MainActor [weak self] in
            defer {
                if let self, !Task.isCancelled {
                    self.loadTask = nil
                }
            }
            do {
                let endpoint = try await prepare(forceRepair)
                guard let self, !Task.isCancelled else { return }
                let resolvedEnvironment = endpoint.environmentID.isEmpty
                    ? environmentID
                    : endpoint.environmentID
                guard let targetURL = T3ThreadSummary.threadURL(
                    origin: endpoint.origin,
                    environmentID: resolvedEnvironment,
                    threadID: threadID
                ) else {
                    loadState = .failed("Unable to build T3 Code thread URL.")
                    return
                }
                loadedOrigin = endpoint.origin
                lastLoadUsedFastPath = endpoint.usedFastPath
                coordinator?.updateServerOrigin(endpoint.origin)
                view.load(URLRequest(url: targetURL))
            } catch {
                guard let self, !Task.isCancelled else { return }
                loadState = .failed(error.localizedDescription)
            }
        }
    }

    private func ensureWebView() -> WKWebView {
        if let webView {
            return webView
        }
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = T3CodeHostEndpointManager.websiteDataStore(
            forHostKey: hostKey
        )
        // Enforce WebKit's user-gesture gate so background scripts cannot open
        // browser windows, while click-triggered `window.open` (such as PR
        // links in T3 Code) still reaches `createWebViewWith`.
        configuration.preferences.javaScriptCanOpenWindowsAutomatically = false
        installUserScripts(
            on: configuration.userContentController,
            appearancePayload: appearancePayloadProvider()
        )

        let view = T3ThreadWKWebView(frame: .zero, configuration: configuration)
        view.allowsMagnification = true

        let coordinator = NavigationCoordinator(
            onFinish: { [weak self] in
                self?.hasAttemptedRepair = false
                self?.hasAttemptedLoadRecovery = false
                self?.loadState = .ready
            },
            onFail: { [weak self] message in
                guard let self else { return }
                if lastLoadUsedFastPath, !hasAttemptedLoadRecovery, loadTask == nil {
                    hasAttemptedLoadRecovery = true
                    startLoad(forceRepair: true)
                    return
                }
                loadState = .failed(message)
            },
            onPairingRequired: { [weak self] in
                self?.handlePairingRedirect()
            }
        )
        coordinator.observeURL(of: view)
        view.navigationDelegate = coordinator
        view.uiDelegate = coordinator
        self.coordinator = coordinator
        webView = view
        return view
    }

    private func handlePairingRedirect() {
        // Ignore duplicate KVO/didFinish callbacks while a repair load is already running.
        guard loadTask == nil else { return }
        guard !hasAttemptedRepair else {
            loadState = .failed("T3 Code session expired. Retry to pair again.")
            return
        }
        hasAttemptedRepair = true
        startLoad(forceRepair: true)
    }

    private func installUserScripts(
        on controller: WKUserContentController,
        appearancePayload: T3ResolvedAppearancePayload
    ) {
        controller.removeAllUserScripts()
        controller.addUserScript(Self.pinnedThreadUserScript())
        controller.addUserScript(
            WKUserScript(
                source: Self.appearanceApplyScript(
                    for: appearancePayload,
                    dispatchStorageEvents: false
                ),
                injectionTime: .atDocumentStart,
                forMainFrameOnly: true
            )
        )
    }

    static func appearanceApplyScript(
        for payload: T3ResolvedAppearancePayload,
        dispatchStorageEvents: Bool
    ) -> String {
        let modeJSON: String
        if let data = try? JSONEncoder().encode(payload.appearanceMode),
           let encoded = String(data: data, encoding: .utf8) {
            modeJSON = encoded
        } else {
            modeJSON = "\"system\""
        }
        let dispatchLiteral = dispatchStorageEvents ? "true" : "false"
        return """
        (() => {
          try {
            const patch = \(payload.clientSettingsPatchJSON);
            const mode = \(modeJSON);
            const settingsKey = "t3code:client-settings:v1";
            let current = {};
            try {
              const raw = window.localStorage.getItem(settingsKey);
              if (raw) {
                const parsed = JSON.parse(raw);
                if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
                  current = parsed;
                }
              }
            } catch {}
            const nextSettings = JSON.stringify({ ...current, ...patch });
            window.localStorage.setItem(settingsKey, nextSettings);

            const modeKey = "t3code:theme-appearance-mode";
            const followKey = "t3code:theme-follow-system";
            const themeKey = "t3code:theme";
            window.localStorage.setItem(modeKey, mode);
            window.localStorage.setItem(followKey, mode === "system" ? "true" : "false");
            const existingTheme = window.localStorage.getItem(themeKey);
            if (!existingTheme || existingTheme === "system" || existingTheme === "light" || existingTheme === "dark") {
              window.localStorage.setItem(themeKey, mode);
            }

            if (\(dispatchLiteral)) {
              window.dispatchEvent(new StorageEvent("storage", {
                key: settingsKey,
                newValue: nextSettings
              }));
              window.dispatchEvent(new StorageEvent("storage", {
                key: modeKey,
                newValue: mode
              }));
            }
          } catch {}
        })();
        """
    }

    /// Keeps T3 Code's left sidebar collapsed and hides only its sidebar chrome
    /// so Ghosthub shows the thread and its metadata/PR status card directly.
    private static func pinnedThreadUserScript() -> WKUserScript {
        let source = """
        (() => {
          try {
            localStorage.setItem("chat_thread_sidebar_open", "false");
          } catch {}
          const installStyle = () => {
            if (document.getElementById("ghosthub-t3-pinned-style")) return;
            const style = document.createElement("style");
            style.id = "ghosthub-t3-pinned-style";
            style.textContent = `
              [data-slot="sidebar"],
              [data-slot="sidebar-rail"],
              [data-sidebar="trigger"] {
                display: none !important;
              }
            `;
            (document.head || document.documentElement).appendChild(style);
          };
          if (document.documentElement) {
            installStyle();
          } else {
            document.addEventListener("DOMContentLoaded", installStyle, { once: true });
          }
        })();
        """
        return WKUserScript(
            source: source,
            injectionTime: .atDocumentStart,
            forMainFrameOnly: true
        )
    }

    @MainActor
    private final class NavigationCoordinator: NSObject, WKNavigationDelegate, WKUIDelegate {
        private var serverOrigin: URL?
        private var urlObservation: NSKeyValueObservation?
        private let onFinish: () -> Void
        private let onFail: (String) -> Void
        private let onPairingRequired: () -> Void

        init(
            serverOrigin: URL? = nil,
            onFinish: @escaping () -> Void,
            onFail: @escaping (String) -> Void,
            onPairingRequired: @escaping () -> Void
        ) {
            self.serverOrigin = serverOrigin
            self.onFinish = onFinish
            self.onFail = onFail
            self.onPairingRequired = onPairingRequired
        }

        func observeURL(of webView: WKWebView) {
            urlObservation?.invalidate()
            // TanStack Router redirects unauthenticated sessions via
            // `history.replaceState("/pair")`, which does not fire
            // WKNavigationDelegate methods; KVO on `webView.url` catches it.
            urlObservation = webView.observe(\.url, options: [.new]) { [weak self] view, _ in
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    if T3ThreadNavigationPolicy.isPairingURL(
                        view.url,
                        serverOrigin: serverOrigin
                    ) {
                        onPairingRequired()
                    }
                }
            }
        }

        func invalidate() {
            urlObservation?.invalidate()
            urlObservation = nil
        }

        func updateServerOrigin(_ origin: URL) {
            serverOrigin = origin
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            if T3ThreadNavigationPolicy.isPairingURL(webView.url, serverOrigin: serverOrigin) {
                onPairingRequired()
                return
            }
            onFinish()
        }

        func webView(
            _ webView: WKWebView,
            didFail navigation: WKNavigation!,
            withError error: Error
        ) {
            handleError(error)
        }

        func webView(
            _ webView: WKWebView,
            didFailProvisionalNavigation navigation: WKNavigation!,
            withError error: Error
        ) {
            handleError(error)
        }

        func webView(
            _ webView: WKWebView,
            decidePolicyFor navigationAction: WKNavigationAction,
            decisionHandler: @escaping @MainActor (WKNavigationActionPolicy) -> Void
        ) {
            let isMainFrame = navigationAction.targetFrame?.isMainFrame ?? true
            let isLinkActivated = navigationAction.navigationType == .linkActivated
            let decision = T3ThreadNavigationPolicy.navigationDecision(
                targetURL: navigationAction.request.url,
                serverOrigin: serverOrigin,
                isMainFrame: isMainFrame,
                isLinkActivated: isLinkActivated
            )
            switch decision {
            case .allow:
                decisionHandler(.allow)
            case .cancel:
                decisionHandler(.cancel)
            case let .openExternal(url):
                NSWorkspace.shared.open(url)
                decisionHandler(.cancel)
            case .triggerRepair:
                decisionHandler(.cancel)
                onPairingRequired()
            }
        }

        func webView(
            _ webView: WKWebView,
            createWebViewWith configuration: WKWebViewConfiguration,
            for navigationAction: WKNavigationAction,
            windowFeatures: WKWindowFeatures
        ) -> WKWebView? {
            let decision = T3ThreadNavigationPolicy.popupDecision(
                targetURL: navigationAction.request.url
            )
            if case let .openExternal(url) = decision {
                NSWorkspace.shared.open(url)
            }
            return nil
        }

        private func handleError(_ error: Error) {
            let nsError = error as NSError
            if nsError.domain == NSURLErrorDomain, nsError.code == NSURLErrorCancelled {
                return
            }
            if nsError.domain == "WebKitErrorDomain", nsError.code == 102 {
                return
            }
            onFail(error.localizedDescription)
        }
    }
}

private struct T3ThreadWebViewContainer: NSViewRepresentable {
    let webView: WKWebView

    func makeNSView(context: Context) -> NSView {
        let host = NSView(frame: .zero)
        attach(webView, to: host)
        return host
    }

    func updateNSView(_ nsView: NSView, context: Context) {
        if webView.superview !== nsView {
            for subview in nsView.subviews where subview !== webView {
                subview.removeFromSuperview()
            }
            attach(webView, to: nsView)
        }
    }

    private func attach(_ webView: WKWebView, to container: NSView) {
        webView.removeFromSuperview()
        webView.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(webView)
        NSLayoutConstraint.activate([
            webView.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            webView.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            webView.topAnchor.constraint(equalTo: container.topAnchor),
            webView.bottomAnchor.constraint(equalTo: container.bottomAnchor),
        ])
    }
}

struct T3ThreadWebView: View {
    @ObservedObject var model: T3ThreadWebViewModel

    var body: some View {
        ZStack {
            if let webView = model.webView {
                T3ThreadWebViewContainer(webView: webView)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            switch model.loadState {
            case .ready:
                EmptyView()
            case .loading:
                ProgressView()
                    .controlSize(.regular)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            case let .failed(message):
                ContentUnavailableView {
                    Label("T3 Code unavailable", systemImage: "exclamationmark.triangle")
                } description: {
                    Text(message)
                } actions: {
                    Button("Retry") {
                        model.reload(forceRepair: true)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(.windowBackground)
            }
        }
        .onAppear {
            model.ensureLoaded()
        }
        .task(id: model.hostKey) {
            model.ensureLoaded()
        }
    }
}
