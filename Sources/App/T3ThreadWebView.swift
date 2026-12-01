import AppKit
import Foundation
import GhosthubWorkspace
import SwiftUI
import WebKit

/// Hosts a single pinned T3 Code thread inside an isolated WKWebView backed by
/// Ghosthub's dedicated persistent WebKit data store.
@MainActor
final class T3ThreadWebViewModel: ObservableObject {
    enum LoadState: Equatable {
        case loading
        case ready
        case failed(String)
    }

    @Published private(set) var loadState: LoadState = .loading

    let selection: WorkspaceT3ThreadSelection
    let threadURL: URL
    let serverOrigin: String
    let title: String

    private(set) var webView: WKWebView?
    private var coordinator: NavigationCoordinator?
    private var loadTask: Task<Void, Never>?
    private var hasAttemptedRepair = false

    init(
        selection: WorkspaceT3ThreadSelection,
        threadURL: URL,
        serverOrigin: String,
        title: String
    ) {
        self.selection = selection
        self.threadURL = threadURL
        self.serverOrigin = serverOrigin
        self.title = title
    }

    func ensureLoaded() {
        if webView != nil, case .ready = loadState {
            return
        }
        startLoad(forceRepair: false)
    }

    func reload(forceRepair: Bool = false) {
        hasAttemptedRepair = forceRepair
        startLoad(forceRepair: forceRepair)
    }

    func shutdown() {
        loadTask?.cancel()
        loadTask = nil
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
        loadState = .loading
        // Create the WKWebView immediately so SwiftUI attaches it with a
        // real non-zero frame before the initial navigation starts.
        let view = ensureWebView()

        let origin = serverOrigin
        let targetURL = threadURL
        loadTask = Task { @MainActor [weak self] in
            do {
                _ = try await T3CodeSessionAuthStore.shared.ensureAuthenticated(
                    origin: origin,
                    forceRepair: forceRepair
                )
                guard self != nil, !Task.isCancelled else { return }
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
        configuration.websiteDataStore = T3CodeSessionAuthStore.sharedWebsiteDataStore()
        configuration.userContentController.addUserScript(Self.pinnedThreadUserScript())

        let view = WKWebView(frame: .zero, configuration: configuration)
        view.allowsMagnification = true

        let coordinator = NavigationCoordinator(
            serverOrigin: URL(string: serverOrigin),
            onFinish: { [weak self] in
                self?.loadState = .ready
            },
            onFail: { [weak self] message in
                self?.loadState = .failed(message)
            },
            onPairingRequired: { [weak self] in
                self?.handlePairingRedirect()
            }
        )
        view.navigationDelegate = coordinator
        view.uiDelegate = coordinator
        self.coordinator = coordinator
        webView = view
        return view
    }

    private func handlePairingRedirect() {
        guard !hasAttemptedRepair else {
            loadState = .failed("T3 Code session expired. Retry to pair again.")
            return
        }
        hasAttemptedRepair = true
        startLoad(forceRepair: true)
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
        private let serverOrigin: URL?
        private let onFinish: () -> Void
        private let onFail: (String) -> Void
        private let onPairingRequired: () -> Void

        init(
            serverOrigin: URL?,
            onFinish: @escaping () -> Void,
            onFail: @escaping (String) -> Void,
            onPairingRequired: @escaping () -> Void
        ) {
            self.serverOrigin = serverOrigin
            self.onFinish = onFinish
            self.onFail = onFail
            self.onPairingRequired = onPairingRequired
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            if let currentURL = webView.url, currentURL.path == "/pair" {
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
            guard let targetURL = navigationAction.request.url else {
                decisionHandler(.allow)
                return
            }
            if isSameOrigin(targetURL) {
                if targetURL.path == "/pair" {
                    decisionHandler(.cancel)
                    onPairingRequired()
                    return
                }
                decisionHandler(.allow)
                return
            }
            if let scheme = targetURL.scheme?.lowercased(),
               scheme == "http" || scheme == "https" {
                NSWorkspace.shared.open(targetURL)
                decisionHandler(.cancel)
                return
            }
            decisionHandler(.allow)
        }

        func webView(
            _ webView: WKWebView,
            createWebViewWith configuration: WKWebViewConfiguration,
            for navigationAction: WKNavigationAction,
            windowFeatures: WKWindowFeatures
        ) -> WKWebView? {
            if let targetURL = navigationAction.request.url {
                NSWorkspace.shared.open(targetURL)
            }
            return nil
        }

        private func isSameOrigin(_ url: URL) -> Bool {
            guard let serverOrigin else { return false }
            return url.scheme?.lowercased() == serverOrigin.scheme?.lowercased()
                && url.host?.lowercased() == serverOrigin.host?.lowercased()
                && url.port == serverOrigin.port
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
    }
}
