import Foundation
import WebKit

/// Browser-side defense in depth. The loopback listener independently serves
/// only these files and exposes no Apple request proxy.
enum SAPPagePolicy {
    static let resourceNames: Set<String> = [
        "index.html", "sap-webview.js", "sap-signer.js", "wasm_exec.js", "unicorn_x86.js",
        "sap.wasm", "libCoreADI.so", "libstoreservicescore.so"
    ]

    static func responseHeaders(resource: String) -> [String: String] {
        // A dedicated Worker starts from the bundled signer script. Its own
        // response policy denies subworkers; the page policy can start it.
        let workers = resource == "index.html" ? "'self'" : "'none'"
        return [
            "Content-Security-Policy": "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; frame-src 'none'; worker-src \(workers); form-action 'none'; base-uri 'none'",
            "X-Content-Type-Options": "nosniff",
            "X-DNS-Prefetch-Control": "off",
            "Referrer-Policy": "no-referrer"
        ]
    }

    static func ruleSource(base: URL) throws -> String {
        let parts = base.path.split(separator: "/")
        guard base.scheme == "http", base.host == "127.0.0.1",
              let port = base.port, parts.count == 1, UUID(uuidString: String(parts[0])) != nil else {
            throw URLError(.badURL)
        }
        let prefix = "^http://127[.]0[.]0[.]1:\(port)/\(parts[0])/runtime/"
        let rules: [[String: [String: Any]]] = [
            ["trigger": ["url-filter": ".*"], "action": ["type": "block"]],
            ["trigger": ["url-filter": prefix, "url-filter-is-case-sensitive": true],
             "action": ["type": "ignore-previous-rules"]]
        ]
        return String(decoding: try JSONSerialization.data(withJSONObject: rules), as: UTF8.self)
    }

    @MainActor
    static func install(on controller: WKUserContentController, base: URL) async throws {
        guard let store = WKContentRuleListStore.default() else { throw URLError(.cannotLoadFromNetwork) }
        let source = try ruleSource(base: base)
        let rules: WKContentRuleList = try await withCheckedThrowingContinuation { continuation in
            store.compileContentRuleList(forIdentifier: "iPadn.SAPRuntime.v1", encodedContentRuleList: source) { rules, error in
                if let rules { continuation.resume(returning: rules) }
                else { continuation.resume(throwing: error ?? URLError(.cannotLoadFromNetwork)) }
            }
        }
        controller.add(rules)
    }
}
