import Foundation
import WebKit
import Combine
import CryptoKit
import UIKit

/// Redacted local signing runtime failure. Carries only fixed safe ASCII tokens
/// and integer stage/status codes—never raw URLs, credentials, or arbitrary JS strings.
enum SAPRuntimeError: Error, LocalizedError, Equatable {
    case jsFailure(stage: Int, token: String)
    case emptyResult
    case webProcessTerminated
    case loadTimeout
    case executionTimeout

    var diagnosticCode: String {
        switch self {
        case .jsFailure(let stage, let token): return "error=sap-\(token); sap_stage=\(stage)"
        case .emptyResult: return "error=sap-empty-result"
        case .webProcessTerminated: return "error=sap-web-terminated"
        case .loadTimeout: return "error=sap-load-timeout"
        case .executionTimeout: return "error=sap-exec-timeout"
        }
    }

    var errorDescription: String? {
        switch self {
        case .jsFailure: return AppText.text("验证未完成，请检查网络后重试")
        case .emptyResult: return AppText.text("验证结果为空，请重试")
        case .webProcessTerminated: return AppText.text("验证意外中断，请重试")
        case .loadTimeout: return AppText.text("本地验证环境加载超时，请重试。")
        case .executionTimeout: return AppText.text("验证已超过 3 分钟，已停止本次操作。请保持应用在前台后重试。")
        }
    }

    static func classify(_ error: Error, stage: Int) -> SAPRuntimeError {
        if let existing = error as? SAPRuntimeError { return existing }
        let ns = error as NSError
        let raw = [
            ns.userInfo["WKJavaScriptExceptionMessage"] as? String,
            ns.localizedDescription
        ].compactMap { $0 }.joined(separator: " ").lowercased()
        let token: String
        if raw.contains("setup certificate") { token = "cert-fetch" }
        else if raw.contains("sap setup request failed") { token = "setup-http" }
        else if raw.contains("load sap wasm failed") { token = "wasm-fetch" }
        else if raw.contains("sap wasm initialization timed out") { token = "wasm-timeout" }
        else if raw.contains("unicorn") { token = "unicorn" }
        else if raw.contains("go wasm runtime") { token = "go-runtime" }
        else if raw.contains("load script failed") { token = "script-load" }
        else if raw.contains("out of memory") || raw.contains("wasm memory") || raw.contains("heap") { token = "oom" }
        else if raw.contains("compileerror") || raw.contains("linkerror") || raw.contains("webassembly") { token = "wasm-runtime" }
        else if raw.contains("typeerror") { token = "js-type" }
        else if raw.contains("rangeerror") { token = "js-range" }
        else if raw.contains("syntaxerror") { token = "js-syntax" }
        else if raw.contains("referenceerror") { token = "js-ref" }
        else if raw.contains("failed to fetch") || raw.contains("load failed") || raw.contains("networkerror") { token = "fetch" }
        else if ns.domain == "WKErrorDomain" || ns.domain == "WebKitErrorDomain" { token = "wk-\(ns.code)" }
        else if ns.domain == NSURLErrorDomain { token = "url-\(ns.code)" }
        else { token = "js-\(ns.code)" }
        return .jsFailure(stage: stage, token: token)
    }
}

@MainActor
final class SAPSigner: NSObject, ObservableObject, WKNavigationDelegate, WKScriptMessageHandler {
    @Published private(set) var isPresented = false
    @Published private(set) var webView: WKWebView?
    @Published private(set) var title = AppText.text("正在验证请求")
    @Published private(set) var stage = AppText.text("准备本地环境")
    @Published private(set) var stageIndex = 0
    @Published private(set) var startedAt = Date()
    let server = LoopbackServer(servesSAPRuntime: true)
    private var operationID: UUID?
    private var navigation: CheckedContinuation<Void, Error>?
    private var initialPage: URL?
    private var evaluation: CheckedContinuation<String, Error>?
    private var timeout: Task<Void, Never>?
    private var terminalError: Error?
    private var signatureCache: [String: String] = [:]
    private var kbCache: [String: String] = [:]
    private var storeProofRecords: [String: StoreProofRecord]?
    private var cacheRevision = UUID()
    private var reusableWebView: WKWebView?
    private var reusableBase: URL?
    private var idleTimeout: Task<Void, Never>?
    private var memoryObserver: AnyCancellable?

    /// Set around work the user is waiting for (getting an app, signing in).
    /// It goes ahead of background work such as reading version details.
    @TaskLocal static var userInitiated = false
    private struct Waiter {
        let id: UUID
        let urgent: Bool
        let continuation: CheckedContinuation<Void, Error>
    }
    /// Operations waiting for the runtime, served urgent first, then in order.
    private var waiters: [Waiter] = []
    /// How long an idle runtime is kept. Loading it again takes seconds.
    private static let idleKeepSeconds: UInt64 = 300

    override init() {
        super.init()
        memoryObserver = Publishers.Merge(
            NotificationCenter.default.publisher(for: UIApplication.didReceiveMemoryWarningNotification),
            NotificationCenter.default.publisher(for: UIApplication.didEnterBackgroundNotification))
            .sink { [weak self] _ in
                Task { @MainActor in
                    guard let self else { return }
                    self.discardIdleRuntime()
                    if self.operationID == nil && self.waiters.isEmpty {
                        await self.server.reset()
                    }
                }
            }
    }

    func sign(_ data: Data, guid: String, useCache: Bool, cacheSignature: Bool = true) async throws -> String {
        let key = guid + SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        try Task.checkCancellation()
        if useCache, cacheSignature, let cached = signatureCache[key] { return cached }
        let revision = cacheRevision
        // A view that receives the request body is discarded. It cannot carry
        // credentials into a later operation that obtains Apple handshake data.
        let result = try await executeOperation(title: AppText.text("验证请求"), reuseRuntime: false) { evaluate in
            let certificate = try await self.appleHandshake(.certificate)
            let setup = try await evaluate("reportStage(1); return await sapPrepare(guid, certificate);",
                                           ["guid": guid, "certificate": certificate.base64EncodedString()])
            let reply = try await self.appleHandshake(.sapSetup, body: try Self.handshakeBytes(setup))
            _ = try await evaluate("return await sapFinish(reply);", ["reply": reply.base64EncodedString()])
            return try await evaluate("""
                try { reportStage(2); return await sapSign(body); }
                finally { await sapClose(); }
                """, ["body": data.base64EncodedString()])
        }
        guard let signature = Data(base64Encoded: result), !signature.isEmpty,
              signature.base64EncodedString() == result else {
            throw ToolError.message(AppText.text("验证组件返回了无效的签名"))
        }
        if useCache, cacheSignature, revision == cacheRevision {
            if signatureCache.count >= 128 { signatureCache.removeAll() }
            signatureCache[key] = result
        }
        return result
    }

    func kbsync(guid: String, dsid: String, useCache: Bool) async throws -> String {
        guard guid.count == 12, guid.allSatisfy(\.isHexDigit), let value = UInt64(dsid), value > 0 else {
            throw ToolError.message(AppText.text("设备标识或账号标识无效，请重新登录"))
        }
        try Task.checkCancellation()
        let key = guid + ":" + dsid
        if useCache, let cached = kbCache[key] { return cached }
        let revision = cacheRevision
        let result = try await execute(title: AppText.text("准备下载"), script: """
            reportStage(1);
            await loadSapSigner();
            reportStage(2);
            return await sapGenerateKBSync(guid, dsid);
            """, arguments: ["guid": guid, "dsid": dsid], reuseRuntime: useCache)
        if useCache, revision == cacheRevision { kbCache[key] = result }
        return result
    }

    private struct StoreStatePayload: Codable {
        var identifier: String
        var files: [String: String]
    }

    private struct StoreProofPayload: Decodable {
        var provisioned: Bool
        var headers: [String: String]?
        var state: StoreStatePayload
    }

    private static func normalizedStoreGUID(_ guid: String) throws -> String {
        let cleaned = guid.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: ":", with: "")
            .uppercased()
        guard cleaned.count == 12, cleaned.allSatisfy({ $0.isASCII && $0.isHexDigit }) else {
            throw ToolError.message(AppText.text("设备标识无效，请检查专业模式设置"))
        }
        return cleaned
    }

    private static func derivedStoreIdentifier(guid: String) -> String {
        let digest = SHA256.hash(data: Data(("iPadn-store-id:" + guid).utf8))
        return digest.prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    private static func randomStoreIdentifier() -> String {
        (0..<8).map { _ in String(format: "%02x", UInt8.random(in: 0...255)) }.joined()
    }

    private func currentStoreRecords() -> [String: StoreProofRecord] {
        if let loaded = storeProofRecords { return loaded }
        let loaded = StoreProofStore.load()
        storeProofRecords = loaded
        return loaded
    }

    private func record(for normalizedGUID: String) -> StoreProofRecord {
        if let existing = currentStoreRecords()[normalizedGUID],
           existing.identifier.count == 16,
           existing.identifier.allSatisfy({ $0.isASCII && $0.isHexDigit }) {
            return existing
        }
        return StoreProofRecord(identifier: Self.derivedStoreIdentifier(guid: normalizedGUID), files: [:])
    }

    private func saveRecord(_ record: StoreProofRecord, for normalizedGUID: String) {
        var all = currentStoreRecords()
        var updated = record
        updated.updatedAt = Date()
        all[normalizedGUID] = updated
        storeProofRecords = all
        StoreProofStore.save(all)
    }

    func restoreStoreProofRecords(_ imported: [String: StoreProofRecord], preferImported: Bool) {
        var merged = currentStoreRecords()
        for (rawKey, record) in imported {
            let key = AccountBackupService.normalizedDeviceGUID(rawKey) ?? rawKey.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            guard !key.isEmpty, !record.identifier.isEmpty else { continue }
            if let existing = merged[key], !preferImported, existing.updatedAt > record.updatedAt {
                continue
            }
            merged[key] = record
        }
        storeProofRecords = merged
        StoreProofStore.save(merged)
        clearCache()
    }

    func storeProofHeaders(guid: String, useCache: Bool) async throws -> [String: String]? {
        let normalized = try Self.normalizedStoreGUID(guid)
        try Task.checkCancellation()
        let existing = record(for: normalized)
        guard !existing.files.isEmpty else { return nil }
        let stateData = try JSONEncoder().encode(StoreStatePayload(identifier: existing.identifier, files: existing.files))
        guard let stateJSON = String(data: stateData, encoding: .utf8) else { return nil }
        let output = try await execute(title: AppText.text("验证设备"), script: """
            reportStage(1);
            reportStage(2);
            return await sapStoreProofHeaders(state);
            """, arguments: ["state": stateJSON], reuseRuntime: useCache)
        let payload = try JSONDecoder().decode(StoreProofPayload.self, from: Data(output.utf8))
        if payload.state.identifier != existing.identifier || payload.state.files != existing.files {
            saveRecord(StoreProofRecord(identifier: payload.state.identifier, files: payload.state.files), for: normalized)
        }
        guard payload.provisioned,
              let headers = payload.headers,
              let otp = headers["X-Apple-AMD"], !otp.isEmpty,
              let mid = headers["X-Apple-AMD-M"], !mid.isEmpty else {
            return nil
        }
        return ["X-Apple-AMD": otp, "X-Apple-AMD-M": mid]
    }

    func provisionStoreProof(challenge: String, guid: String, useCache: Bool) async throws -> [String: String] {
        let normalized = try Self.normalizedStoreGUID(guid)
        guard !challenge.isEmpty else { throw ToolError.message(AppText.text("设备验证参数无效，请稍后重试")) }
        try Task.checkCancellation()
        let current = record(for: normalized)
        let stateData = try JSONEncoder().encode(StoreStatePayload(identifier: current.identifier, files: current.files))
        guard let stateJSON = String(data: stateData, encoding: .utf8) else {
            throw ToolError.message(AppText.text("设备验证状态编码失败"))
        }
        let output = try await executeOperation(title: AppText.text("验证设备"), reuseRuntime: useCache) { evaluate in
            let clientData = try await evaluate("""
                reportStage(1);
                return await sapStorePrepareProvision(state, challenge, guid);
                """, ["state": stateJSON, "challenge": challenge, "guid": normalized])
            _ = try Self.handshakeBytes(clientData)
            let body = try HTTPClient.encodePlist(["clientData": clientData, "guid": normalized])
            let reply = try await self.appleHandshake(.storeProvision, body: body)
            let plist = try ApplePropertyList.dictionary(reply)
            let protocolFields = (plist["Protocol"] as? [String: Any]) ?? plist
            guard let setting = Self.proofField(protocolFields["settingInfo"]),
                  let key = Self.proofField(protocolFields["transportKey"]) else {
                throw ToolError.message(AppText.text("设备验证响应缺少必要字段"))
            }
            return try await evaluate("reportStage(2); return await sapStoreFinishProvision(setting, key);",
                                      ["setting": setting, "key": key])
        }
        let payload = try JSONDecoder().decode(StoreProofPayload.self, from: Data(output.utf8))
        guard payload.provisioned,
              let headers = payload.headers,
              let otp = headers["X-Apple-AMD"], !otp.isEmpty,
              let mid = headers["X-Apple-AMD-M"], !mid.isEmpty else {
            throw ToolError.message(AppText.text("设备验证未完成，请稍后重试"))
        }
        saveRecord(StoreProofRecord(identifier: payload.state.identifier, files: payload.state.files), for: normalized)
        return ["X-Apple-AMD": otp, "X-Apple-AMD-M": mid]
    }

    func resetStoreProof(guid: String) {
        guard let normalized = try? Self.normalizedStoreGUID(guid) else { return }
        saveRecord(StoreProofRecord(identifier: Self.randomStoreIdentifier(), files: [:]), for: normalized)
    }

    private enum AppleHandshake: String {
        case certificate = "https://s.mzstatic.com/sap/setupCert.plist"
        case sapSetup = "https://fpinit.itunes.apple.com/v1/signSapSetup/legacy"
        case storeProvision = "https://auth.itunes.apple.com/auth/v1/otp/1.5/finish"
    }

    private static func handshakeBytes(_ encoded: String) throws -> Data {
        guard let bytes = Data(base64Encoded: encoded), !bytes.isEmpty, bytes.count <= 1024 * 1024 else {
            throw ToolError.message(AppText.text("验证组件返回了无效的握手数据"))
        }
        return bytes
    }

    private static func proofField(_ value: Any?) -> String? {
        (value as? String) ?? (value as? Data)?.base64EncodedString()
    }

    private func appleHandshake(_ endpoint: AppleHandshake, body: Data? = nil) async throws -> Data {
        guard let id = operationID else { throw CancellationError() }
        try checkActive(id)
        let isStore = endpoint == .storeProvision
        let (bytes, response) = try await HTTPClient.shared.request(
            URL(string: endpoint.rawValue)!,
            method: endpoint == .certificate ? "GET" : "POST",
            body: body,
            headers: isStore ? ["Content-Type": "application/x-apple-plist", "Accept": "*/*"]
                             : ["Content-Type": "application/x-plist"],
            allowRedirects: false, timeoutInterval: 20
        )
        try checkActive(id)
        let accepted = isStore ? response.statusCode == 200 : (200..<300).contains(response.statusCode)
        guard accepted, !bytes.isEmpty else { throw HTTPStatusError(code: response.statusCode) }
        if isStore, bytes.count > 1024 * 1024 { throw ToolError.message(AppText.text("设备验证响应过大")) }
        return bytes
    }

    private enum RuntimeRetry: Error { case coldStart }
    private typealias Evaluation = @MainActor (String, [String: Any]) async throws -> String
    private typealias RuntimeOperation = @MainActor (Evaluation) async throws -> String

    func execute(title: String, script: String, arguments: [String: Any], timeoutSeconds: UInt64 = 180, reuseRuntime: Bool = true) async throws -> String {
        try await executeOperation(title: title, timeoutSeconds: timeoutSeconds, reuseRuntime: reuseRuntime) { evaluate in
            try await evaluate(script, arguments)
        }
    }

    private func executeOperation(title: String, timeoutSeconds: UInt64 = 180, reuseRuntime: Bool = true,
                                  operation: RuntimeOperation) async throws -> String {
        do {
            return try await executeAttempt(title: title, timeoutSeconds: timeoutSeconds, reuseRuntime: reuseRuntime, operation: operation)
        } catch {
            // executeAttempt releases the operation before the retry takes a turn.
            try Task.checkCancellation()
            if error is RuntimeRetry {
                return try await executeAttempt(title: title, timeoutSeconds: timeoutSeconds, reuseRuntime: false, operation: operation)
            }
            let ns = error as NSError
            if ns.domain == NSURLErrorDomain && (ns.code == NSURLErrorCannotConnectToHost || ns.code == NSURLErrorNetworkConnectionLost) {
                InstallLog.shared.add("SAPSigner loopback error (\(ns.code)), resetting server and retrying")
                await server.reset()
                discardIdleRuntime()
                return try await executeAttempt(title: title, timeoutSeconds: timeoutSeconds, reuseRuntime: false, operation: operation)
            }
            throw error
        }
    }

    private func executeAttempt(title: String, timeoutSeconds: UInt64, reuseRuntime: Bool, operation: RuntimeOperation) async throws -> String {
        // One operation at a time: wait for the current one (for example a
        // background purchase sync) instead of failing the user's action.
        // Waiting in a queue, not polling: a busy background loop must not
        // keep taking the runtime before a waiting user action gets it.
        try await acquireTurn()
        let id = UUID(); operationID = id; terminalError = nil
        let revision = cacheRevision
        var succeeded = false
        idleTimeout?.cancel(); idleTimeout = nil
        self.title = title; stage = AppText.text("准备本地环境"); stageIndex = 0; startedAt = Date()
        defer { release(id: id, reuse: reuseRuntime && succeeded && cacheRevision == revision) }
        return try await withTaskCancellationHandler {
            try Task.checkCancellation()
            try await server.start()
            try checkActive(id)
            guard let base = server.baseURL else { throw ToolError.message(AppText.text("暂时无法完成验证，请重试")) }
            let web: WKWebView
            let warm = reuseRuntime && reusableBase == base && reusableWebView != nil
            if warm, let saved = reusableWebView { web = saved }
            else {
                let config = WKWebViewConfiguration()
                config.websiteDataStore = .nonPersistent()
                try await SAPPagePolicy.install(on: config.userContentController, base: base)
                try checkActive(id)
                web = WKWebView(frame: .zero, configuration: config)
            }
            reusableWebView = nil; reusableBase = nil
            web.configuration.userContentController.add(self, name: "progress")
            web.navigationDelegate = self
            webView = web; isPresented = true
            if !warm {
                let loadTimeout = max(45, min(timeoutSeconds, 90))
                armTimeout(id: id, seconds: loadTimeout, error: SAPRuntimeError.loadTimeout)
                try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                    let page = base.appendingPathComponent("runtime/index.html")
                    navigation = continuation
                    initialPage = page
                    web.load(URLRequest(url: page))
                }
            } else {
                stage = AppText.text("复用本机验证组件")
            }
            try checkActive(id)
            armTimeout(id: id, seconds: timeoutSeconds, error: SAPRuntimeError.executionTimeout)
            let result: String
            do {
                result = try await operation { script, values in
                    try self.checkActive(id)
                    return try await self.evaluate(script, arguments: values, web: web, id: id)
                }
            } catch {
                // Preserve explicit cancellation and timeout errors; neither is
                // evidence of a stale cached WebKit runtime.
                try checkActive(id)
                if warm {
                    discardIdleRuntime()
                    throw RuntimeRetry.coldStart
                }
                let classified = SAPRuntimeError.classify(error, stage: stageIndex)
                InstallLog.shared.add("sap: " + classified.diagnosticCode)
                throw classified
            }
            try checkActive(id)
            succeeded = true
            return result
        } onCancel: { [weak self] in
            Task { @MainActor in self?.stop(id: id, error: CancellationError()) }
        }
    }

    private func evaluate(_ script: String, arguments: [String: Any], web: WKWebView, id: UUID) async throws -> String {
        try await withCheckedThrowingContinuation { continuation in
            evaluation = continuation
            web.callAsyncJavaScript(script, arguments: arguments, in: nil, in: .page) { [weak self] result in
                Task { @MainActor in
                    guard let self, self.operationID == id, let continuation = self.evaluation else { return }
                    self.evaluation = nil
                    switch result {
                    case .success(let value):
                        if let text = value as? String, !text.isEmpty { continuation.resume(returning: text) }
                        else { continuation.resume(throwing: SAPRuntimeError.emptyResult) }
                    case .failure(let error):
                        continuation.resume(throwing: error)
                    }
                }
            }
        }
    }

    private func acquireTurn() async throws {
        try Task.checkCancellation()
        guard operationID != nil || !waiters.isEmpty else { return }
        let ticket = UUID()
        let urgent = Self.userInitiated
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                let waiter = Waiter(id: ticket, urgent: urgent, continuation: continuation)
                // Urgent requests line up after other urgent ones, ahead of background work.
                if urgent, let index = waiters.firstIndex(where: { !$0.urgent }) { waiters.insert(waiter, at: index) }
                else { waiters.append(waiter) }
                // Freed while this was being queued.
                if operationID == nil { handOver() }
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                guard let self, let index = self.waiters.firstIndex(where: { $0.id == ticket }) else { return }
                self.waiters.remove(at: index).continuation.resume(throwing: CancellationError())
            }
        }
    }
    /// Gives the free runtime to the next waiter. Its operation takes
    /// operationID right away, before anyone else can.
    private func handOver() {
        guard operationID == nil, !waiters.isEmpty else { return }
        operationID = UUID()
        waiters.removeFirst().continuation.resume()
    }
    private func checkActive(_ id: UUID) throws {
        try Task.checkCancellation()
        if let terminalError { throw terminalError }
        guard operationID == id else { throw CancellationError() }
    }
    private func armTimeout(id: UUID, seconds: UInt64, error: SAPRuntimeError) {
        timeout?.cancel()
        timeout = Task { @MainActor [weak self] in
            do { try await Task.sleep(nanoseconds: seconds * 1_000_000_000) } catch { return }
            InstallLog.shared.add("sap: " + error.diagnosticCode)
            self?.stop(id: id, error: error)
        }
    }
    private func finishNavigation(_ result: Result<Void, Error>) {
        let continuation = navigation; navigation = nil; initialPage = nil
        continuation?.resume(with: result)
    }
    private func stop(id: UUID, error: Error) {
        guard operationID == id else { return }
        terminalError = error
        finishNavigation(.failure(error))
        let continuation = evaluation; evaluation = nil
        continuation?.resume(throwing: error)
        timeout?.cancel()
        webView?.stopLoading()
        isPresented = false
    }
    func cancel() {
        if let id = operationID { stop(id: id, error: CancellationError()) }
    }
    private func release(id: UUID, reuse: Bool) {
        guard operationID == id else { return }
        timeout?.cancel(); timeout = nil
        finishNavigation(.failure(CancellationError()))
        let continuation = evaluation; evaluation = nil
        continuation?.resume(throwing: CancellationError())
        webView?.configuration.userContentController.removeScriptMessageHandler(forName: "progress")
        webView?.stopLoading(); webView?.navigationDelegate = nil
        if reuse && UIApplication.shared.applicationState != .background {
            reusableWebView = webView; reusableBase = server.baseURL
            idleTimeout = Task { @MainActor [weak self] in
                do { try await Task.sleep(nanoseconds: Self.idleKeepSeconds * 1_000_000_000) } catch { return }
                self?.discardIdleRuntime()
            }
        } else { reusableWebView = nil; reusableBase = nil }
        webView = nil; isPresented = false; operationID = nil; terminalError = nil
        handOver()
    }
    private func discardIdleRuntime() {
        guard operationID == nil else { return }
        idleTimeout?.cancel(); idleTimeout = nil
        reusableWebView?.stopLoading(); reusableWebView = nil; reusableBase = nil
    }
    func clearCache() { cacheRevision = UUID(); signatureCache.removeAll(); kbCache.removeAll(); discardIdleRuntime() }

    /// Loads the runtime ahead of a likely request (an app page opened), so
    /// getting the app does not wait for it. Does nothing if it is loaded or busy.
    func prewarm() {
        guard operationID == nil, waiters.isEmpty, reusableWebView == nil,
              UIApplication.shared.applicationState == .active else { return }
        Task { _ = try? await execute(title: "准备验证组件", script: "return 'ready';", arguments: [:], timeoutSeconds: 30) }
    }
    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.webView === webView, operationID != nil, let index = message.body as? Int, (1...2).contains(index) else { return }
        stageIndex = index
        stage = index == 1 ? AppText.text("加载验证组件")
            : title == AppText.text("准备下载") ? AppText.text("生成下载授权数据")
            : title == AppText.text("验证设备") ? AppText.text("完成设备安全验证") : AppText.text("生成请求签名")
    }
    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard webView === self.webView, action.targetFrame?.isMainFrame == true,
              let expected = initialPage, action.request.url == expected else {
            decisionHandler(.cancel)
            return
        }
        initialPage = nil
        decisionHandler(.allow)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        guard webView === self.webView, terminalError == nil else { return }
        finishNavigation(.success(()))
    }
    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        guard webView === self.webView else { return }; finishNavigation(.failure(error))
    }
    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        guard webView === self.webView else { return }; finishNavigation(.failure(error))
    }
    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        guard webView === self.webView, let id = operationID else { return }
        InstallLog.shared.add("sap: " + SAPRuntimeError.webProcessTerminated.diagnosticCode)
        stop(id: id, error: SAPRuntimeError.webProcessTerminated)
    }
}
