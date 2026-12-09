// Trusted page transport. The signer and emulator execute only in the Worker.
(() => {
  "use strict";

  const workerURL = new URL("sap-signer.js", document.currentScript.src);
  let worker;
  let nextID = 0;
  const pending = new Map();

  function startWorker() {
    const instance = new Worker(workerURL);
    instance.addEventListener("message", event => {
      const { id, value, error } = event.data || {};
      const callback = pending.get(id);
      if (!callback) return;
      pending.delete(id);
      if (typeof error === "string") callback.reject(new Error(error));
      else callback.resolve(value);
    });
    instance.addEventListener("error", () => {
      for (const callback of pending.values()) callback.reject(new Error("SAP Worker failed"));
      pending.clear();
    });
    return instance;
  }

  const methods = [
    "loadSapSigner", "sapPrepare", "sapFinish", "sapSign", "sapClose", "sapGenerateKBSync",
    "sapStoreProofHeaders", "sapStorePrepareProvision", "sapStoreFinishProvision"
  ];
  for (const method of methods) {
    window[method] = (...args) => {
      worker ||= startWorker();
      const id = ++nextID;
      return new Promise((resolve, reject) => {
        pending.set(id, { resolve, reject });
        try { worker.postMessage({ id, method, args }); }
        catch (error) { pending.delete(id); reject(error); }
      });
    };
  }

  window.reportStage = index => {
    if (Number.isInteger(index) && index >= 1 && index <= 2) {
      window.webkit?.messageHandlers?.progress?.postMessage(index);
    }
  };
})();
