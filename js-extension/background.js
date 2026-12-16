if (typeof importScripts === "function") {
  importScripts("guard_core.js");
}

(function (root, factory) {
  const guardCore =
    typeof module !== "undefined" && module.exports
      ? require("./guard_core.js")
      : root.HybridAdBlockerGuard;

  const api = factory(guardCore);
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else if (typeof chrome !== "undefined" && chrome.runtime) {
    const controller = api.createBackgroundController(chrome, guardCore);
    controller.connect();
    chrome.runtime.onMessage.addListener(function (message, _sender, sendResponse) {
      controller.handleMessage(message).then(sendResponse);
      return true;
    });
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function (DefaultGuard) {
  "use strict";

  function createBackgroundController(chromeApi, guardCore) {
    const Guard = guardCore || DefaultGuard;
    let port = null;
    let connected = false;
    let nextId = 1;
    const pending = new Map();

    const localStats = {
      nativeConnected: false,
      fallbackChecks: 0,
      fallbackBlocked: 0,
      overlaysNeutralized: 0,
      popundersBlocked: 0
    };

    function rejectAllPending(reason) {
      for (const [id, entry] of pending.entries()) {
        clearTimeout(entry.timer);
        entry.resolve({
          id,
          ok: false,
          type: "error",
          payload: null,
          error: reason
        });
      }
      pending.clear();
    }

    function connect() {
      if (!chromeApi || !chromeApi.runtime || typeof chromeApi.runtime.connectNative !== "function") {
        connected = false;
        localStats.nativeConnected = false;
        return false;
      }

      try {
        port = chromeApi.runtime.connectNative(Guard.NATIVE_HOST_NAME);
        connected = true;
        localStats.nativeConnected = true;

        if (port.onMessage && typeof port.onMessage.addListener === "function") {
          port.onMessage.addListener(function (msg) {
            if (!msg || !msg.id) return;
            const entry = pending.get(msg.id);
            if (!entry) return;
            clearTimeout(entry.timer);
            pending.delete(msg.id);
            entry.resolve(msg);
          });
        }

        if (port.onDisconnect && typeof port.onDisconnect.addListener === "function") {
          port.onDisconnect.addListener(function () {
            port = null;
            connected = false;
            localStats.nativeConnected = false;
            rejectAllPending("native messaging host disconnected");
          });
        }
        return true;
      } catch (_) {
        port = null;
        connected = false;
        localStats.nativeConnected = false;
        return false;
      }
    }

    function sendNativeRequest(type, payload, timeoutMs) {
      if (!connected || !port) {
        connect();
      }
      if (!connected || !port) {
        return Promise.resolve(null);
      }

      const id = "ext-" + nextId++;
      return new Promise(function (resolve) {
        const timer = setTimeout(function () {
          pending.delete(id);
          resolve(null);
        }, timeoutMs || 1500);

        pending.set(id, { resolve, timer });
        try {
          port.postMessage({ id, type, payload: payload || {} });
        } catch (_) {
          clearTimeout(timer);
          pending.delete(id);
          port = null;
          connected = false;
          localStats.nativeConnected = false;
          resolve(null);
        }
      });
    }

    async function handleMessage(message) {
      if (!message || !message.type) {
        return { id: "", ok: false, type: "error", payload: null, error: "missing message type" };
      }

      switch (message.type) {
        case "check_url": {
          const payload = message.payload || {};
          const nativeResp = await sendNativeRequest("check_url", payload);
          if (nativeResp && nativeResp.ok) {
            return nativeResp;
          }

          // Graceful local fallback when adblocker.exe is offline
          localStats.fallbackChecks += 1;
          const fallback = Guard.evaluateLocalFallback(
            payload.url || "",
            payload.source_url || "",
            payload.resource_type || "other"
          );
          if (fallback.blocked) {
            localStats.fallbackBlocked += 1;
          }
          return {
            id: "fallback-" + nextId++,
            ok: true,
            type: "check_url",
            payload: Object.assign({ fallback: true }, fallback),
            error: null
          };
        }

        case "reload_rules": {
          const nativeResp = await sendNativeRequest("reload_rules", message.payload || {});
          if (nativeResp && nativeResp.ok) {
            return nativeResp;
          }
          return {
            id: "fallback-" + nextId++,
            ok: true,
            type: "reload_rules",
            payload: { reloaded: false, fallback: true, status_code: 0 },
            error: null
          };
        }

        case "get_stats": {
          const nativeResp = await sendNativeRequest("get_stats", {});
          if (nativeResp && nativeResp.ok && nativeResp.payload) {
            return {
              id: nativeResp.id,
              ok: true,
              type: "get_stats",
              payload: Object.assign({}, nativeResp.payload, {
                native_connected: true,
                overlays_neutralized: localStats.overlaysNeutralized,
                popunders_blocked: localStats.popundersBlocked
              }),
              error: null
            };
          }
          return {
            id: "fallback-" + nextId++,
            ok: true,
            type: "get_stats",
            payload: {
              dns_queries: 0,
              dns_blocked: 0,
              ipc_checks: localStats.fallbackChecks,
              ipc_blocked: localStats.fallbackBlocked,
              dry_run: false,
              engine_ready: false,
              native_connected: false,
              overlays_neutralized: localStats.overlaysNeutralized,
              popunders_blocked: localStats.popundersBlocked
            },
            error: null
          };
        }

        case "report_guard_event": {
          const p = message.payload || {};
          if (p.kind === "overlay_neutralized" || p.kind === "overlay_click_blocked") {
            localStats.overlaysNeutralized += p.detail && p.detail.count ? p.detail.count : 1;
          } else if (p.kind === "popunder_blocked" || p.kind === "blank_trap_neutralized") {
            localStats.popundersBlocked += p.detail && p.detail.count ? p.detail.count : 1;
          }
          return { id: "", ok: true, type: "report_guard_event", payload: { recorded: true }, error: null };
        }

        default:
          return {
            id: "",
            ok: false,
            type: "error",
            payload: null,
            error: "unsupported message type: " + message.type
          };
      }
    }

    return {
      connect,
      handleMessage,
      isConnected: function () {
        return connected;
      }
    };
  }

  return {
    createBackgroundController
  };
});
