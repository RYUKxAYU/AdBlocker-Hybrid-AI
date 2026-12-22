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

  const PROTECTED_DOMAINS = [
    "googlevideo.com",
    "youtube.com",
    "ytimg.com",
    "googleapis.com"
  ];

  const MAX_DNR_RULES = 5000;
  const DEFAULT_DNR_RESOURCE_TYPES = [
    "script",
    "xmlhttprequest",
    "sub_frame",
    "image",
    "media",
    "ping",
    "other"
  ];

  function isProtectedDomain(host) {
    if (!host || typeof host !== "string") return false;
    const normalized = host.trim().toLowerCase().replace(/^\.+|\.+$/g, "");
    if (!normalized) return false;
    return PROTECTED_DOMAINS.some(
      (p) => normalized === p || normalized.endsWith("." + p)
    );
  }

  function isSafeDnrRule(rule) {
    if (!rule || typeof rule !== "object") return false;
    if (!Number.isInteger(rule.id) || rule.id < 1) return false;
    if (!rule.action || rule.action.type !== "block") return false;
    if (!rule.condition || typeof rule.condition.urlFilter !== "string") return false;
    const filter = rule.condition.urlFilter.trim().toLowerCase();
    if (!filter) return false;
    for (let i = 0; i < PROTECTED_DOMAINS.length; i++) {
      if (filter.includes(PROTECTED_DOMAINS[i])) {
        return false;
      }
    }
    return true;
  }

  function createBackgroundController(chromeApi, guardCore) {
    const Guard = guardCore || DefaultGuard;
    let port = null;
    let connected = false;
    let nextId = 1;
    const pending = new Map();
    const learnedDomains = new Set();

    const localStats = {
      nativeConnected: false,
      fallbackChecks: 0,
      fallbackBlocked: 0,
      overlaysNeutralized: 0,
      popundersBlocked: 0,
      dnrRulesCount: 0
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

    async function syncDynamicDnrRules(rawRules, fallbackDomain) {
      const dnr = chromeApi && chromeApi.declarativeNetRequest;
      if (!dnr || typeof dnr.updateDynamicRules !== "function") {
        return 0;
      }

      let candidateRules = [];
      if (Array.isArray(rawRules) && rawRules.length > 0) {
        candidateRules = rawRules.filter(isSafeDnrRule).slice(0, MAX_DNR_RULES);
      } else {
        if (fallbackDomain && !isProtectedDomain(fallbackDomain)) {
          learnedDomains.add(fallbackDomain.toLowerCase());
        }
        let ruleId = 1;
        for (const dom of learnedDomains) {
          if (ruleId > MAX_DNR_RULES) break;
          if (isProtectedDomain(dom)) continue;
          candidateRules.push({
            id: ruleId++,
            priority: 1,
            action: { type: "block" },
            condition: {
              urlFilter: "||" + dom + "^",
              resourceTypes: DEFAULT_DNR_RESOURCE_TYPES.slice()
            }
          });
        }
      }

      if (candidateRules.length === 0) {
        return 0;
      }

      let existingIds = [];
      if (typeof dnr.getDynamicRules === "function") {
        try {
          const existing = await dnr.getDynamicRules();
          if (Array.isArray(existing)) {
            existingIds = existing.map((r) => r.id).filter((id) => Number.isInteger(id));
          }
        } catch (_) {
          existingIds = [];
        }
      }

      // Ensure removeRuleIds covers both existing rules and any overlapping new IDs
      const removeSet = new Set(existingIds);
      for (const rule of candidateRules) {
        removeSet.add(rule.id);
      }

      try {
        await dnr.updateDynamicRules({
          removeRuleIds: Array.from(removeSet),
          addRules: candidateRules
        });
        localStats.dnrRulesCount = candidateRules.length;
        return candidateRules.length;
      } catch (_) {
        return 0;
      }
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
            if (!msg) return;

            // Async push notification from Go daemon after LEARN_DOMAIN -> reload_rules -> export_dnr_ruleset
            if (msg.type === "DNR_UPDATED") {
              const payload = msg.payload || {};
              const rules = Array.isArray(msg.rules)
                ? msg.rules
                : Array.isArray(payload.rules)
                ? payload.rules
                : null;
              const domain = msg.domain || payload.domain || "";
              syncDynamicDnrRules(rules, domain);
              return;
            }

            if (!msg.id) return;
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

    function postNativeFireAndForget(message) {
      if (!connected || !port) {
        connect();
      }
      if (!connected || !port) {
        return false;
      }
      try {
        port.postMessage(message);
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
        case "HYBRID_AD_LEARN_DOMAIN": {
          const rawDomain =
            typeof message.domain === "string"
              ? message.domain
              : message.payload && typeof message.payload.domain === "string"
              ? message.payload.domain
              : "";
          const domain = rawDomain.trim().toLowerCase().replace(/^\.+|\.+$/g, "");
          if (!domain || isProtectedDomain(domain)) {
            return {
              id: "",
              ok: false,
              type: "HYBRID_AD_LEARN_DOMAIN",
              payload: { forwarded: false, rejected: true },
              error: null
            };
          }
          learnedDomains.add(domain);
          const forwarded = postNativeFireAndForget({
            type: "LEARN_DOMAIN",
            domain
          });
          return {
            id: "",
            ok: true,
            type: "HYBRID_AD_LEARN_DOMAIN",
            payload: { forwarded, domain },
            error: null
          };
        }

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
                popunders_blocked: localStats.popundersBlocked,
                dnr_rules_count: localStats.dnrRulesCount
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
              popunders_blocked: localStats.popundersBlocked,
              dnr_rules_count: localStats.dnrRulesCount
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
      syncDynamicDnrRules,
      isConnected: function () {
        return connected;
      }
    };
  }

  return {
    createBackgroundController,
    isProtectedDomain,
    isSafeDnrRule
  };
});
