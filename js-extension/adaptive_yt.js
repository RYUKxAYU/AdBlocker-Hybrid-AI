(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    root.HybridAdBlockerAdaptiveYT = api;
    if (typeof window !== "undefined" && typeof document !== "undefined") {
      api.activateAdaptiveYouTubeGuard(window, document);
    }
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const AD_RECOVERY_INTERVAL_MS = 150;
  const MAX_SANITIZE_DEPTH = 8;

  const PROTECTED_DOMAINS = [
    "googlevideo.com",
    "youtube.com",
    "ytimg.com",
    "googleapis.com"
  ];

  const EXACT_AD_KEYS = new Set([
    "adPlacements",
    "playerAds",
    "adSlots",
    "adBreakParams",
    "instreamAdBreak",
    "linearAdSequenceRenderer"
  ]);

  const AD_SLOT_KEY_RE = /ad.*slot/i;
  const AD_SLOT_TEXT_RE = /ad[^"\s{}[\],:]*slot/i;
  const BEACON_MARKERS = ["pagead", "ptracking", "api/stats/ads"];

  function isProtectedDomain(host) {
    if (!host || typeof host !== "string") return false;
    const normalized = host.trim().toLowerCase().replace(/^\.+|\.+$/g, "");
    if (!normalized) return false;
    for (let i = 0; i < PROTECTED_DOMAINS.length; i++) {
      const p = PROTECTED_DOMAINS[i];
      if (normalized === p || normalized.endsWith("." + p)) {
        return true;
      }
    }
    return false;
  }

  function extractHost(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") return "";
    try {
      const candidate = rawUrl.includes("://") ? rawUrl : "https://" + rawUrl;
      return new URL(candidate).hostname.toLowerCase().replace(/\.$/, "");
    } catch (_) {
      return "";
    }
  }

  /**
   * Fast-path pre-check: native substring scans avoid deep traversal (~0ms) on non-ad payloads.
   */
  function hasAdPayloadMarker(text) {
    if (typeof text !== "string" || text.length < 7) {
      return false;
    }
    if (
      text.includes("adPlacements") ||
      text.includes("playerAds") ||
      text.includes("adSlots") ||
      text.includes("adBreakParams") ||
      text.includes("instreamAdBreak") ||
      text.includes("linearAdSequenceRenderer")
    ) {
      return true;
    }
    if (text.includes("Slot") || text.includes("slot") || text.includes("SLOT")) {
      return AD_SLOT_TEXT_RE.test(text);
    }
    return false;
  }

  function isAdKey(key) {
    return EXACT_AD_KEYS.has(key) || AD_SLOT_KEY_RE.test(key);
  }

  /**
   * Recursively strips ad keys up to `maxDepth` (default 8) while leaving
   * `videoDetails`, `streamingData`, and all playback structures intact.
   */
  function sanitizeAdObject(node, depth, maxDepth) {
    const d = depth || 0;
    const limit = maxDepth === undefined ? MAX_SANITIZE_DEPTH : maxDepth;
    if (!node || typeof node !== "object" || d > limit) {
      return node;
    }

    if (Array.isArray(node)) {
      if (d < limit) {
        for (let i = 0; i < node.length; i++) {
          const item = node[i];
          if (item && typeof item === "object") {
            sanitizeAdObject(item, d + 1, limit);
          }
        }
      }
      return node;
    }

    const keys = Object.keys(node);
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      if (isAdKey(k)) {
        delete node[k];
      } else if (d < limit) {
        const val = node[k];
        if (val && typeof val === "object") {
          sanitizeAdObject(val, d + 1, limit);
        }
      }
    }
    return node;
  }

  function hasClass(el, className) {
    if (!el) return false;
    if (el.classList && typeof el.classList.contains === "function") {
      return el.classList.contains(className);
    }
    if (typeof el.className === "string") {
      return el.className.split(/\s+/).includes(className);
    }
    if (typeof el.getAttribute === "function") {
      const cls = el.getAttribute("class") || "";
      return cls.split(/\s+/).includes(className);
    }
    return false;
  }

  function isElementVisible(el, win) {
    if (!el) return false;
    if (el.disabled) return false;
    if (typeof el.getAttribute === "function") {
      if (el.getAttribute("aria-hidden") === "true" || el.getAttribute("hidden") !== null) {
        return false;
      }
    }
    if (el.style) {
      if (String(el.style.display || "").toLowerCase() === "none") return false;
      if (String(el.style.visibility || "").toLowerCase() === "hidden") return false;
    }
    if (win && typeof win.getComputedStyle === "function") {
      try {
        const cs = win.getComputedStyle(el);
        if (cs) {
          if (String(cs.display || "").toLowerCase() === "none") return false;
          if (String(cs.visibility || "").toLowerCase() === "hidden") return false;
        }
      } catch (_) {
        // Ignore non-Element nodes in lightweight mocks
      }
    }
    return true;
  }

  function clearHiddenDisplay(el, win) {
    if (!el || !el.style) return;
    const inlineDisplay = String(el.style.display || "").trim().toLowerCase();
    let computedDisplay = "";
    if (win && typeof win.getComputedStyle === "function") {
      try {
        const cs = win.getComputedStyle(el);
        if (cs && cs.display) {
          computedDisplay = String(cs.display).trim().toLowerCase();
        }
      } catch (_) {
        // Ignore
      }
    }
    if (inlineDisplay === "none" || computedDisplay === "none") {
      if (typeof el.style.removeProperty === "function") {
        try {
          el.style.removeProperty("display");
        } catch (_) {
          // Fallback below
        }
      }
      el.style.display = "";
      if (computedDisplay === "none" && String(el.style.display || "").toLowerCase() === "") {
        // If an external stylesheet forced display:none, keep inline cleared or block as needed
        if (typeof el.style.setProperty === "function") {
          try {
            el.style.setProperty("display", "block", "important");
          } catch (_) {
            // Ignore in mocks
          }
        }
      }
    }
    if (String(el.style.visibility || "").trim().toLowerCase() === "hidden") {
      el.style.visibility = "";
    }
  }

  function detectAdActive(doc) {
    if (!doc) return false;
    const player =
      typeof doc.getElementById === "function"
        ? doc.getElementById("movie_player")
        : typeof doc.querySelector === "function"
        ? doc.querySelector("#movie_player")
        : null;

    if (player) {
      if (hasClass(player, "ad-showing") || hasClass(player, "ad-interrupting")) {
        return true;
      }
      if (typeof player.getAdState === "function") {
        try {
          if (player.getAdState() === 1) {
            return true;
          }
        } catch (_) {
          // Ignore player API errors during bootstrap
        }
      }
    }

    const adModule =
      typeof doc.querySelector === "function" ? doc.querySelector(".ytp-ad-module") : null;
    if (adModule) {
      const hasChildren = Boolean(adModule.children && adModule.children.length > 0);
      const hasText = Boolean(adModule.textContent && adModule.textContent.trim().length > 0);
      if (hasChildren || hasText) {
        return true;
      }
    }

    return false;
  }

  function shouldInspectFetchUrl(url) {
    if (!url || typeof url !== "string") return false;
    const host = extractHost(url);
    if (host && (host === "googlevideo.com" || host.endsWith(".googlevideo.com"))) {
      return false;
    }
    const lower = url.toLowerCase();
    return (
      lower.includes("/youtubei/v1/") ||
      lower.includes("get_video_info") ||
      lower.includes("/watch") ||
      lower.includes("player")
    );
  }

  function isAdTelemetryBeacon(url) {
    if (!url || typeof url !== "string") return false;
    const lower = url.toLowerCase();
    for (let i = 0; i < BEACON_MARKERS.length; i++) {
      if (lower.includes(BEACON_MARKERS[i])) {
        return true;
      }
    }
    return false;
  }

  /**
   * Installs fast-path JSON/fetch sanitizer, 150ms audio-only/SSAI ad recovery loop,
   * and PerformanceObserver adaptive beacon discovery on a YouTube MAIN-world window.
   */
  function activateAdaptiveYouTubeGuard(win, doc, options) {
    const opts = options || {};
    const state = {
      inAd: false,
      buttonsClicked: 0,
      sanitizedPayloads: 0,
      learnedDomains: new Set()
    };

    // 1. Wrap JSON.parse with fast-path pre-check (~0ms on non-ad payloads)
    const jsonObj = win && win.JSON ? win.JSON : JSON;
    const origJsonParse = jsonObj.parse;
    const wrappedJsonParse = function hybridAdaptiveJsonParse(text, reviver) {
      if (typeof text === "string" && !hasAdPayloadMarker(text)) {
        return origJsonParse.call(jsonObj, text, reviver);
      }
      const parsed = origJsonParse.call(jsonObj, text, reviver);
      if (typeof text === "string") {
        state.sanitizedPayloads += 1;
        return sanitizeAdObject(parsed, 0, MAX_SANITIZE_DEPTH);
      }
      return parsed;
    };
    if (jsonObj) {
      jsonObj.parse = wrappedJsonParse;
    }

    // Sanitize pre-existing ytInitialPlayerResponse if present at document_start
    if (win && win.ytInitialPlayerResponse && typeof win.ytInitialPlayerResponse === "object") {
      sanitizeAdObject(win.ytInitialPlayerResponse, 0, MAX_SANITIZE_DEPTH);
    }

    // 2. Wrap window.fetch with fast-path pre-check (never buffers googlevideo.com media)
    const origFetch = win && typeof win.fetch === "function" ? win.fetch.bind(win) : null;
    if (origFetch) {
      win.fetch = function hybridAdaptiveFetch(input, init) {
        const reqUrl =
          typeof input === "string"
            ? input
            : input && typeof input.url === "string"
            ? input.url
            : "";

        const promise = origFetch(input, init);
        if (!shouldInspectFetchUrl(reqUrl)) {
          return promise;
        }

        return promise.then(function (response) {
          if (!response || typeof response !== "object") {
            return response;
          }
          const contentType =
            response.headers && typeof response.headers.get === "function"
              ? String(response.headers.get("content-type") || "").toLowerCase()
              : "";
          if (contentType && !contentType.includes("json") && !contentType.includes("text")) {
            return response;
          }

          const origText =
            typeof response.text === "function" ? response.text.bind(response) : null;
          const origJson =
            typeof response.json === "function" ? response.json.bind(response) : null;

          if (origText) {
            response.text = function () {
              return origText().then(function (raw) {
                if (!hasAdPayloadMarker(raw)) {
                  return raw;
                }
                try {
                  const parsed = origJsonParse.call(jsonObj, raw);
                  sanitizeAdObject(parsed, 0, MAX_SANITIZE_DEPTH);
                  state.sanitizedPayloads += 1;
                  return jsonObj.stringify(parsed);
                } catch (_) {
                  return raw;
                }
              });
            };
          }

          if (origJson) {
            response.json = function () {
              if (origText) {
                return origText().then(function (raw) {
                  const parsed = origJsonParse.call(jsonObj, raw);
                  if (hasAdPayloadMarker(raw)) {
                    state.sanitizedPayloads += 1;
                    return sanitizeAdObject(parsed, 0, MAX_SANITIZE_DEPTH);
                  }
                  return parsed;
                });
              }
              return origJson().then(function (obj) {
                if (obj && typeof obj === "object") {
                  return sanitizeAdObject(obj, 0, MAX_SANITIZE_DEPTH);
                }
                return obj;
              });
            };
          }

          return response;
        });
      };
    }

    // 3. Audio-only & SSAI ad recovery loop (150ms interval)
    function runAdRecoveryTick() {
      if (!doc) return false;

      const player =
        typeof doc.getElementById === "function"
          ? doc.getElementById("movie_player")
          : typeof doc.querySelector === "function"
          ? doc.querySelector("#movie_player")
          : null;
      if (player) {
        clearHiddenDisplay(player, win);
      }

      const mediaNodes =
        typeof doc.querySelectorAll === "function"
          ? Array.from(doc.querySelectorAll("video, audio"))
          : [];

      for (let i = 0; i < mediaNodes.length; i++) {
        const node = mediaNodes[i];
        if (node && String(node.tagName || "").toUpperCase() === "VIDEO") {
          clearHiddenDisplay(node, win);
        }
      }

      const isAd = detectAdActive(doc);
      if (isAd) {
        state.inAd = true;
        for (let i = 0; i < mediaNodes.length; i++) {
          const media = mediaNodes[i];
          if (!media) continue;
          try {
            media.muted = true;
            media.playbackRate = 16.0;
          } catch (_) {
            // Ignore read-only media errors before metadata load
          }
        }

        const adModule =
          typeof doc.querySelector === "function" ? doc.querySelector(".ytp-ad-module") : null;
        if (adModule && typeof adModule.querySelectorAll === "function") {
          const buttons = Array.from(adModule.querySelectorAll('button, [role="button"]'));
          for (let i = 0; i < buttons.length; i++) {
            const btn = buttons[i];
            if (btn && isElementVisible(btn, win) && typeof btn.click === "function") {
              try {
                btn.click();
                state.buttonsClicked += 1;
              } catch (_) {
                // Ignore transient DOM detachment
              }
            }
          }
        }
        return true;
      }

      if (state.inAd) {
        state.inAd = false;
        for (let i = 0; i < mediaNodes.length; i++) {
          const media = mediaNodes[i];
          if (!media) continue;
          try {
            media.muted = false;
            media.playbackRate = 1.0;
          } catch (_) {
            // Ignore
          }
        }
      }
      return false;
    }

    let intervalId = null;
    const setIntervalFn =
      opts.setInterval || (win && typeof win.setInterval === "function" ? win.setInterval.bind(win) : null);
    const clearIntervalFn =
      opts.clearInterval || (win && typeof win.clearInterval === "function" ? win.clearInterval.bind(win) : null);

    if (setIntervalFn && opts.disableInterval !== true) {
      intervalId = setIntervalFn(runAdRecoveryTick, AD_RECOVERY_INTERVAL_MS);
    }

    // 4. Adaptive Beacon Discovery via PerformanceObserver
    function inspectResourceUrl(url) {
      if (!isAdTelemetryBeacon(url)) {
        return null;
      }
      const domain = extractHost(url);
      if (!domain || isProtectedDomain(domain) || state.learnedDomains.has(domain)) {
        return null;
      }
      state.learnedDomains.add(domain);
      const message = { type: "HYBRID_AD_LEARN_DOMAIN", domain };
      if (typeof opts.onLearnDomain === "function") {
        opts.onLearnDomain(domain);
      }
      if (win && typeof win.postMessage === "function") {
        try {
          win.postMessage(message, "*");
        } catch (_) {
          // Ignore sandboxed frame restrictions
        }
      }
      return domain;
    }

    let perfObserver = null;
    const PerfObserverCtor = win && typeof win.PerformanceObserver === "function" ? win.PerformanceObserver : null;
    if (PerfObserverCtor) {
      try {
        perfObserver = new PerfObserverCtor(function (list) {
          const entries = list && typeof list.getEntries === "function" ? list.getEntries() : [];
          for (let i = 0; i < entries.length; i++) {
            const entry = entries[i];
            if (entry && typeof entry.name === "string") {
              inspectResourceUrl(entry.name);
            }
          }
        });
        if (typeof perfObserver.observe === "function") {
          perfObserver.observe({ entryTypes: ["resource"] });
        }
      } catch (_) {
        perfObserver = null;
      }
    }

    return {
      state,
      intervalMs: AD_RECOVERY_INTERVAL_MS,
      runAdRecoveryTick,
      inspectResourceUrl,
      disconnect: function () {
        if (intervalId !== null && clearIntervalFn) {
          clearIntervalFn(intervalId);
          intervalId = null;
        }
        if (perfObserver && typeof perfObserver.disconnect === "function") {
          perfObserver.disconnect();
        }
        if (jsonObj && origJsonParse) {
          jsonObj.parse = origJsonParse;
        }
        if (win && origFetch) {
          win.fetch = origFetch;
        }
      }
    };
  }

  return {
    AD_RECOVERY_INTERVAL_MS,
    MAX_SANITIZE_DEPTH,
    PROTECTED_DOMAINS,
    isProtectedDomain,
    hasAdPayloadMarker,
    isAdKey,
    sanitizeAdObject,
    detectAdActive,
    isAdTelemetryBeacon,
    activateAdaptiveYouTubeGuard
  };
});
