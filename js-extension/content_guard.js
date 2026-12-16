(function (root, factory) {
  const api = factory(
    typeof module !== "undefined" && module.exports
      ? require("./guard_core.js")
      : root.HybridAdBlockerGuard
  );
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    root.HybridAdBlockerContent = api;
    if (typeof window !== "undefined" && typeof document !== "undefined") {
      api.activateContentGuard(window, document);
    }
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function (Guard) {
  "use strict";

  /**
   * Activates document_start protections against transparent download-button overlays,
   * unauthorized window.open popunders, injected target="_blank" traps, and cosmetic ads.
   */
  function activateContentGuard(win, doc, options) {
    const opts = options || {};
    const stats = {
      overlaysNeutralized: 0,
      popundersBlocked: 0,
      blankTrapsNeutralized: 0,
      cosmeticSelectorsApplied: 0
    };

    const currentHost =
      opts.currentHost ||
      (win && win.location && win.location.hostname
        ? String(win.location.hostname).toLowerCase()
        : "");

    const reportEvent = function (kind, detail) {
      if (typeof opts.onEvent === "function") {
        opts.onEvent(kind, detail);
      }
      if (
        typeof chrome !== "undefined" &&
        chrome.runtime &&
        typeof chrome.runtime.sendMessage === "function"
      ) {
        try {
          chrome.runtime.sendMessage({
            type: "report_guard_event",
            payload: { kind, detail }
          });
        } catch (_) {
          // Ignore if service worker is waking up
        }
      }
    };

    // 1. Guard window.open at document_start against unauthorized popunders
    const originalOpen = typeof win.open === "function" ? win.open.bind(win) : null;
    win.open = function guardedWindowOpen(url, target, features) {
      const urlStr = url === undefined || url === null ? "" : String(url);
      const suspicious = Guard.isSuspiciousPopunderUrl(urlStr, currentHost);
      const hasTrustedIntent = Boolean(
        opts.hasTrustedNavigationIntent
          ? opts.hasTrustedNavigationIntent()
          : win.navigator &&
              win.navigator.userActivation &&
              win.navigator.userActivation.isActive
      );

      if (suspicious || !hasTrustedIntent) {
        stats.popundersBlocked += 1;
        reportEvent("popunder_blocked", { url: urlStr });
        return null;
      }

      if (originalOpen) {
        return originalOpen(url, target, features);
      }
      return null;
    };

    // 2. Neutralize injected target="_blank" traps & transparent overlays
    const runSweep = function () {
      const removedTraps = Guard.neutralizeBlankAnchorTraps(doc, win, currentHost);
      if (removedTraps.length > 0) {
        stats.blankTrapsNeutralized += removedTraps.length;
        reportEvent("blank_trap_neutralized", { count: removedTraps.length });
      }

      const removedOverlays = Guard.scanAndNeutralizeOverlays(doc, win);
      if (removedOverlays.length > 0) {
        stats.overlaysNeutralized += removedOverlays.length;
        reportEvent("overlay_neutralized", { count: removedOverlays.length });
      }
    };

    // Apply baseline cosmetic rules immediately
    const initialSelectors = opts.cosmeticSelectors || Guard.DEFAULT_COSMETIC_SELECTORS;
    if (Guard.applyCosmeticSelectors(doc, initialSelectors)) {
      stats.cosmeticSelectorsApplied = initialSelectors.length;
    }

    // Sweep existing nodes immediately (important if DOM is already populated)
    runSweep();

    // 3. Capture-phase click defense so Click #1 hits the real download link, never a trap
    if (typeof doc.addEventListener === "function") {
      doc.addEventListener(
        "click",
        function (event) {
          const target = event && event.target;
          if (Guard.isDeceptiveOverlay(target, win)) {
            Guard.neutralizeOverlayElement(target);
            stats.overlaysNeutralized += 1;
            if (typeof event.preventDefault === "function") event.preventDefault();
            if (typeof event.stopImmediatePropagation === "function") event.stopImmediatePropagation();
            if (typeof event.stopPropagation === "function") event.stopPropagation();
            reportEvent("overlay_click_blocked", {});
            return;
          }
          if (Guard.isBlankAnchorTrap(target, win, currentHost)) {
            Guard.neutralizeOverlayElement(target);
            stats.blankTrapsNeutralized += 1;
            if (typeof event.preventDefault === "function") event.preventDefault();
            if (typeof event.stopImmediatePropagation === "function") event.stopImmediatePropagation();
            if (typeof event.stopPropagation === "function") event.stopPropagation();
            reportEvent("blank_trap_click_blocked", {});
          }
        },
        true
      );

      doc.addEventListener("DOMContentLoaded", runSweep);
    }

    // 4. Observe dynamic DOM injections
    let observer = null;
    if (typeof win.MutationObserver === "function") {
      observer = new win.MutationObserver(function () {
        runSweep();
      });
      const rootNode = doc.documentElement || doc.body || doc;
      if (rootNode && typeof observer.observe === "function") {
        try {
          observer.observe(rootNode, {
            childList: true,
            subtree: true,
            attributes: true,
            attributeFilter: ["style", "class", "target", "href"]
          });
        } catch (_) {
          // Ignore mock environments without full Node observation
        }
      }
    }

    // 5. Query background service worker for page-specific cosmetic selectors from adblocker.exe
    if (
      typeof chrome !== "undefined" &&
      chrome.runtime &&
      typeof chrome.runtime.sendMessage === "function" &&
      win.location &&
      win.location.href
    ) {
      try {
        chrome.runtime.sendMessage(
          {
            type: "check_url",
            payload: {
              url: win.location.href,
              source_url: win.location.href,
              resource_type: "main_frame"
            }
          },
          function (response) {
            if (
              response &&
              response.ok &&
              response.payload &&
              Array.isArray(response.payload.cosmetic_selectors) &&
              response.payload.cosmetic_selectors.length > 0
            ) {
              Guard.applyCosmeticSelectors(doc, response.payload.cosmetic_selectors);
              stats.cosmeticSelectorsApplied = response.payload.cosmetic_selectors.length;
            }
          }
        );
      } catch (_) {
        // Fallback selectors are already applied
      }
    }

    return {
      stats,
      runSweep,
      disconnect: function () {
        if (observer && typeof observer.disconnect === "function") {
          observer.disconnect();
        }
      }
    };
  }

  return {
    activateContentGuard
  };
});
