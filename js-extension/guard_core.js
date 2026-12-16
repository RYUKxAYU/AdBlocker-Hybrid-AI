(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  root.HybridAdBlockerGuard = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const NATIVE_HOST_NAME = "com.hybrid.adblocker";

  const DEFAULT_BLOCKED_DOMAINS = [
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "adnxs.com",
    "taboola.com",
    "outbrain.com",
    "criteo.com",
    "pubmatic.com",
    "rubiconproject.com",
    "openx.net",
    "advertising.com",
    "adform.net",
    "amazon-adsystem.com",
    "google-analytics.com",
    "googletagmanager.com",
    "scorecardresearch.com",
    "hotjar.com",
    "mixpanel.com",
    "popads.net",
    "popcash.net",
    "propellerads.com",
    "adcash.com",
    "exoclick.com",
    "juicyads.com",
    "onclickads.net",
    "ads.example.com",
    "tracker.example.com",
    "popunder.example.com"
  ];

  const DEFAULT_ALLOWED_DOMAINS = [
    "allowed.doubleclick.net",
    "safe.ads.example.com",
    "github.com",
    "cloudflare.com"
  ];

  const DEFAULT_BLOCKED_PATTERNS = [
    "/popunder.js",
    "/popunder",
    "/adserver/",
    "/pagead/js/adsbygoogle.js"
  ];

  const DEFAULT_COSMETIC_SELECTORS = [
    ".ad-banner",
    ".ad-overlay",
    "#ad-overlay",
    "#popup-download-mask",
    ".sponsored-download-overlay"
  ];

  function extractHost(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") {
      return "";
    }
    try {
      const candidate = rawUrl.includes("://") ? rawUrl : "https://" + rawUrl;
      return new URL(candidate).hostname.toLowerCase().replace(/\.$/, "");
    } catch (_) {
      return "";
    }
  }

  function domainMatches(host, suffix) {
    if (!host || !suffix) {
      return false;
    }
    return host === suffix || host.endsWith("." + suffix);
  }

  function parseInlineStyle(styleText) {
    const map = {};
    if (!styleText || typeof styleText !== "string") {
      return map;
    }
    for (const part of styleText.split(";")) {
      const idx = part.indexOf(":");
      if (idx === -1) continue;
      const key = part.slice(0, idx).trim().toLowerCase();
      const val = part.slice(idx + 1).trim().toLowerCase();
      if (key) {
        map[key] = val;
      }
    }
    return map;
  }

  function getStyleProp(el, win, cssProp, camelProp) {
    if (!el) return "";
    if (el.style && el.style[camelProp] !== undefined && el.style[camelProp] !== "") {
      return String(el.style[camelProp]).trim().toLowerCase();
    }
    if (typeof el.getAttribute === "function") {
      const inline = parseInlineStyle(el.getAttribute("style") || "");
      if (inline[cssProp] !== undefined) {
        return inline[cssProp];
      }
    }
    if (win && typeof win.getComputedStyle === "function") {
      try {
        const computed = win.getComputedStyle(el);
        if (computed) {
          const v = computed[camelProp] || (typeof computed.getPropertyValue === "function" ? computed.getPropertyValue(cssProp) : "");
          if (v !== undefined && v !== null) {
            return String(v).trim().toLowerCase();
          }
        }
      } catch (_) {
        // Ignore non-Element nodes
      }
    }
    return "";
  }

  function parseZIndex(raw) {
    const n = parseInt(raw, 10);
    return Number.isFinite(n) ? n : 0;
  }

  function parseOpacity(raw) {
    if (raw === "" || raw === undefined || raw === null) {
      return 1;
    }
    const n = parseFloat(raw);
    return Number.isFinite(n) ? n : 1;
  }

  function isTransparentBackground(bg) {
    if (!bg) return true;
    return (
      bg === "transparent" ||
      bg === "none" ||
      bg === "rgba(0, 0, 0, 0)" ||
      bg === "rgba(0,0,0,0)"
    );
  }

  function isRealDownloadElement(el) {
    if (!el || !el.tagName) return false;
    const tag = String(el.tagName).toLowerCase();
    if (tag !== "a") return false;
    if (typeof el.hasAttribute === "function" && el.hasAttribute("download")) {
      return true;
    }
    return Boolean(el.download);
  }

  /**
   * Detects deceptive transparent / near-transparent high-z-index click-hijack overlays
   * commonly placed over legitimate download buttons.
   */
  function isDeceptiveOverlay(el, win) {
    if (!el || !el.tagName) return false;
    if (typeof el.getAttribute === "function" && el.getAttribute("data-hybrid-neutralized") === "true") {
      return false;
    }
    if (isRealDownloadElement(el)) {
      return false;
    }

    const tag = String(el.tagName).toLowerCase();
    if (!["div", "a", "span", "section", "iframe"].includes(tag)) {
      return false;
    }

    const pointerEvents = getStyleProp(el, win, "pointer-events", "pointerEvents");
    const display = getStyleProp(el, win, "display", "display");
    if (pointerEvents === "none" || display === "none") {
      return false;
    }

    const position = getStyleProp(el, win, "position", "position");
    const zIndex = parseZIndex(getStyleProp(el, win, "z-index", "zIndex"));
    const opacity = parseOpacity(getStyleProp(el, win, "opacity", "opacity"));
    const background = getStyleProp(el, win, "background-color", "backgroundColor") ||
      getStyleProp(el, win, "background", "background");

    const text = (el.textContent || "").trim();
    const isPositionedOverlay = position === "fixed" || position === "absolute" || zIndex >= 999;

    // Classic transparent click-hijacker: opacity <= 0.15 and elevated z-index
    if (opacity <= 0.15 && zIndex >= 100) {
      return true;
    }

    // Positioned full/high-z-index empty transparent mask covering underlying controls
    if (isPositionedOverlay && zIndex >= 1000 && text.length === 0 && isTransparentBackground(background)) {
      return true;
    }

    return false;
  }

  function neutralizeOverlayElement(el) {
    if (!el) return false;
    if (typeof el.setAttribute === "function") {
      el.setAttribute("data-hybrid-neutralized", "true");
    }
    if (el.style) {
      el.style.pointerEvents = "none";
      el.style.display = "none";
      el.style.visibility = "hidden";
      el.style.zIndex = "-1";
    }
    if (typeof el.remove === "function") {
      el.remove();
    } else if (el.parentNode && typeof el.parentNode.removeChild === "function") {
      el.parentNode.removeChild(el);
    }
    return true;
  }

  function scanAndNeutralizeOverlays(doc, win) {
    if (!doc || typeof doc.querySelectorAll !== "function") {
      return [];
    }
    const candidates = Array.from(doc.querySelectorAll("div, a, span, section, iframe"));
    const neutralized = [];
    for (const el of candidates) {
      if (isDeceptiveOverlay(el, win)) {
        neutralizeOverlayElement(el);
        neutralized.push(el);
      }
    }
    return neutralized;
  }

  function isSuspiciousPopunderUrl(rawUrl, currentHost) {
    if (!rawUrl || typeof rawUrl !== "string") {
      return true;
    }
    const trimmed = rawUrl.trim();
    if (trimmed === "" || trimmed === "about:blank" || trimmed.toLowerCase().startsWith("javascript:")) {
      return true;
    }

    const res = evaluateLocalFallback(trimmed, currentHost ? "https://" + currentHost : "", "popup");
    if (res.blocked) {
      return true;
    }

    const targetHost = extractHost(trimmed);
    const lower = trimmed.toLowerCase();
    if (lower.includes("popunder") || lower.includes("clickunder") || lower.includes("adclick")) {
      return true;
    }
    if (currentHost && targetHost && !domainMatches(targetHost, currentHost) && targetHost.startsWith("ads.")) {
      return true;
    }
    return false;
  }

  function isBlankAnchorTrap(anchor, win, currentHost) {
    if (!anchor || !anchor.tagName || String(anchor.tagName).toLowerCase() !== "a") {
      return false;
    }
    if (isRealDownloadElement(anchor)) {
      return false;
    }
    const target = (typeof anchor.getAttribute === "function" ? anchor.getAttribute("target") : anchor.target) || "";
    if (String(target).toLowerCase() !== "_blank") {
      return false;
    }
    const href = (typeof anchor.getAttribute === "function" ? anchor.getAttribute("href") : anchor.href) || "";
    if (isSuspiciousPopunderUrl(href, currentHost)) {
      return true;
    }
    return isDeceptiveOverlay(anchor, win);
  }

  function neutralizeBlankAnchorTraps(doc, win, currentHost) {
    if (!doc || typeof doc.querySelectorAll !== "function") {
      return [];
    }
    const anchors = Array.from(doc.querySelectorAll("a[target='_blank'], a[target=\"_blank\"]"));
    const neutralized = [];
    for (const anchor of anchors) {
      if (isBlankAnchorTrap(anchor, win, currentHost)) {
        neutralizeOverlayElement(anchor);
        neutralized.push(anchor);
      }
    }
    return neutralized;
  }

  function applyCosmeticSelectors(doc, selectors) {
    if (!doc || !Array.isArray(selectors) || selectors.length === 0) {
      return null;
    }
    const clean = Array.from(new Set(selectors.map((s) => String(s).trim()).filter(Boolean)));
    if (clean.length === 0) {
      return null;
    }
    const styleId = "hybrid-adblocker-cosmetic";
    let styleEl = typeof doc.getElementById === "function" ? doc.getElementById(styleId) : null;
    if (!styleEl && typeof doc.createElement === "function") {
      styleEl = doc.createElement("style");
      styleEl.id = styleId;
      if (typeof styleEl.setAttribute === "function") {
        styleEl.setAttribute("id", styleId);
      }
      const mount = doc.head || doc.documentElement || doc.body;
      if (mount && typeof mount.appendChild === "function") {
        mount.appendChild(styleEl);
      }
    }
    if (styleEl) {
      styleEl.textContent = clean.join(", ") + " { display: none !important; visibility: hidden !important; pointer-events: none !important; }";
    }
    return styleEl;
  }

  function evaluateLocalFallback(url, sourceUrl, resourceType) {
    const host = extractHost(url);
    const lowerUrl = String(url || "").toLowerCase();
    const isDns = String(resourceType || "").toLowerCase() === "dns";
    const cosmeticSelectors = isDns ? [] : DEFAULT_COSMETIC_SELECTORS.slice();

    // Exception precedence
    for (const allowed of DEFAULT_ALLOWED_DOMAINS) {
      if (domainMatches(host, allowed)) {
        return {
          blocked: false,
          rule: "@@||" + allowed + "^",
          category: "exception",
          cosmetic_selectors: cosmeticSelectors
        };
      }
    }

    // Domain blocklist
    for (const blocked of DEFAULT_BLOCKED_DOMAINS) {
      if (domainMatches(host, blocked)) {
        const category =
          blocked.includes("pop") || blocked.includes("adcash") || blocked.includes("exoclick")
            ? "popunder"
            : blocked.includes("analytics") || blocked.includes("tracker") || blocked.includes("hotjar") || blocked.includes("mixpanel")
            ? "tracker"
            : "ad";
        return {
          blocked: true,
          rule: "||" + blocked + "^",
          category,
          cosmetic_selectors: cosmeticSelectors
        };
      }
    }

    // Path / substring patterns
    for (const pattern of DEFAULT_BLOCKED_PATTERNS) {
      if (lowerUrl.includes(pattern)) {
        return {
          blocked: true,
          rule: pattern,
          category: pattern.includes("pop") ? "popunder" : "ad",
          cosmetic_selectors: cosmeticSelectors
        };
      }
    }

    return {
      blocked: false,
      rule: null,
      category: "none",
      cosmetic_selectors: cosmeticSelectors
    };
  }

  return {
    NATIVE_HOST_NAME,
    DEFAULT_BLOCKED_DOMAINS,
    DEFAULT_ALLOWED_DOMAINS,
    DEFAULT_BLOCKED_PATTERNS,
    DEFAULT_COSMETIC_SELECTORS,
    extractHost,
    domainMatches,
    isDeceptiveOverlay,
    neutralizeOverlayElement,
    scanAndNeutralizeOverlays,
    isSuspiciousPopunderUrl,
    isBlankAnchorTrap,
    neutralizeBlankAnchorTraps,
    applyCosmeticSelectors,
    evaluateLocalFallback
  };
});
