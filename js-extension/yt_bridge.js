(function () {
  "use strict";

  const PROTECTED_DOMAINS = [
    "googlevideo.com",
    "youtube.com",
    "ytimg.com",
    "googleapis.com"
  ];

  function isProtectedDomain(host) {
    if (!host || typeof host !== "string") return true;
    const normalized = host.trim().toLowerCase().replace(/^\.+|\.+$/g, "");
    if (!normalized) return true;
    return PROTECTED_DOMAINS.some(
      (p) => normalized === p || normalized.endsWith("." + p)
    );
  }

  const forwarded = new Set();

  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("message", function (event) {
      if (!event || event.source !== window || !event.data) {
        return;
      }
      if (event.data.type !== "HYBRID_AD_LEARN_DOMAIN") {
        return;
      }
      const domain =
        typeof event.data.domain === "string"
          ? event.data.domain.trim().toLowerCase().replace(/\.$/, "")
          : "";
      if (!domain || isProtectedDomain(domain) || forwarded.has(domain)) {
        return;
      }
      forwarded.add(domain);

      if (
        typeof chrome !== "undefined" &&
        chrome.runtime &&
        typeof chrome.runtime.sendMessage === "function"
      ) {
        try {
          chrome.runtime.sendMessage({
            type: "HYBRID_AD_LEARN_DOMAIN",
            domain
          });
        } catch (_) {
          // Ignore transient service worker wake-up errors
        }
      }
    });
  }
})();
