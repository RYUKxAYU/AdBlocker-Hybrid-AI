"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const EXT_DIR = path.resolve(__dirname, "..");
const Guard = require(path.join(EXT_DIR, "guard_core.js"));
const ContentGuard = require(path.join(EXT_DIR, "content_guard.js"));
const Background = require(path.join(EXT_DIR, "background.js"));

/**
 * Lightweight zero-dependency DOM model capable of parsing our HTML test fixture,
 * dispatching click events, observing styles/attributes, and verifying element removal.
 */
class MockElement {
  constructor(tagName, attrs = {}, textContent = "") {
    this.tagName = tagName.toUpperCase();
    this.attributes = {};
    this.style = {};
    this.textContent = textContent;
    this.children = [];
    this.parentNode = null;
    this.removed = false;

    for (const [k, v] of Object.entries(attrs)) {
      this.setAttribute(k, v);
    }
  }

  get id() {
    return this.attributes.id || "";
  }

  set id(val) {
    this.attributes.id = String(val);
  }

  get href() {
    return this.attributes.href || "";
  }

  get target() {
    return this.attributes.target || "";
  }

  get download() {
    return Object.prototype.hasOwnProperty.call(this.attributes, "download");
  }

  setAttribute(name, value) {
    const key = name.toLowerCase();
    this.attributes[key] = value;
    if (key === "style" && typeof value === "string") {
      for (const decl of value.split(";")) {
        const idx = decl.indexOf(":");
        if (idx === -1) continue;
        const prop = decl.slice(0, idx).trim().toLowerCase();
        const val = decl.slice(idx + 1).trim();
        const camel = prop.replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
        this.style[camel] = val;
      }
    }
  }

  getAttribute(name) {
    const key = name.toLowerCase();
    return Object.prototype.hasOwnProperty.call(this.attributes, key) ? this.attributes[key] : null;
  }

  hasAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attributes, name.toLowerCase());
  }

  appendChild(child) {
    child.parentNode = this;
    child.removed = false;
    this.children.push(child);
    return child;
  }

  removeChild(child) {
    const idx = this.children.indexOf(child);
    if (idx !== -1) {
      this.children.splice(idx, 1);
    }
    child.parentNode = null;
    child.removed = true;
    return child;
  }

  remove() {
    if (this.parentNode) {
      this.parentNode.removeChild(this);
    } else {
      this.removed = true;
    }
  }
}

class MockDocument {
  constructor() {
    this.documentElement = new MockElement("html");
    this.head = new MockElement("head");
    this.body = new MockElement("body");
    this.documentElement.appendChild(this.head);
    this.documentElement.appendChild(this.body);
    this.listeners = new Map();
  }

  createElement(tag) {
    return new MockElement(tag);
  }

  _walk(node, out) {
    for (const child of node.children) {
      out.push(child);
      this._walk(child, out);
    }
  }

  getAllElements() {
    const all = [];
    this._walk(this.documentElement, all);
    return all;
  }

  getElementById(id) {
    return this.getAllElements().find((el) => el.id === id) || null;
  }

  querySelectorAll(selector) {
    const all = this.getAllElements();
    if (selector.includes("target='_blank'") || selector.includes('target="_blank"')) {
      return all.filter((el) => el.tagName === "A" && el.getAttribute("target") === "_blank");
    }
    const tags = new Set(selector.split(",").map((s) => s.trim().toUpperCase()));
    return all.filter((el) => tags.has(el.tagName));
  }

  addEventListener(type, fn, opts) {
    const capture = opts === true || (opts && opts.capture);
    const once = Boolean(opts && opts.once);
    const list = this.listeners.get(type) || [];
    list.push({ fn, capture: Boolean(capture), once });
    this.listeners.set(type, list);
  }

  dispatchClick(targetEl) {
    const event = {
      type: "click",
      target: targetEl,
      defaultPrevented: false,
      stopped: false,
      preventDefault() {
        this.defaultPrevented = true;
      },
      stopPropagation() {
        this.stopped = true;
      },
      stopImmediatePropagation() {
        this.stopped = true;
      }
    };

    const list = (this.listeners.get("click") || []).slice();
    const ordered = [
      ...list.filter((l) => l.capture),
      ...list.filter((l) => !l.capture)
    ];

    for (const entry of ordered) {
      if (event.stopped) break;
      entry.fn(event);
      if (entry.once) {
        const current = this.listeners.get("click") || [];
        this.listeners.set("click", current.filter((item) => item !== entry));
      }
    }
    return event;
  }
}

function loadFakeDownloadFixture() {
  const fixturePath = path.join(__dirname, "fixtures", "fake_download_trap.html");
  const html = fs.readFileSync(fixturePath, "utf8");
  const doc = new MockDocument();

  // Parse the key elements from the fixture HTML cleanly
  const tagRegex = /<(a|div)\s+([^>]*)>([\s\S]*?)<\/\1>/gi;
  let match;
  while ((match = tagRegex.exec(html)) !== null) {
    const tag = match[1];
    const attrStr = match[2];
    const text = match[3].trim();
    const attrs = {};
    const attrRegex = /([a-zA-Z0-9_-]+)(?:="([^"]*)")?/g;
    let aMatch;
    while ((aMatch = attrRegex.exec(attrStr)) !== null) {
      attrs[aMatch[1]] = aMatch[2] !== undefined ? aMatch[2] : "";
    }
    doc.body.appendChild(new MockElement(tag, attrs, text));
  }

  // Extract the inline window.open(...) target from fixture script
  const openMatch = html.match(/window\.open\("([^"]+)"\)/);
  const inlinePopunderUrl = openMatch ? openMatch[1] : null;
  return { html, doc, inlinePopunderUrl };
}

test("manifest.json is valid JSON and satisfies Manifest V3 schema requirements", () => {
  const manifestPath = path.join(EXT_DIR, "manifest.json");
  const raw = fs.readFileSync(manifestPath, "utf8");
  const manifest = JSON.parse(raw);

  assert.equal(manifest.manifest_version, 3);
  assert.ok(typeof manifest.name === "string" && manifest.name.length > 0);
  assert.ok(typeof manifest.version === "string" && /^\d+\.\d+\.\d+$/.test(manifest.version));
  assert.ok(Array.isArray(manifest.permissions) && manifest.permissions.includes("nativeMessaging"));
  assert.ok(manifest.background && manifest.background.service_worker === "background.js");
  assert.ok(Array.isArray(manifest.content_scripts) && manifest.content_scripts.length >= 1);

  const cs = manifest.content_scripts[0];
  assert.equal(cs.run_at, "document_start");
  assert.ok(cs.js.includes("guard_core.js"));
  assert.ok(cs.js.includes("content_guard.js"));

  // Ensure every referenced extension file exists on disk
  const filesToVerify = [
    manifest.background.service_worker,
    ...cs.js,
    manifest.action.default_popup
  ];
  for (const rel of filesToVerify) {
    assert.ok(fs.existsSync(path.join(EXT_DIR, rel)), `missing extension file referenced in manifest: ${rel}`);
  }
});

test("content_guard neutralizes fake_download_trap.html overlay, blocks popunder, and keeps real download clickable on Click #1", () => {
  const { doc, inlinePopunderUrl } = loadFakeDownloadFixture();
  assert.equal(inlinePopunderUrl, "https://ads.example.com");

  const hijackerBefore = doc.getElementById("click-hijacker");
  const realDownloadBefore = doc.getElementById("real-download");
  const blankTrapBefore = doc.getElementById("blank-trap");
  assert.ok(hijackerBefore, "fixture must include #click-hijacker");
  assert.ok(realDownloadBefore, "fixture must include #real-download");
  assert.ok(blankTrapBefore, "fixture must include #blank-trap");

  let nativeOpenCalled = 0;
  const win = {
    location: { hostname: "downloads.example.org", href: "https://downloads.example.org/app" },
    navigator: { userActivation: { isActive: true } },
    open(url) {
      nativeOpenCalled += 1;
      return { openedUrl: url };
    },
    getComputedStyle(el) {
      return el.style;
    }
  };

  // Wire the fixture's inline first-click popunder trap
  doc.addEventListener(
    "click",
    () => {
      win.open(inlinePopunderUrl);
    },
    { once: true }
  );

  // Activate content_guard.js
  const guardHandle = ContentGuard.activateContentGuard(win, doc, {
    currentHost: "downloads.example.org"
  });

  // 1. Transparent opacity:0; z-index:9999 click-hijacker and blank popunder trap must be removed/disabled
  assert.equal(doc.getElementById("click-hijacker"), null, "transparent overlay must be removed from DOM");
  assert.equal(hijackerBefore.removed, true);
  assert.equal(hijackerBefore.style.pointerEvents, "none");
  assert.equal(doc.getElementById("blank-trap"), null, "injected target=_blank popunder trap must be removed");
  assert.ok(guardHandle.stats.overlaysNeutralized >= 1);
  assert.ok(guardHandle.stats.blankTrapsNeutralized >= 1);

  // 2. Real download link MUST remain intact and clickable on Click #1
  const realDownload = doc.getElementById("real-download");
  assert.ok(realDownload, "real download link must remain in DOM");
  assert.equal(realDownload.removed, false);
  assert.equal(realDownload.getAttribute("href"), "file.zip");
  assert.equal(realDownload.hasAttribute("download"), true);

  // Simulate Click #1 on the real download link (which also triggers the page's inline window.open trap)
  const clickEvent = doc.dispatchClick(realDownload);
  assert.equal(clickEvent.defaultPrevented, false, "real download click must NOT be prevented");
  assert.equal(nativeOpenCalled, 0, "unauthorized window.open('https://ads.example.com') must be blocked");
  assert.equal(guardHandle.stats.popundersBlocked, 1);

  // 3. Cosmetic hiding stylesheet must be injected
  const styleEl = doc.getElementById("hybrid-adblocker-cosmetic");
  assert.ok(styleEl, "cosmetic stylesheet must be injected");
  assert.ok(styleEl.textContent.includes(".ad-overlay"));
  assert.ok(styleEl.textContent.includes("display: none !important"));

  // 4. Legitimate user-initiated same-origin window.open still works
  const allowedPopup = win.open("https://downloads.example.org/release-notes");
  assert.ok(allowedPopup && allowedPopup.openedUrl === "https://downloads.example.org/release-notes");
  assert.equal(nativeOpenCalled, 1);
});

test("background controller queries Native Messaging host and falls back gracefully when offline", async () => {
  // 1. Offline fallback mode (adblocker.exe not running)
  const offlineChrome = {
    runtime: {
      connectNative() {
        throw new Error("Native host has exited.");
      }
    }
  };
  const offlineCtrl = Background.createBackgroundController(offlineChrome, Guard);
  assert.equal(offlineCtrl.connect(), false);

  const blockedResp = await offlineCtrl.handleMessage({
    type: "check_url",
    payload: {
      url: "https://stats.g.doubleclick.net/r/collect",
      source_url: "https://example.org/",
      resource_type: "script"
    }
  });
  assert.equal(blockedResp.ok, true);
  assert.equal(blockedResp.payload.fallback, true);
  assert.equal(blockedResp.payload.blocked, true);

  const excResp = await offlineCtrl.handleMessage({
    type: "check_url",
    payload: {
      url: "https://allowed.doubleclick.net/safe.js",
      source_url: "https://example.org/",
      resource_type: "script"
    }
  });
  assert.equal(excResp.ok, true);
  assert.equal(excResp.payload.blocked, false);
  assert.equal(excResp.payload.category, "exception");

  const statsOffline = await offlineCtrl.handleMessage({ type: "get_stats", payload: {} });
  assert.equal(statsOffline.payload.native_connected, false);
  assert.equal(statsOffline.payload.ipc_checks, 2);
  assert.equal(statsOffline.payload.ipc_blocked, 1);

  // 2. Online Native Messaging mode
  let messageListener = null;
  let connectedHostName = null;
  const onlineChrome = {
    runtime: {
      connectNative(hostName) {
        connectedHostName = hostName;
        return {
          onMessage: {
            addListener(fn) {
              messageListener = fn;
            }
          },
          onDisconnect: {
            addListener() {}
          },
          postMessage(req) {
            setImmediate(() => {
              messageListener({
                id: req.id,
                ok: true,
                type: req.type,
                payload: {
                  blocked: true,
                  rule: "||ads.example.com^",
                  category: "hosts",
                  cosmetic_selectors: [".ad-banner"]
                },
                error: null
              });
            });
          }
        };
      }
    }
  };

  const onlineCtrl = Background.createBackgroundController(onlineChrome, Guard);
  assert.equal(onlineCtrl.connect(), true);
  assert.equal(connectedHostName, "com.hybrid.adblocker");

  const nativeResp = await onlineCtrl.handleMessage({
    type: "check_url",
    payload: { url: "https://ads.example.com/banner.js", resource_type: "script" }
  });
  assert.equal(nativeResp.ok, true);
  assert.equal(nativeResp.payload.blocked, true);
  assert.equal(nativeResp.payload.category, "hosts");
  assert.equal(nativeResp.payload.fallback, undefined);
});
