"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { performance } = require("node:perf_hooks");

const EXT_DIR = path.resolve(__dirname, "..");
const AdaptiveYT = require(path.join(EXT_DIR, "adaptive_yt.js"));
const Background = require(path.join(EXT_DIR, "background.js"));
const Guard = require(path.join(EXT_DIR, "guard_core.js"));

class MockClassList {
  constructor(initial = []) {
    this._set = new Set(initial);
  }
  add(...names) {
    for (const n of names) this._set.add(n);
  }
  remove(...names) {
    for (const n of names) this._set.delete(n);
  }
  contains(name) {
    return this._set.has(name);
  }
}

class MockYTElement {
  constructor(tagName, opts = {}) {
    this.tagName = tagName.toUpperCase();
    this.id = opts.id || "";
    this.classList = new MockClassList(opts.classes || []);
    this.attributes = Object.assign({}, opts.attrs || {});
    this.style = Object.assign({}, opts.style || {});
    this.textContent = opts.textContent || "";
    this.children = [];
    this.muted = Boolean(opts.muted);
    this.playbackRate = opts.playbackRate !== undefined ? opts.playbackRate : 1.0;
    this.clickedCount = 0;
    this._adState = opts.adState !== undefined ? opts.adState : -1;
    this.disabled = Boolean(opts.disabled);
  }

  getAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attributes, name)
      ? this.attributes[name]
      : null;
  }

  appendChild(child) {
    this.children.push(child);
    return child;
  }

  click() {
    this.clickedCount += 1;
  }

  getAdState() {
    return this._adState;
  }

  querySelectorAll(selector) {
    const out = [];
    const walk = (node) => {
      for (const child of node.children) {
        if (matchesSimpleSelector(child, selector)) {
          out.push(child);
        }
        walk(child);
      }
    };
    walk(this);
    return out;
  }
}

function matchesSimpleSelector(el, selector) {
  const parts = selector.split(",").map((s) => s.trim());
  for (const part of parts) {
    if (part === "button" && el.tagName === "BUTTON") return true;
    if (part === '[role="button"]' && el.getAttribute("role") === "button") return true;
    if (part === "video" && el.tagName === "VIDEO") return true;
    if (part === "audio" && el.tagName === "AUDIO") return true;
    if (part.startsWith(".") && el.classList.contains(part.slice(1))) return true;
    if (part.startsWith("#") && el.id === part.slice(1)) return true;
  }
  return false;
}

class MockYTDocument {
  constructor(player, adModule, mediaElements) {
    this.player = player;
    this.adModule = adModule;
    this.mediaElements = mediaElements;
  }

  getElementById(id) {
    if (id === "movie_player") return this.player;
    return null;
  }

  querySelector(selector) {
    if (selector === "#movie_player") return this.player;
    if (selector === ".ytp-ad-module") return this.adModule;
    return null;
  }

  querySelectorAll(selector) {
    if (selector === "video, audio") return this.mediaElements;
    return [];
  }
}

test("Recursive JSON Sanitization strips nested ad keys and novel *ad*slot* keys while preserving playback data", async () => {
  const fakeJson = {
    parse: JSON.parse,
    stringify: JSON.stringify
  };

  const payloadObj = {
    videoDetails: {
      videoId: "dQw4w9WgXcQ",
      title: "Legitimate Video",
      lengthSeconds: "212"
    },
    streamingData: {
      expiresInSeconds: "21540",
      formats: [{ itag: 18, url: "https://rr1---sn-test.googlevideo.com/videoplayback" }]
    },
    adPlacements: [{ adPlacementRenderer: { config: "preroll" } }],
    playerAds: [{ playerLegacyDesktopWatchAdsRenderer: {} }],
    adSlots: [{ adSlotRenderer: { slotId: "slot-1" } }],
    adBreakParams: "serialized-ad-break-params",
    nested: {
      level2: {
        level3: {
          instreamAdBreak: { breakOffsetMs: 30000 },
          level4: {
            linearAdSequenceRenderer: { linearAds: [1, 2, 3] },
            level5: {
              novelCustomAdBreakSlot: { injected: true },
              midroll_ad_slot_v2: { active: true },
              keepMe: "safe-metadata"
            }
          }
        }
      }
    }
  };

  const rawPayload = JSON.stringify(payloadObj);

  const win = {
    JSON: fakeJson,
    fetch: async () => ({
      headers: { get: () => "application/json" },
      text: async () => rawPayload,
      json: async () => JSON.parse(rawPayload)
    })
  };

  const handle = AdaptiveYT.activateAdaptiveYouTubeGuard(win, null, { disableInterval: true });
  try {
    // 1. Verify wrapped JSON.parse strips all ad keys across nested depths
    const parsed = win.JSON.parse(rawPayload);
    assert.equal(parsed.adPlacements, undefined);
    assert.equal(parsed.playerAds, undefined);
    assert.equal(parsed.adSlots, undefined);
    assert.equal(parsed.adBreakParams, undefined);
    assert.equal(parsed.nested.level2.level3.instreamAdBreak, undefined);
    assert.equal(parsed.nested.level2.level3.level4.linearAdSequenceRenderer, undefined);
    assert.equal(parsed.nested.level2.level3.level4.level5.novelCustomAdBreakSlot, undefined);
    assert.equal(parsed.nested.level2.level3.level4.level5.midroll_ad_slot_v2, undefined);

    // Legitimate video playback structures MUST remain completely intact
    assert.deepEqual(parsed.videoDetails, payloadObj.videoDetails);
    assert.deepEqual(parsed.streamingData, payloadObj.streamingData);
    assert.equal(parsed.nested.level2.level3.level4.level5.keepMe, "safe-metadata");

    // 2. Verify wrapped window.fetch sanitizes /youtubei/v1/player responses
    const resp = await win.fetch("https://www.youtube.com/youtubei/v1/player?key=test");
    const fetchedJson = await resp.json();
    assert.equal(fetchedJson.adPlacements, undefined);
    assert.equal(fetchedJson.playerAds, undefined);
    assert.equal(fetchedJson.adSlots, undefined);
    assert.equal(fetchedJson.nested.level2.level3.level4.level5.novelCustomAdBreakSlot, undefined);
    assert.deepEqual(fetchedJson.videoDetails, payloadObj.videoDetails);
    assert.deepEqual(fetchedJson.streamingData, payloadObj.streamingData);
  } finally {
    handle.disconnect();
  }
});

test("Audio-Only Ad Recovery restores hidden <video>, mutes/fast-forwards at 16x, clicks obfuscated skip button, and cleanly restores playback", () => {
  const player = new MockYTElement("div", {
    id: "movie_player",
    classes: ["html5-video-player", "ad-showing"],
    adState: 1
  });

  const video = new MockYTElement("video", {
    style: { display: "none" },
    muted: false,
    playbackRate: 1.0
  });
  const audio = new MockYTElement("audio", {
    muted: false,
    playbackRate: 1.0
  });

  const adModule = new MockYTElement("div", {
    classes: ["ytp-ad-module"]
  });
  // Obfuscated button inside .ytp-ad-module (no predictable .ytp-ad-skip-button class)
  const obfuscatedSkipBtn = new MockYTElement("button", {
    classes: ["x9k2_obfuscated_btn"],
    textContent: "Skip"
  });
  const hiddenBtn = new MockYTElement("div", {
    attrs: { role: "button" },
    style: { display: "none" }
  });
  adModule.appendChild(obfuscatedSkipBtn);
  adModule.appendChild(hiddenBtn);

  const doc = new MockYTDocument(player, adModule, [video, audio]);

  let registeredIntervalMs = null;
  let clearedIntervalId = null;
  const win = {
    JSON: { parse: JSON.parse, stringify: JSON.stringify },
    getComputedStyle(el) {
      return el.style;
    },
    setInterval(fn, ms) {
      registeredIntervalMs = ms;
      return 42;
    },
    clearInterval(id) {
      clearedIntervalId = id;
    }
  };

  const handle = AdaptiveYT.activateAdaptiveYouTubeGuard(win, doc);
  try {
    assert.equal(registeredIntervalMs, 150, "ad recovery loop must schedule on 150ms interval");

    // Tick while ad is active (ad-showing + getAdState() === 1 + hidden <video>)
    const adDetected = handle.runAdRecoveryTick();
    assert.equal(adDetected, true);
    assert.notEqual(video.style.display, "none", "<video> display:none must be cleared immediately");
    assert.equal(video.muted, true, "<video> must be muted during ad");
    assert.equal(video.playbackRate, 16.0, "<video> playbackRate must be set to 16.0 during ad");
    assert.equal(audio.muted, true, "<audio> must be muted during ad");
    assert.equal(audio.playbackRate, 16.0, "<audio> playbackRate must be set to 16.0 during ad");
    assert.equal(obfuscatedSkipBtn.clickedCount, 1, "visible button inside .ytp-ad-module must be clicked");
    assert.equal(hiddenBtn.clickedCount, 0, "hidden button must not be clicked");

    // Simulate ad ending cleanly
    player.classList.remove("ad-showing");
    player._adState = -1;
    adModule.children = [];
    adModule.textContent = "";

    const adStillActive = handle.runAdRecoveryTick();
    assert.equal(adStillActive, false);
    assert.equal(video.muted, false, "<video> muted must restore to false after ad ends");
    assert.equal(video.playbackRate, 1.0, "<video> playbackRate must restore to 1.0 after ad ends");
    assert.equal(audio.muted, false, "<audio> muted must restore to false after ad ends");
    assert.equal(audio.playbackRate, 1.0, "<audio> playbackRate must restore to 1.0 after ad ends");
  } finally {
    handle.disconnect();
    assert.equal(clearedIntervalId, 42);
  }
});

test("Fast-Path Latency Check: non-ad JSON payloads bypass deep object traversal in < 1ms", () => {
  const fakeJson = {
    parse: JSON.parse,
    stringify: JSON.stringify
  };
  const win = { JSON: fakeJson };
  const handle = AdaptiveYT.activateAdaptiveYouTubeGuard(win, null, { disableInterval: true });

  // Build a realistic non-ad YouTube browse/comments JSON payload (~30 KB)
  const items = [];
  for (let i = 0; i < 200; i++) {
    items.push({
      id: "vid-" + i,
      title: "Normal Video Item #" + i,
      channel: "Creator " + i,
      views: 10000 + i,
      thumbnails: [{ url: "https://i.ytimg.com/vi/abc/hqdefault.jpg", width: 480, height: 360 }]
    });
  }
  const nonAdPayload = JSON.stringify({
    videoDetails: { videoId: "abc123", title: "Clean Stream" },
    contents: { items }
  });

  // Warm up V8 JIT once
  win.JSON.parse(nonAdPayload);
  const beforeSanitizeCount = handle.state.sanitizedPayloads;

  const start = performance.now();
  const parsed = win.JSON.parse(nonAdPayload);
  const elapsedMs = performance.now() - start;

  try {
    assert.equal(handle.state.sanitizedPayloads, beforeSanitizeCount, "non-ad payload must bypass deep sanitizer");
    assert.equal(parsed.videoDetails.videoId, "abc123");
    assert.equal(parsed.contents.items.length, 200);
    assert.ok(elapsedMs < 1.0, `expected non-ad JSON fast-path < 1ms, took ${elapsedMs.toFixed(4)}ms`);
  } finally {
    handle.disconnect();
  }
});

test("Adaptive Beacon Discovery excludes protected domains and background.js syncs MV3 DNR rules on DNR_UPDATED", async () => {
  // 1. PerformanceObserver beacon discovery in MAIN world
  let perfCallback = null;
  const postedMessages = [];
  const win = {
    JSON: { parse: JSON.parse, stringify: JSON.stringify },
    PerformanceObserver: class MockPerfObserver {
      constructor(cb) {
        perfCallback = cb;
      }
      observe() {}
      disconnect() {}
    },
    postMessage(msg) {
      postedMessages.push(msg);
    }
  };

  const handle = AdaptiveYT.activateAdaptiveYouTubeGuard(win, null, { disableInterval: true });
  try {
    assert.ok(typeof perfCallback === "function", "PerformanceObserver must be registered");
    perfCallback({
      getEntries: () => [
        { name: "https://rr2---sn-abc.googlevideo.com/ptracking?video=1" },
        { name: "https://www.youtube.com/api/stats/ads?ad=1" },
        { name: "https://telemetry.novel-ad-beacon.test/pagead/viewthrough" },
        { name: "https://telemetry.novel-ad-beacon.test/ptracking?dup=1" }
      ]
    });

    assert.equal(postedMessages.length, 1, "only non-protected deduplicated beacon domain must be posted");
    assert.deepEqual(postedMessages[0], {
      type: "HYBRID_AD_LEARN_DOMAIN",
      domain: "telemetry.novel-ad-beacon.test"
    });
  } finally {
    handle.disconnect();
  }

  // 2. Background service worker forwards HYBRID_AD_LEARN_DOMAIN and updates MV3 DNR on DNR_UPDATED
  let nativeMessageListener = null;
  const sentToNative = [];
  const dnrUpdates = [];

  const mockChrome = {
    runtime: {
      connectNative() {
        return {
          onMessage: {
            addListener(fn) {
              nativeMessageListener = fn;
            }
          },
          onDisconnect: { addListener() {} },
          postMessage(msg) {
            sentToNative.push(msg);
          }
        };
      }
    },
    declarativeNetRequest: {
      async getDynamicRules() {
        return [{ id: 1 }];
      },
      async updateDynamicRules(update) {
        dnrUpdates.push(update);
      }
    }
  };

  const ctrl = Background.createBackgroundController(mockChrome, Guard);
  assert.equal(ctrl.connect(), true);

  // Protected domain rejected
  const rejected = await ctrl.handleMessage({
    type: "HYBRID_AD_LEARN_DOMAIN",
    domain: "googlevideo.com"
  });
  assert.equal(rejected.ok, false);
  assert.equal(sentToNative.length, 0);

  // Novel tracker forwarded fire-and-forget as LEARN_DOMAIN
  const accepted = await ctrl.handleMessage({
    type: "HYBRID_AD_LEARN_DOMAIN",
    domain: "telemetry.novel-ad-beacon.test"
  });
  assert.equal(accepted.ok, true);
  assert.deepEqual(sentToNative[0], {
    type: "LEARN_DOMAIN",
    domain: "telemetry.novel-ad-beacon.test"
  });

  // Simulate async DNR_UPDATED push from Go daemon (including a rogue protected rule to confirm filtering)
  nativeMessageListener({
    type: "DNR_UPDATED",
    ok: true,
    domain: "telemetry.novel-ad-beacon.test",
    payload: {
      domain: "telemetry.novel-ad-beacon.test",
      rules: [
        {
          id: 1,
          priority: 1,
          action: { type: "block" },
          condition: {
            urlFilter: "||telemetry.novel-ad-beacon.test^",
            resourceTypes: ["script", "xmlhttprequest", "ping"]
          }
        },
        {
          id: 2,
          priority: 1,
          action: { type: "block" },
          condition: {
            urlFilter: "||googlevideo.com^",
            resourceTypes: ["media"]
          }
        }
      ]
    }
  });

  // Allow microtask queue for async updateDynamicRules to settle
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(dnrUpdates.length, 1, "updateDynamicRules must be called on DNR_UPDATED");
  assert.equal(dnrUpdates[0].addRules.length, 1, "protected domain DNR rule must be stripped");
  assert.equal(dnrUpdates[0].addRules[0].condition.urlFilter, "||telemetry.novel-ad-beacon.test^");

  // 3. Verify manifest.json permissions and MAIN-world YouTube content script registration
  const manifest = JSON.parse(fs.readFileSync(path.join(EXT_DIR, "manifest.json"), "utf8"));
  assert.ok(manifest.permissions.includes("declarativeNetRequest"));
  const ytMain = manifest.content_scripts.find(
    (cs) => cs.world === "MAIN" && Array.isArray(cs.js) && cs.js.includes("adaptive_yt.js")
  );
  assert.ok(ytMain, "manifest must register adaptive_yt.js in MAIN world");
  assert.deepEqual(ytMain.matches, ["*://*.youtube.com/*"]);
  assert.equal(ytMain.run_at, "document_start");
});
