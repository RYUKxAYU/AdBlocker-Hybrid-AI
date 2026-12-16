(function () {
  "use strict";

  const statusBadge = document.getElementById("status-badge");
  const dnsBlocked = document.getElementById("dns-blocked");
  const ipcBlocked = document.getElementById("ipc-blocked");
  const overlaysCount = document.getElementById("overlays-count");
  const popundersCount = document.getElementById("popunders-count");
  const reloadBtn = document.getElementById("reload-btn");

  function refreshStats() {
    chrome.runtime.sendMessage({ type: "get_stats", payload: {} }, function (resp) {
      if (!resp || !resp.ok || !resp.payload) {
        statusBadge.textContent = "Fallback";
        statusBadge.className = "badge";
        return;
      }
      const p = resp.payload;
      statusBadge.textContent = p.native_connected ? "Daemon Connected" : "Local Fallback";
      statusBadge.className = p.native_connected ? "badge ok" : "badge";
      dnsBlocked.textContent = String(p.dns_blocked || 0);
      ipcBlocked.textContent = String(p.ipc_blocked || 0);
      overlaysCount.textContent = String(p.overlays_neutralized || 0);
      popundersCount.textContent = String(p.popunders_blocked || 0);
    });
  }

  reloadBtn.addEventListener("click", function () {
    reloadBtn.disabled = true;
    reloadBtn.textContent = "Reloading...";
    chrome.runtime.sendMessage({ type: "reload_rules", payload: { rules_path: "" } }, function () {
      reloadBtn.disabled = false;
      reloadBtn.textContent = "Reload Filter Rules";
      refreshStats();
    });
  });

  refreshStats();
})();
