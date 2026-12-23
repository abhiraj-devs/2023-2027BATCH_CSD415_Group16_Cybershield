// Minimal origin-verified bridge ONLY injected on CyberShield AI dashboard origins.
// Never exposes API keys, settings, or arbitrary browsing data to the web page.
(() => {
  const ALLOWED_PING = "CYBERSHIELD_EXT_PING";
  const RESPONSE_TYPE = "CYBERSHIELD_EXT_PONG";

  function replyInstalled(targetOrigin: string) {
    window.postMessage(
      {
        type: RESPONSE_TYPE,
        installed: true,
        name: "CyberShield Guard",
        version: "1.0.0",
      },
      targetOrigin
    );
  }

  // Announce presence cleanly once the page is ready
  replyInstalled(window.location.origin);

  window.addEventListener("message", (event: MessageEvent) => {
    if (event.source !== window) return;
    if (event.origin !== window.location.origin) return;
    if (event.data?.type === ALLOWED_PING) {
      replyInstalled(event.origin);
    }
  });
})();
