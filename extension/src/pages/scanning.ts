import { sendMessage } from "../shared/browser";
import { safeDecodeParam, safeParseUrl } from "../shared/urlUtils";

const hostLabel = document.getElementById("hostLabel") as HTMLElement;
const statusNote = document.getElementById("statusNote") as HTMLElement;
const stepDual = document.getElementById("stepDual") as HTMLElement;
const cancelBtn = document.getElementById("cancelBtn") as HTMLButtonElement;

cancelBtn.addEventListener("click", () => {
  if (window.history.length > 1) window.history.back();
  else window.location.href = "about:blank";
});

async function run() {
  const params = new URLSearchParams(window.location.search);
  const tabId = Number(params.get("tab") || "-1");
  const target = safeDecodeParam(params.get("target"));
  const parsed = safeParseUrl(target);

  if (!parsed) {
    hostLabel.textContent = "Invalid URL";
    statusNote.textContent = "Navigation target was malformed or unsupported.";
    return;
  }

  hostLabel.textContent = parsed.hostname.toLowerCase();

  try {
    const res = await sendMessage({
      type: "RUN_SCAN_FOR_TAB",
      tabId: Number.isFinite(tabId) && tabId >= 0 ? tabId : undefined,
      targetUrl: parsed.href,
    });
    if (!res?.ok) {
      stepDual.textContent = "Backend unavailable";
      statusNote.textContent = "Applying configured fail mode...";
    }
  } catch {
    stepDual.textContent = "Scan interrupted";
    statusNote.textContent = "You may go back safely and retry.";
  }
}

void run();
