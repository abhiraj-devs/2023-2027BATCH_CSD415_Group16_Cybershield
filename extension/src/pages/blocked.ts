import { getActiveTab, sendMessage } from "../shared/browser";
import { defangUrl, safeDecodeParam, safeParseUrl } from "../shared/urlUtils";
import type { ScanVerdict } from "../shared/types";

function el<T extends HTMLElement = HTMLElement>(id: string): T {
  return document.getElementById(id) as T;
}

function goBackSafely() {
  if (window.history.length > 1) {
    window.history.back();
    setTimeout(() => {
      // Fallback if history.back() stays on blocked page
      if (document.visibilityState === "visible") {
        window.location.href = "about:blank";
      }
    }, 350);
  } else {
    window.location.href = "about:blank";
  }
}

function renderVerdict(verdict: ScanVerdict | null, fallbackTarget: string, fallbackSource: string, fallbackDomain: string) {
  const card = el("cardRoot");
  const badge = el("verdictBadge");
  const headline = el("headline");
  const subline = el("subline");
  const defangedEl = el("defangedUrl");
  const riskText = el("riskScoreText");
  const riskFill = el("riskMeterFill");
  const e1Val = el("engine1Value");
  const e1Meta = el("engine1Meta");
  const e2Val = el("engine2Value");
  const e2Meta = el("engine2Meta");
  const consVal = el("consensusValue");
  const consMeta = el("consensusMeta");
  const indicatorsList = el("indicatorsList");
  const xaiText = el("xaiText");

  const displayTarget = verdict?.url || fallbackTarget || (fallbackDomain ? `https://${fallbackDomain}/` : "");
  const defanged = defangUrl(displayTarget || fallbackDomain || "unknown");
  defangedEl.textContent = defanged;

  const isBlocklist = fallbackSource === "blocklist" || verdict?.verdict === "BLOCKLIST_MATCH";
  const isSuspicious = verdict?.verdict === "SUSPICIOUS" || verdict?.verdict === "OFFLINE_BLOCK";
  const isDiscordant = verdict?.dualEngine?.consensus?.agreement === "DISAGREEMENT";

  if (isBlocklist) {
    card.className = "interstitial-card danger";
    badge.className = "badge badge-danger";
    badge.textContent = "KNOWN THREAT BLOCKLIST";
    headline.textContent = "Known Malicious Site Blocked";
    subline.textContent = "This destination matched an active CyberShield AI threat-intelligence blocklist rule before any page content loaded.";
  } else if (isDiscordant || isSuspicious) {
    card.className = "interstitial-card warn";
    badge.className = "badge badge-warn";
    badge.textContent = isDiscordant ? "SUSPICIOUS — ENGINES DISAGREE" : "SUSPICIOUS — CAUTION";
    headline.textContent = verdict?.verdict === "OFFLINE_BLOCK"
      ? "Navigation Paused — Backend Offline"
      : "Potentially Unsafe Website Intercepted";
    subline.textContent = verdict?.verdict === "OFFLINE_BLOCK"
      ? "Fail-Closed protection is enabled and the CyberShield AI API could not be reached."
      : "CyberShield AI detected elevated phishing indicators or disagreement between the two scanning engines.";
  } else {
    card.className = "interstitial-card danger";
    badge.className = "badge badge-danger";
    badge.textContent = "CONFIRMED PHISHING";
    headline.textContent = "Phishing Attack Prevented";
    subline.textContent = "Both CyberShield AI engines flagged high-confidence phishing or credential-theft indicators on this destination.";
  }

  const score = Math.max(0, Math.min(100, Number(verdict?.riskScore ?? (isBlocklist ? 96 : 80))));
  riskText.textContent = `${score} / 100`;
  riskFill.style.width = `${score}%`;
  riskFill.style.background = isSuspicious || isDiscordant ? "#f59e0b" : "#ef4444";

  if (verdict?.dualEngine) {
    const d = verdict.dualEngine;
    e1Val.textContent = `${Math.round(Number(d.engine1.probability ?? 0))}% Risk`;
    e1Val.style.color = d.engine1.isPhishing ? "#f87171" : "#34d399";
    e1Meta.textContent = `Cloud: ${String(d.engine1.status || "UNKNOWN")}${d.engine1.latencyMs ? ` • ${d.engine1.latencyMs}ms` : ""}`;

    e2Val.textContent = `${Math.round(Number(d.engine2.riskScore ?? 0))} / 100`;
    e2Val.style.color = d.engine2.classification === "PHISHING" ? "#f87171" : d.engine2.classification === "SUSPICIOUS" ? "#fbbf24" : "#34d399";
    e2Meta.textContent = `Verdict: ${String(d.engine2.classification)}`;

    consVal.textContent = d.consensus.agreement === "DISAGREEMENT" ? "DISCORDANT" : "AGREEMENT";
    consVal.style.color = d.consensus.agreement === "DISAGREEMENT" ? "#fbbf24" : "#f87171";
    consMeta.textContent = `Confidence: ${Math.round(Number(d.consensus.confidence ?? 0.9) * 100)}%`;
  } else if (isBlocklist) {
    e1Val.textContent = "BLOCKLIST";
    e1Val.style.color = "#f87171";
    e1Meta.textContent = "Tier-1 declarative rule";
    e2Val.textContent = "IOC MATCH";
    e2Val.style.color = "#f87171";
    e2Meta.textContent = fallbackDomain ? `Host: ${fallbackDomain}` : "Verified threat feed";
    consVal.textContent = "AGREEMENT";
    consVal.style.color = "#f87171";
    consMeta.textContent = "Zero-latency pre-render block";
  } else {
    e1Val.textContent = String(verdict?.cloudStatus || "OFFLINE");
    e2Val.textContent = `${score} / 100`;
    consVal.textContent = String(verdict?.verdict || "FLAGGED");
  }

  // Strict XSS-safe DOM list rendering (textContent only)
  while (indicatorsList.firstChild) indicatorsList.removeChild(indicatorsList.firstChild);
  const indicators = verdict?.indicators?.length
    ? verdict.indicators
    : isBlocklist
    ? [`Matched active CyberShield threat-intelligence IOC (${fallbackDomain || "verified rule"}).`]
    : ["Suspicious phishing or impersonation pattern flagged."];
  for (const item of indicators) {
    const li = document.createElement("li");
    li.textContent = String(item);
    indicatorsList.appendChild(li);
  }

  xaiText.textContent =
    verdict?.aiExplanation ||
    (isBlocklist
      ? "This domain appeared in CyberShield AI's active phishing or malware threat-intelligence blocklist. Navigation was blocked at the browser network layer before any untrusted script could execute."
      : "CyberShield Guard halted this request before rendering because structural and behavioral indicators matched known phishing tactics.");

  // Wire Copy Defanged URL
  el("copyBtn").addEventListener("click", () => {
    navigator.clipboard?.writeText(defanged).then(
      () => {
        el("copyBtn").textContent = "Copied!";
        setTimeout(() => (el("copyBtn").textContent = "Copy Defanged URL"), 1500);
      },
      () => {}
    );
  });

  // Wire Back to Safety
  el("backBtn").addEventListener("click", goBackSafely);

  // Wire Report False Positive (HITL queue)
  el("feedbackBtn").addEventListener("click", async () => {
    const btn = el<HTMLButtonElement>("feedbackBtn");
    const status = el("feedbackStatus");
    btn.disabled = true;
    status.textContent = "Submitting to SOC queue...";
    const res = await sendMessage({
      type: "SUBMIT_FEEDBACK",
      url: displayTarget || fallbackDomain,
      reason: "User reported potential false positive from blocked.html interstitial.",
      verdict: verdict?.verdict || (isBlocklist ? "BLOCKLIST_MATCH" : "FLAGGED"),
      scanId: verdict?.id,
    });
    status.textContent = res?.ok ? "Submitted for analyst review." : (res?.message || "Submission failed.");
    status.style.color = res?.ok ? "#34d399" : "#f87171";
  });

  // Wire Proceed Anyway (one-time session bypass)
  el("proceedBtn").addEventListener("click", async () => {
    const parsed = safeParseUrl(displayTarget);
    if (!parsed) return;
    const activeTab = await getActiveTab();
    await sendMessage({ type: "REGISTER_BYPASS", tabId: activeTab?.id, url: parsed.href });
    window.location.href = parsed.href;
  });
}

async function init() {
  const params = new URLSearchParams(window.location.search);
  const token = params.get("token") || "";
  const fallbackTarget = safeDecodeParam(params.get("target"));
  const fallbackSource = safeDecodeParam(params.get("source"));
  const fallbackDomain = safeDecodeParam(params.get("domain"));

  let verdict: ScanVerdict | null = null;
  if (token) {
    try {
      const res = await sendMessage({ type: "GET_SCAN_TOKEN", token });
      if (res?.ok && res.verdict) verdict = res.verdict;
    } catch {
      verdict = null;
    }
  }
  renderVerdict(verdict, fallbackTarget, fallbackSource, fallbackDomain);
}

void init();
