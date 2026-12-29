import type {
  AlertIntegrationConfig,
  SecurityAlert,
  AlertCounts,
} from "../types";

export interface AlertsAuditPdfOptions {
  alerts: SecurityAlert[];
  counts?: AlertCounts | null;
  integrations?: AlertIntegrationConfig | null;
  activeFilters?: {
    status?: string;
    severity?: string;
    source?: string;
    query?: string;
  };
  exportedBy?: string;
  exportedRole?: string;
}

/**
 * Normalizes strings for built-in jsPDF Helvetica Type1 encoding so smart dashes,
 * ellipses, emojis, or control characters never corrupt width measurement or layout.
 */
export function sanitizePdfText(raw: unknown, maxLen = 400): string {
  return String(raw ?? "")
    .replace(/[\u2013\u2014]/g, "--")
    .replace(/\u2026/g, "...")
    .replace(/[\u2022\u00B7]/g, "|")
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/[^\x20-\x7E\n]/g, " ")
    .replace(/[\u0000-\u0009\u000B-\u001F\u007F]/g, " ")
    .replace(/[ \t]+/g, " ")
    .trim()
    .slice(0, maxLen);
}

async function computeSha256Hex(input: string): Promise<string> {
  try {
    const enc = new TextEncoder().encode(input);
    const digest = await crypto.subtle.digest("SHA-256", enc);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  } catch {
    let hash = 0;
    for (let i = 0; i < input.length; i++) {
      hash = (hash * 31 + input.charCodeAt(i)) >>> 0;
    }
    return hash.toString(16).padStart(8, "0");
  }
}

export function buildAuditPdfFilename(activeFilters?: AlertsAuditPdfOptions["activeFilters"]): string {
  const dateStr = new Date().toISOString().split("T")[0];
  const parts: string[] = [];
  if (activeFilters?.severity && activeFilters.severity !== "ALL") {
    parts.push(activeFilters.severity.replace(/[^A-Za-z0-9]/g, "").toUpperCase());
  }
  if (activeFilters?.status && activeFilters.status !== "ALL") {
    parts.push(activeFilters.status.replace(/[^A-Za-z0-9]/g, "").toUpperCase());
  }
  const suffix = parts.length > 0 ? `_${parts.join("_")}` : "";
  return `CyberShield_Audit${suffix}_${dateStr}.pdf`;
}

export async function downloadAlertsAuditPDF(options: AlertsAuditPdfOptions): Promise<string> {
  const [{ default: jsPDF }, { default: autoTable }] = await Promise.all([
    import("jspdf"),
    import("jspdf-autotable"),
  ]);

  const {
    alerts = [],
    counts,
    integrations,
    activeFilters,
    exportedBy = "Guest Viewer",
    exportedRole = "guest",
  } = options;

  const doc = new jsPDF({
    orientation: "portrait",
    unit: "pt",
    format: "a4",
  });

  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 36;
  const contentWidth = pageWidth - margin * 2;
  const now = new Date();
  const localStr = sanitizePdfText(now.toLocaleString("en-US", { dateStyle: "medium", timeStyle: "short" }));
  const utcStr = sanitizePdfText(now.toISOString().replace("T", " ").slice(0, 19) + " UTC");
  const reportId = `CS-SOC-${now.toISOString().slice(0, 10).replace(/-/g, "")}-${Math.floor(1000 + Math.random() * 9000)}`;

  const totalCount = counts?.total ?? alerts.length;
  const unackCount = alerts.filter((a) => (a.status || (a.acknowledged ? "ACKNOWLEDGED" : "NEW")) === "NEW").length;
  const invCount = alerts.filter((a) => a.status === "INVESTIGATING").length;
  const resCount = alerts.filter((a) => a.status === "RESOLVED").length;
  const fpCount = alerts.filter((a) => a.status === "FALSE_POSITIVE").length;

  const sevCounts = {
    CRITICAL: alerts.filter((a) => String(a.severity).toUpperCase() === "CRITICAL").length,
    HIGH: alerts.filter((a) => String(a.severity).toUpperCase() === "HIGH").length,
    MEDIUM: alerts.filter((a) => String(a.severity).toUpperCase() === "MEDIUM").length,
    LOW: alerts.filter((a) => {
      const s = String(a.severity).toUpperCase();
      return s === "LOW" || s === "INFO";
    }).length,
  };

  const scopeParts: string[] = [];
  if (activeFilters?.status && activeFilters.status !== "ALL") scopeParts.push(`Status=${activeFilters.status}`);
  if (activeFilters?.severity && activeFilters.severity !== "ALL") scopeParts.push(`Severity=${activeFilters.severity}`);
  if (activeFilters?.source && activeFilters.source !== "ALL") scopeParts.push(`Source=${activeFilters.source}`);
  if (activeFilters?.query) scopeParts.push(`Search="${activeFilters.query}"`);
  const filterScopeText = sanitizePdfText(scopeParts.length > 0 ? scopeParts.join(", ") : "All Recorded Incidents");

  const sealPayload = JSON.stringify({
    reportId,
    utcStr,
    exportedBy,
    exportedRole,
    visibleAlerts: alerts.length,
    totalCount,
    sevCounts,
    threshold: integrations?.alertThreshold || "MEDIUM",
  });
  const integrityHash = await computeSha256Hex(sealPayload);

  // Header Banner (Light print-friendly palette with deep slate header & emerald bar)
  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageWidth, 94, "F");
  doc.setFillColor(16, 185, 129);
  doc.rect(0, 91, pageWidth, 3, "F");

  doc.setTextColor(16, 185, 129);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(8.5);
  doc.text("CYBERSHIELD AI  //  SOC SECURITY OPERATIONS CENTER", margin, 25);

  doc.setTextColor(255, 255, 255);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(15.5);
  doc.text("SOC Security Alert & Compliance Audit Report", margin, 46);

  doc.setFont("helvetica", "normal");
  doc.setFontSize(7.8);
  doc.setTextColor(203, 213, 225);
  doc.text(`Report ID: ${reportId}   |   Local: ${localStr}   |   UTC: ${utcStr}`, margin, 63);
  doc.setTextColor(148, 163, 184);
  doc.text(
    sanitizePdfText(`Exported By: ${exportedBy} (${exportedRole.toUpperCase()})   |   Scope: ${filterScopeText}`, 115),
    margin,
    78
  );

  let y = 112;

  // 1. Executive Summary KPI Strip
  doc.setFont("helvetica", "bold");
  doc.setFontSize(10.5);
  doc.setTextColor(15, 23, 42);
  doc.text("1. Executive Incident Posture & Severity Breakdown", margin, y);
  y += 10;

  const kpis = [
    { label: "INCIDENTS (SCOPE)", val: String(alerts.length), sub: `${totalCount} Queue Total`, color: [15, 23, 42] },
    { label: "UNACKNOWLEDGED", val: String(unackCount), sub: "Status: NEW", color: unackCount > 0 ? [220, 38, 38] : [5, 150, 105] },
    { label: "INVESTIGATING", val: String(invCount), sub: "Active Triage", color: [217, 119, 6] },
    { label: "RESOLVED", val: String(resCount), sub: "Closed Incidents", color: [5, 150, 105] },
    { label: "FALSE POSITIVE", val: String(fpCount), sub: "Suppressed", color: [71, 85, 105] },
  ];

  const gap = 6;
  const boxW = (contentWidth - gap * 4) / 5;
  kpis.forEach((k, idx) => {
    const bx = margin + idx * (boxW + gap);
    doc.setFillColor(248, 250, 252);
    doc.setDrawColor(203, 213, 225);
    doc.roundedRect(bx, y, boxW, 44, 3, 3, "FD");
    doc.setFont("helvetica", "bold");
    doc.setFontSize(6);
    doc.setTextColor(100, 116, 139);
    doc.text(k.label, bx + 6, y + 12);
    doc.setFontSize(13);
    doc.setTextColor(k.color[0], k.color[1], k.color[2]);
    doc.text(k.val, bx + 6, y + 27);
    doc.setFont("helvetica", "normal");
    doc.setFontSize(5.8);
    doc.setTextColor(100, 116, 139);
    doc.text(k.sub, bx + 6, y + 38);
  });
  y += 54;

  // Severity & Source Breakdown Line
  const sourceCounts = new Map<string, number>();
  for (const a of alerts) {
    const src = sanitizePdfText(a.source || "SYSTEM", 32);
    sourceCounts.set(src, (sourceCounts.get(src) || 0) + 1);
  }
  const sourceSummary =
    Array.from(sourceCounts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5)
      .map(([k, v]) => `${k}: ${v}`)
      .join(" | ") || "None";

  doc.setFillColor(241, 245, 249);
  doc.setDrawColor(203, 213, 225);
  doc.roundedRect(margin, y, contentWidth, 26, 2, 2, "FD");
  doc.setFont("helvetica", "bold");
  doc.setFontSize(7.2);
  doc.setTextColor(30, 41, 59);
  doc.text(
    sanitizePdfText(
      `Severity: CRITICAL (${sevCounts.CRITICAL}) | HIGH (${sevCounts.HIGH}) | MEDIUM (${sevCounts.MEDIUM}) | LOW (${sevCounts.LOW})     Sources: ${sourceSummary}`,
      140
    ),
    margin + 8,
    y + 16
  );
  y += 40;

  // 2. Incident Log Table
  doc.setFont("helvetica", "bold");
  doc.setFontSize(10.5);
  doc.setTextColor(15, 23, 42);
  doc.text(`2. Incident Log (${alerts.length})`, margin, y);
  y += 8;

  const alertRows =
    alerts.length > 0
      ? alerts.map((a) => {
          const status = sanitizePdfText(a.status || (a.acknowledged ? "ACKNOWLEDGED" : "NEW"), 18);
          const indicator = a.metadata?.cveId || a.metadata?.indicator || "";
          const titlePart = sanitizePdfText(a.title, 140);
          const indicatorPart = indicator ? `\nIOC: ${sanitizePdfText(indicator, 75)}` : "";
          const detected = a.createdAt
            ? sanitizePdfText(
                new Date(a.createdAt).toLocaleString("en-US", {
                  month: "short",
                  day: "numeric",
                  hour: "2-digit",
                  minute: "2-digit",
                }),
                32
              )
            : "N/A";
          const noteCount = Array.isArray(a.notes) ? a.notes.length : 0;
          const ackInfo = sanitizePdfText(
            [a.acknowledgedBy || "-", noteCount > 0 ? `(${noteCount} note${noteCount > 1 ? "s" : ""})` : ""]
              .filter(Boolean)
              .join(" "),
            60
          );

          return [
            sanitizePdfText(a.id, 18),
            sanitizePdfText(String(a.severity || "LOW").toUpperCase() === "INFO" ? "LOW" : a.severity, 12),
            status,
            sanitizePdfText(a.source, 28),
            `${titlePart}${indicatorPart}`,
            String(a.occurrenceCount ?? 1),
            detected,
            ackInfo,
          ];
        })
      : [
          [
            "-",
            "INFO",
            "CLEAR",
            "SYSTEM",
            "No incidents recorded for the selected scope.",
            "0",
            localStr,
            "-",
          ],
        ];

  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: "grid",
    headStyles: { fillColor: [15, 23, 42], textColor: 255, fontSize: 6.8, fontStyle: "bold", cellPadding: 3.5 },
    bodyStyles: { fontSize: 6.4, textColor: [30, 41, 59], cellPadding: 3.2, overflow: "linebreak" },
    columnStyles: {
      0: { cellWidth: 46 },
      1: { cellWidth: 42, halign: "center", fontStyle: "bold" },
      2: { cellWidth: 56, halign: "center", fontStyle: "bold" },
      3: { cellWidth: 64 },
      4: { cellWidth: 162 },
      5: { cellWidth: 26, halign: "center" },
      6: { cellWidth: 60 },
      7: { cellWidth: 67 },
    },
    head: [["ID", "Severity", "Status", "Source", "Alert Title & Indicator", "Occ.", "Detected", "Ack By / Notes"]],
    body: alertRows,
    didParseCell: (data) => {
      if (data.section === "body" && data.column.index === 1) {
        const s = String(data.cell.raw).toUpperCase();
        if (s === "CRITICAL") data.cell.styles.textColor = [220, 38, 38];
        else if (s === "HIGH") data.cell.styles.textColor = [217, 119, 6];
        else if (s === "MEDIUM") data.cell.styles.textColor = [161, 98, 7];
        else data.cell.styles.textColor = [37, 99, 235];
      }
      if (data.section === "body" && data.column.index === 2) {
        const st = String(data.cell.raw).toUpperCase();
        if (st === "NEW") data.cell.styles.textColor = [220, 38, 38];
        else if (st === "RESOLVED") data.cell.styles.textColor = [5, 150, 105];
        else if (st === "INVESTIGATING") data.cell.styles.textColor = [217, 119, 6];
      }
    },
  });

  y = (doc as any).lastAutoTable.finalY + 18;
  if (y + 110 > pageHeight - 40) {
    doc.addPage();
    y = 40;
  }

  // 3. Integration Posture Summary (Never includes raw URLs or tokens)
  doc.setFont("helvetica", "bold");
  doc.setFontSize(10.5);
  doc.setTextColor(15, 23, 42);
  doc.text("3. Alerting Integration Posture Summary", margin, y);
  y += 8;

  const deliveries = integrations?.recentDeliveries || [];
  const sentDeliveries = deliveries.filter((d) => d.status === "SENT").length;
  const failedDeliveries = deliveries.filter((d) => d.status === "FAILED" || d.status === "RATE_LIMITED").length;

  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: "grid",
    headStyles: { fillColor: [30, 41, 59], textColor: 255, fontSize: 7.2, fontStyle: "bold", cellPadding: 3.8 },
    bodyStyles: { fontSize: 7, textColor: [30, 41, 59], cellPadding: 3.8 },
    head: [["Control / Channel", "Configuration Posture", "Notes (Secrets Redacted)"]],
    body: [
      [
        "Discord Webhook",
        integrations?.discord?.configured ? "Configured" : "Not configured",
        "Strict HTTPS allowlist enforced; tokens never exported.",
      ],
      [
        "Slack Webhook",
        integrations?.slack?.configured ? "Configured" : "Not configured",
        "Block Kit mrkdwn escaping & HTTPS allowlist enforced.",
      ],
      [
        "Alert Threshold",
        `${integrations?.alertThreshold || "MEDIUM"} & Above`,
        integrations?.notificationsEnabled === false ? "Outbound alerts paused" : "Active threshold filtering",
      ],
      [
        "Delivery Telemetry",
        `${sentDeliveries} Sent / ${failedDeliveries} Failed`,
        `${deliveries.length} buffered recent dispatch event(s)`,
      ],
    ],
  });

  // Footer on every page
  const totalPages = doc.getNumberOfPages();
  for (let i = 1; i <= totalPages; i++) {
    doc.setPage(i);
    doc.setDrawColor(226, 232, 240);
    doc.line(margin, pageHeight - 28, pageWidth - margin, pageHeight - 28);
    doc.setFont("helvetica", "normal");
    doc.setFontSize(6.8);
    doc.setTextColor(100, 116, 139);
    doc.text(
      `CONFIDENTIAL - AUDIT RECORD  |  ID: ${reportId}  |  SHA-256: ${integrityHash.slice(0, 16)}...`,
      margin,
      pageHeight - 16
    );
    doc.text(`Page ${i} of ${totalPages}`, pageWidth - margin, pageHeight - 16, { align: "right" });
  }

  const filename = buildAuditPdfFilename(activeFilters);
  doc.save(filename);
  return filename;
}
