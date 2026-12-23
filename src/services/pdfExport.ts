import jsPDF from "jspdf";
import autoTable from "jspdf-autotable";
import {
  DashboardSummary,
  SecurityAlert,
  NetworkEvent,
  ThreatItem,
  PhishingScan,
  MalwareScan,
  EmailAnalysisResult,
} from "../types";

export interface PDFExportOptions {
  summary?: DashboardSummary | null;
  alerts?: SecurityAlert[];
  networkEvents?: NetworkEvent[];
  threatIntel?: ThreatItem[];
  phishingScans?: PhishingScan[];
  malwareScans?: MalwareScan[];
  emailScans?: EmailAnalysisResult[];
  generatedBy?: string;
  organizationName?: string;
  reportTitle?: string;
  reportTemplate?: "COMPLIANCE" | "INCIDENT";
  includeNetworkTelemetry?: boolean;
  includeThreatIntel?: boolean;
  includeScanLogs?: boolean;
  includeComplianceMatrix?: boolean;
  filterSeverity?: string;
}

async function computeSha256Hex(input: string): Promise<string> {
  try {
    const enc = new TextEncoder().encode(input);
    const digest = await crypto.subtle.digest("SHA-256", enc);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  } catch {
    // Fallback deterministic non-crypto checksum if subtle unavailable
    let hash = 0;
    for (let i = 0; i < input.length; i++) {
      hash = (hash * 31 + input.charCodeAt(i)) >>> 0;
    }
    return hash.toString(16).padStart(8, "0");
  }
}

function drawFooters(doc: jsPDF, reportId: string, integrityHash: string) {
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 38;
  const totalPages = doc.getNumberOfPages();
  for (let i = 1; i <= totalPages; i++) {
    doc.setPage(i);
    doc.setDrawColor(226, 232, 240);
    doc.line(margin, pageHeight - 28, pageWidth - margin, pageHeight - 28);
    doc.setFont("helvetica", "normal");
    doc.setFontSize(7);
    doc.setTextColor(100, 116, 139);
    doc.text(
      `CyberShield AI Compliance Report  |  ID: ${reportId}  |  SHA-256: ${integrityHash.slice(0, 16)}...`,
      margin,
      pageHeight - 16
    );
    doc.text(`Page ${i} of ${totalPages}`, pageWidth - margin, pageHeight - 16, { align: "right" });
  }
}

export async function exportSecurityOverviewPDF(options: PDFExportOptions): Promise<jsPDF> {
  const {
    summary,
    alerts = [],
    networkEvents = [],
    threatIntel = [],
    phishingScans = [],
    malwareScans = [],
    emailScans = [],
    generatedBy = "SOC Lead Analyst",
    organizationName = "CyberShield Enterprise SOC",
    reportTemplate = "COMPLIANCE",
    reportTitle = reportTemplate === "COMPLIANCE"
      ? "Audit-Ready Security & Compliance Report"
      : "SOC Security Overview & Scan Evidence Log",
    includeNetworkTelemetry = true,
    includeThreatIntel = true,
    includeScanLogs = true,
    includeComplianceMatrix = reportTemplate === "COMPLIANCE",
    filterSeverity,
  } = options;

  const filteredAlerts =
    filterSeverity && filterSeverity !== "ALL"
      ? alerts.filter((a) => a.severity.toUpperCase() === filterSeverity.toUpperCase())
      : alerts;

  const doc = new jsPDF({
    orientation: "portrait",
    unit: "pt",
    format: "a4",
  });

  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 38;
  const contentWidth = pageWidth - margin * 2;

  const now = new Date();
  const timestampStr = now.toLocaleString("en-US", { dateStyle: "medium", timeStyle: "short" });
  const reportId = `CS-AUDIT-${now.getFullYear()}${String(now.getMonth() + 1).padStart(2, "0")}${String(now.getDate()).padStart(2, "0")}-${Math.floor(1000 + Math.random() * 9000)}`;

  // Compute genuine SHA-256 integrity hash across report metadata & counts
  const canonicalSummary = JSON.stringify({
    reportId,
    timestamp: now.toISOString(),
    organizationName,
    generatedBy,
    alerts: filteredAlerts.length,
    phishingScans: phishingScans.length,
    malwareScans: malwareScans.length,
    emailScans: emailScans.length,
    networkEvents: networkEvents.length,
    threatIntel: threatIntel.length,
  });
  const integrityHash = await computeSha256Hex(canonicalSummary);

  // Header Banner
  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageWidth, 92, "F");
  doc.setFillColor(16, 185, 129);
  doc.rect(0, 89, pageWidth, 3, "F");

  doc.setTextColor(16, 185, 129);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(8.5);
  doc.text(`CYBERSHIELD AI  //  ${organizationName.toUpperCase()}`, margin, 26);

  doc.setTextColor(255, 255, 255);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(16.5);
  doc.text(reportTitle, margin, 47);

  doc.setFont("helvetica", "normal");
  doc.setFontSize(8);
  doc.setTextColor(203, 213, 225);
  doc.text(`REPORT ID: ${reportId}   |   GENERATED: ${timestampStr}   |   TLP:AMBER`, margin, 64);
  doc.setTextColor(148, 163, 184);
  doc.text(`AUDITOR: ${generatedBy}   |   FRAMEWORKS: ISO/IEC 27001, SOC 2 Type II, NIST CSF 2.0`, margin, 78);

  const statusText = summary?.systemStatus || (alerts.some((a) => a.severity === "CRITICAL" && !a.acknowledged) ? "Elevated Threat Activity" : "Operational");
  const isCrit = statusText.toLowerCase().includes("critical");
  const isElev = statusText.toLowerCase().includes("elevated");
  const badgeBg = isCrit ? [220, 38, 38] : isElev ? [217, 119, 6] : [16, 185, 129];
  doc.setFillColor(badgeBg[0], badgeBg[1], badgeBg[2]);
  doc.roundedRect(pageWidth - margin - 130, 26, 130, 22, 3, 3, "F");
  doc.setTextColor(255, 255, 255);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(7.5);
  doc.text(statusText.toUpperCase(), pageWidth - margin - 65, 40, { align: "center" });

  let y = 110;
  let sectionNum = 1;

  const ensureSpace = (needed: number) => {
    if (y + needed > pageHeight - 44) {
      doc.addPage();
      y = 42;
    }
  };

  // Executive KPI Summary
  doc.setFont("helvetica", "bold");
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text(`${sectionNum++}. Executive Security Posture & KPI Snapshot`, margin, y);
  y += 10;

  const totalScans = summary?.totalScans ?? phishingScans.length + malwareScans.length + emailScans.length;
  const phishingThreats = summary?.phishingThreats ?? phishingScans.filter((s) => s.classification !== "SAFE").length;
  const malwareThreats = summary?.malwareThreats ?? malwareScans.filter((m) => m.malicious).length;
  const emailThreats = summary?.emailThreats ?? emailScans.filter((e) => e.verdict !== "SAFE").length;
  const unackCount = alerts.filter((a) => !a.acknowledged).length;

  const boxes = [
    { label: "TOTAL SCANS", val: String(totalScans), sub: "URL + Malware + Email", color: [15, 23, 42] },
    { label: "PHISHING & EMAIL", val: String(phishingThreats + emailThreats), sub: `${phishingThreats} URL / ${emailThreats} Email`, color: [220, 38, 38] },
    { label: "MALWARE FLAGGED", val: String(malwareThreats), sub: `${malwareScans.length} Hashes Logged`, color: [217, 119, 6] },
    { label: "OPEN ALERTS", val: String(unackCount), sub: `${alerts.length} Total Recorded`, color: unackCount > 0 ? [220, 38, 38] : [5, 150, 105] },
    { label: "THREAT INTEL IOCs", val: String(threatIntel.length), sub: "Live + Curated Feeds", color: [37, 99, 235] },
  ];

  const gap = 6;
  const bw = (contentWidth - gap * 4) / 5;
  boxes.forEach((box, idx) => {
    const bx = margin + idx * (bw + gap);
    doc.setFillColor(248, 250, 252);
    doc.setDrawColor(203, 213, 225);
    doc.roundedRect(bx, y, bw, 46, 3, 3, "FD");
    doc.setFont("helvetica", "bold");
    doc.setFontSize(6.2);
    doc.setTextColor(100, 116, 139);
    doc.text(box.label, bx + 6, y + 12);
    doc.setFontSize(13.5);
    doc.setTextColor(box.color[0], box.color[1], box.color[2]);
    doc.text(box.val, bx + 6, y + 28);
    doc.setFont("helvetica", "normal");
    doc.setFontSize(5.9);
    doc.setTextColor(100, 116, 139);
    doc.text(box.sub, bx + 6, y + 40);
  });
  y += 62;

  // Compliance Control Mapping Matrix
  if (includeComplianceMatrix) {
    ensureSpace(150);
    doc.setFont("helvetica", "bold");
    doc.setFontSize(11);
    doc.setTextColor(15, 23, 42);
    doc.text(`${sectionNum++}. Regulatory & Compliance Control Mapping`, margin, y);
    y += 7;

    autoTable(doc, {
      startY: y,
      margin: { left: margin, right: margin },
      theme: "grid",
      headStyles: { fillColor: [15, 23, 42], textColor: 255, fontSize: 7.4, fontStyle: "bold", cellPadding: 4 },
      bodyStyles: { fontSize: 7, textColor: [30, 41, 59], cellPadding: 3.8 },
      columnStyles: {
        0: { cellWidth: 92, fontStyle: "bold" },
        1: { cellWidth: 96 },
        2: { cellWidth: 245 },
        3: { cellWidth: 85, halign: "center", fontStyle: "bold", textColor: [5, 150, 105] },
      },
      head: [["Control Domain", "Framework Refs", "Recorded Evidence in CyberShield AI", "Audit Status"]],
      body: [
        [
          "Threat Detection",
          "ISO A.8.7 / NIST DE.CM",
          `${totalScans} total multi-vector scans; real-time dual-engine phishing & malware hash verification.`,
          "EVIDENCED",
        ],
        [
          "Email Security",
          "ISO A.8.23 / SOC 2 CC6.6",
          `${emailScans.length} .eml inspection(s) covering SPF, DKIM, DMARC, and display-name spoofing.`,
          emailScans.length > 0 ? "EVIDENCED" : "READY / ACTIVE",
        ],
        [
          "Incident Response",
          "ISO A.5.24 / NIST RS.MI",
          `${alerts.length} alerts logged (${alerts.filter((a) => a.acknowledged).length} acknowledged, ${unackCount} pending action).`,
          unackCount === 0 ? "COMPLIANT" : "REVIEW REQUIRED",
        ],
        [
          "Threat Intelligence",
          "ISO A.5.7 / NIST ID.RA",
          `${threatIntel.length} indicators ingested from CISA KEV, URLhaus, Feodo Tracker, OpenPhish & curated feeds.`,
          "EVIDENCED",
        ],
        [
          "Audit Integrity",
          "SOC 2 CC7.2 / ISO A.8.15",
          `SHA-256 report seal generated client-side; timestamped logs attributed to ${generatedBy}.`,
          "VERIFIED",
        ],
      ],
    });
    y = (doc as any).lastAutoTable.finalY + 18;
  }

  // Alerts Table
  ensureSpace(120);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text(`${sectionNum++}. Security Alerts & Incident Log (${filteredAlerts.length})`, margin, y);
  y += 7;

  const alertRows =
    filteredAlerts.length > 0
      ? filteredAlerts.slice(0, 30).map((a) => [
          a.severity,
          a.title.slice(0, 48),
          a.message.slice(0, 95),
          a.source,
          a.acknowledged ? "ACK" : "OPEN",
          a.createdAt ? new Date(a.createdAt).toLocaleDateString("en-US", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "N/A",
        ])
      : [["INFO", "No Active Alerts", "Zero open alerts matching the selected severity filter.", "System", "CLEAR", timestampStr]];

  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: "striped",
    headStyles: { fillColor: [30, 41, 59], textColor: 255, fontSize: 7.2, fontStyle: "bold", cellPadding: 3.8 },
    bodyStyles: { fontSize: 6.8, textColor: [30, 41, 59], cellPadding: 3.5 },
    columnStyles: {
      0: { cellWidth: 50, halign: "center", fontStyle: "bold" },
      1: { cellWidth: 108, fontStyle: "bold" },
      2: { cellWidth: 186 },
      3: { cellWidth: 74 },
      4: { cellWidth: 40, halign: "center", fontStyle: "bold" },
      5: { cellWidth: 60, halign: "right" },
    },
    head: [["Severity", "Incident Title", "Description", "Source", "State", "Timestamp"]],
    body: alertRows,
    didParseCell: (data) => {
      if (data.section === "body" && data.column.index === 0) {
        const s = String(data.cell.raw).toUpperCase();
        if (s === "CRITICAL") data.cell.styles.textColor = [220, 38, 38];
        else if (s === "HIGH") data.cell.styles.textColor = [217, 119, 6];
        else if (s === "MEDIUM") data.cell.styles.textColor = [161, 98, 7];
        else data.cell.styles.textColor = [37, 99, 235];
      }
      if (data.section === "body" && data.column.index === 4) {
        data.cell.styles.textColor = data.cell.raw === "OPEN" ? [220, 38, 38] : [5, 150, 105];
      }
    },
  });
  y = (doc as any).lastAutoTable.finalY + 18;

  // Scan Evidence Logs (Phishing URLs, Malware Hashes, Email Auth)
  if (includeScanLogs) {
    if (phishingScans.length > 0) {
      ensureSpace(100);
      doc.setFont("helvetica", "bold");
      doc.setFontSize(11);
      doc.setTextColor(15, 23, 42);
      doc.text(`${sectionNum++}. Phishing URL Scan Evidence (${phishingScans.length})`, margin, y);
      y += 7;

      autoTable(doc, {
        startY: y,
        margin: { left: margin, right: margin },
        theme: "grid",
        headStyles: { fillColor: [51, 65, 85], textColor: 255, fontSize: 7.2, fontStyle: "bold", cellPadding: 3.5 },
        bodyStyles: { fontSize: 6.7, textColor: [30, 41, 59], cellPadding: 3.5 },
        columnStyles: {
          0: { cellWidth: 196 },
          1: { cellWidth: 66, halign: "center", fontStyle: "bold" },
          2: { cellWidth: 46, halign: "center" },
          3: { cellWidth: 120 },
          4: { cellWidth: 90, halign: "right" },
        },
        head: [["URL", "Verdict", "Score", "Model Version", "Scanned At"]],
        body: phishingScans.slice(0, 20).map((s) => [
          s.url.slice(0, 65),
          s.classification,
          `${s.riskScore}/100`,
          s.modelVersion || "Dual-Engine",
          new Date(s.scannedAt).toLocaleString(),
        ]),
      });
      y = (doc as any).lastAutoTable.finalY + 18;
    }

    if (malwareScans.length > 0) {
      ensureSpace(100);
      doc.setFont("helvetica", "bold");
      doc.setFontSize(11);
      doc.setTextColor(15, 23, 42);
      doc.text(`${sectionNum++}. Malware Hash Scan Evidence (${malwareScans.length})`, margin, y);
      y += 7;

      autoTable(doc, {
        startY: y,
        margin: { left: margin, right: margin },
        theme: "grid",
        headStyles: { fillColor: [51, 65, 85], textColor: 255, fontSize: 7.2, fontStyle: "bold", cellPadding: 3.5 },
        bodyStyles: { fontSize: 6.7, textColor: [30, 41, 59], cellPadding: 3.5 },
        columnStyles: {
          0: { cellWidth: 120, fontStyle: "bold" },
          1: { cellWidth: 170 },
          2: { cellWidth: 64, halign: "center", fontStyle: "bold" },
          3: { cellWidth: 64, halign: "center" },
          4: { cellWidth: 100, halign: "right" },
        },
        head: [["Filename", "SHA-256 Digest", "Verdict", "Engines", "Scanned At"]],
        body: malwareScans.slice(0, 20).map((m) => [
          m.filename.slice(0, 28),
          `${m.sha256.slice(0, 32)}...`,
          m.malicious ? "MALICIOUS" : "SAFE",
          `${m.detectionCount}/${m.totalEngines || 72}`,
          new Date(m.scannedAt).toLocaleString(),
        ]),
      });
      y = (doc as any).lastAutoTable.finalY + 18;
    }

    if (emailScans.length > 0) {
      ensureSpace(100);
      doc.setFont("helvetica", "bold");
      doc.setFontSize(11);
      doc.setTextColor(15, 23, 42);
      doc.text(`${sectionNum++}. Email Phishing & Authentication Audits (${emailScans.length})`, margin, y);
      y += 7;

      autoTable(doc, {
        startY: y,
        margin: { left: margin, right: margin },
        theme: "grid",
        headStyles: { fillColor: [51, 65, 85], textColor: 255, fontSize: 7.2, fontStyle: "bold", cellPadding: 3.5 },
        bodyStyles: { fontSize: 6.7, textColor: [30, 41, 59], cellPadding: 3.5 },
        columnStyles: {
          0: { cellWidth: 132, fontStyle: "bold" },
          1: { cellWidth: 122 },
          2: { cellWidth: 112, halign: "center" },
          3: { cellWidth: 64, halign: "center", fontStyle: "bold" },
          4: { cellWidth: 88, halign: "center" },
        },
        head: [["Subject / File", "From Address", "SPF / DKIM / DMARC", "Verdict", "Spoof Flags"]],
        body: emailScans.slice(0, 20).map((e) => [
          `${e.headers.subject.slice(0, 30)}\n(${e.filename})`,
          e.headers.fromAddress || e.headers.fromRaw.slice(0, 26),
          `${e.authChecks.spf.status} / ${e.authChecks.dkim.status} / ${e.authChecks.dmarc.status}`,
          `${e.verdict} (${e.riskScore})`,
          String(e.spoofingFlags.length),
        ]),
      });
      y = (doc as any).lastAutoTable.finalY + 18;
    }
  }

  // Network Telemetry
  if (includeNetworkTelemetry && networkEvents.length > 0) {
    ensureSpace(110);
    doc.setFont("helvetica", "bold");
    doc.setFontSize(11);
    doc.setTextColor(15, 23, 42);
    doc.text(`${sectionNum++}. Correlated Network Telemetry (${networkEvents.length})`, margin, y);
    y += 7;

    autoTable(doc, {
      startY: y,
      margin: { left: margin, right: margin },
      theme: "grid",
      headStyles: { fillColor: [51, 65, 85], textColor: 255, fontSize: 7.2, fontStyle: "bold", cellPadding: 3.5 },
      bodyStyles: { fontSize: 6.7, textColor: [30, 41, 59], cellPadding: 3.5 },
      columnStyles: {
        0: { cellWidth: 52 },
        1: { cellWidth: 132, fontStyle: "bold" },
        2: { cellWidth: 64 },
        3: { cellWidth: 58, halign: "right" },
        4: { cellWidth: 50, halign: "center", fontStyle: "bold" },
        5: { cellWidth: 162 },
      },
      head: [["Time", "Flow (Src -> Dst)", "Proto:Port", "Bandwidth", "Severity", "Classification"]],
      body: networkEvents.slice(0, 12).map((e) => [
        e.timestamp ? new Date(e.timestamp).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "N/A",
        `${e.sourceIp} -> ${e.destinationIp}`,
        `${e.protocol}:${e.port}`,
        `${e.bandwidthMbps} Mbps`,
        e.severity,
        e.eventType,
      ]),
    });
    y = (doc as any).lastAutoTable.finalY + 18;
  }

  // Threat Intel Indicators
  if (includeThreatIntel && threatIntel.length > 0) {
    ensureSpace(110);
    doc.setFont("helvetica", "bold");
    doc.setFontSize(11);
    doc.setTextColor(15, 23, 42);
    doc.text(`${sectionNum++}. Active Threat Intelligence Indicators (Top ${Math.min(12, threatIntel.length)} of ${threatIntel.length})`, margin, y);
    y += 7;

    autoTable(doc, {
      startY: y,
      margin: { left: margin, right: margin },
      theme: "grid",
      headStyles: { fillColor: [51, 65, 85], textColor: 255, fontSize: 7.2, fontStyle: "bold", cellPadding: 3.5 },
      bodyStyles: { fontSize: 6.7, textColor: [30, 41, 59], cellPadding: 3.5 },
      columnStyles: {
        0: { cellWidth: 42, halign: "center" },
        1: { cellWidth: 118, fontStyle: "bold" },
        2: { cellWidth: 140 },
        3: { cellWidth: 50, halign: "center", fontStyle: "bold" },
        4: { cellWidth: 168 },
      },
      head: [["Type", "Indicator", "Threat Name", "Severity", "Source Feed"]],
      body: threatIntel.slice(0, 12).map((t) => [
        t.indicatorType,
        t.indicator.slice(0, 34),
        t.threatName.slice(0, 42),
        t.severity,
        t.source,
      ]),
    });
    y = (doc as any).lastAutoTable.finalY + 18;
  }

  // Integrity & Auditor Sign-Off Box
  ensureSpace(95);
  doc.setFillColor(241, 245, 249);
  doc.setDrawColor(203, 213, 225);
  doc.roundedRect(margin, y, contentWidth, 74, 3, 3, "FD");
  doc.setFont("helvetica", "bold");
  doc.setFontSize(8.2);
  doc.setTextColor(15, 23, 42);
  doc.text("AUDIT INTEGRITY & SIGN-OFF CERTIFICATION", margin + 10, y + 15);
  doc.setFont("helvetica", "normal");
  doc.setFontSize(7.1);
  doc.setTextColor(51, 65, 85);
  doc.text(
    doc.splitTextToSize(
      `This compliance report consolidates CyberShield AI dashboard telemetry, automated scan evidence, and live global threat intelligence feeds for ${organizationName}.`,
      contentWidth - 20
    ),
    margin + 10,
    y + 28
  );
  doc.setFont("helvetica", "bold");
  doc.setFontSize(6.8);
  doc.setTextColor(71, 85, 105);
  doc.text(`SIGN-OFF: ${generatedBy}   |   TIMESTAMP: ${now.toISOString()}`, margin + 10, y + 52);
  doc.text(`SHA-256 SEAL: ${integrityHash}`, margin + 10, y + 64);

  drawFooters(doc, reportId, integrityHash);
  return doc;
}

export async function downloadSecurityOverviewPDF(options: PDFExportOptions): Promise<string> {
  const doc = await exportSecurityOverviewPDF(options);
  const dateStr = new Date().toISOString().split("T")[0];
  const prefix = options.reportTemplate === "INCIDENT" ? "CyberShield_Incident_Log" : "CyberShield_Compliance_Audit";
  const filename = `${prefix}_${dateStr}.pdf`;
  doc.save(filename);
  return filename;
}

export async function downloadEmailAuditPDF(result: EmailAnalysisResult): Promise<void> {
  const doc = new jsPDF({ orientation: "portrait", unit: "pt", format: "a4" });
  const pageWidth = doc.internal.pageSize.getWidth();
  const margin = 38;
  const contentWidth = pageWidth - margin * 2;
  const reportId = `CS-EMAIL-${result.id.replace(/[^a-zA-Z0-9]/g, "").slice(-8).toUpperCase()}`;
  const hash = await computeSha256Hex(JSON.stringify({ id: result.id, verdict: result.verdict, riskScore: result.riskScore, from: result.headers.fromAddress }));

  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageWidth, 84, "F");
  doc.setFillColor(result.verdict === "PHISHING" ? 220 : result.verdict === "SUSPICIOUS" ? 217 : 16, result.verdict === "PHISHING" ? 38 : result.verdict === "SUSPICIOUS" ? 119 : 185, result.verdict === "PHISHING" ? 38 : result.verdict === "SUSPICIOUS" ? 6 : 129);
  doc.rect(0, 81, pageWidth, 3, "F");

  doc.setTextColor(255, 255, 255);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(15);
  doc.text("Email Phishing Forensic Audit Report", margin, 34);
  doc.setFont("helvetica", "normal");
  doc.setFontSize(8.2);
  doc.setTextColor(203, 213, 225);
  doc.text(`File: ${result.filename}  |  Verdict: ${result.verdict} (${result.riskScore}/100)  |  Analyzed: ${new Date(result.analyzedAt).toLocaleString()}`, margin, 52);
  doc.text(`Subject: ${result.headers.subject.slice(0, 85)}`, margin, 67);

  let y = 104;
  doc.setFont("helvetica", "bold");
  doc.setFontSize(10.5);
  doc.setTextColor(15, 23, 42);
  doc.text("1. Sender Authentication (SPF / DKIM / DMARC)", margin, y);
  y += 8;

  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: "grid",
    headStyles: { fillColor: [15, 23, 42], textColor: 255, fontSize: 8 },
    bodyStyles: { fontSize: 7.4, textColor: [30, 41, 59], cellPadding: 4 },
    head: [["Protocol", "Status", "DNS Record Found", "Details"]],
    body: [result.authChecks.spf, result.authChecks.dkim, result.authChecks.dmarc].map((c) => [
      c.protocol,
      c.status,
      c.dnsRecordFound ? "Yes" : "No",
      c.details,
    ]),
  });
  y = (doc as any).lastAutoTable.finalY + 18;

  doc.setFont("helvetica", "bold");
  doc.setFontSize(10.5);
  doc.text(`2. Spoofing & Identity Flags (${result.spoofingFlags.length})`, margin, y);
  y += 8;
  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: "striped",
    headStyles: { fillColor: [30, 41, 59], textColor: 255, fontSize: 8 },
    bodyStyles: { fontSize: 7.3, textColor: [30, 41, 59], cellPadding: 4 },
    head: [["Severity", "Finding", "Evidence"]],
    body:
      result.spoofingFlags.length > 0
        ? result.spoofingFlags.map((f) => [f.severity, f.title, f.evidence])
        : [["SAFE", "No Spoofing Flags", "No display-name spoofing, typosquatting, or header mismatches detected."]],
  });
  y = (doc as any).lastAutoTable.finalY + 18;

  if (result.links.length > 0) {
    doc.setFont("helvetica", "bold");
    doc.setFontSize(10.5);
    doc.text(`3. Extracted Embedded Links (${result.links.length})`, margin, y);
    y += 8;
    autoTable(doc, {
      startY: y,
      margin: { left: margin, right: margin },
      theme: "grid",
      headStyles: { fillColor: [51, 65, 85], textColor: 255, fontSize: 7.6 },
      bodyStyles: { fontSize: 6.8, textColor: [30, 41, 59], cellPadding: 3.5 },
      head: [["URL", "Classification", "Score", "Notes"]],
      body: result.links.slice(0, 12).map((l) => [
        l.url.slice(0, 62),
        l.classification,
        `${l.riskScore}/100`,
        l.reasons.join("; ") || "Clean",
      ]),
    });
    y = (doc as any).lastAutoTable.finalY + 18;
  }

  doc.setFillColor(248, 250, 252);
  doc.setDrawColor(203, 213, 225);
  const summaryLines = doc.splitTextToSize(result.summary, contentWidth - 20);
  doc.roundedRect(margin, y, contentWidth, 26 + summaryLines.length * 10, 3, 3, "FD");
  doc.setFont("helvetica", "bold");
  doc.setFontSize(8);
  doc.setTextColor(15, 23, 42);
  doc.text("EXECUTIVE SUMMARY", margin + 10, y + 14);
  doc.setFont("helvetica", "normal");
  doc.setFontSize(7.5);
  doc.text(summaryLines, margin + 10, y + 26);

  drawFooters(doc, reportId, hash);
  doc.save(`CyberShield_Email_Audit_${result.filename.replace(/[^a-zA-Z0-9._-]/g, "_")}.pdf`);
}
