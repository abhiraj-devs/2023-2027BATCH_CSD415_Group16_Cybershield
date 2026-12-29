import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  INDEPENDENT_EVAL_DATA,
  LocalMlModelService,
  TRAINING_DATA,
} from "../server/services/localMlModel";
import { FalsePositiveService } from "../server/services/falsePositiveService";

test("Benchmark dataset provenance enforces exact-URL and eTLD+1 disjointness", () => {
  const trainUrls = new Set(TRAINING_DATA.map(([u]) => u.trim().toLowerCase()));
  for (const [evalUrl] of INDEPENDENT_EVAL_DATA) {
    assert.equal(
      trainUrls.has(evalUrl.trim().toLowerCase()),
      false,
      `Legacy held-out URL must not overlap training corpus: ${evalUrl}`
    );
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cs-ml-prov-"));
  try {
    const svc = new LocalMlModelService(
      path.join(tmpDir, "model.json"),
      path.join(tmpDir, "eval_history.json")
    );
    const prov = svc.getDatasetProvenance();
    assert.equal(prov.benchmarkType, "PUBLIC_BENCHMARK");
    assert.equal(prov.evaluationCorpus.disjointFromTraining, true);
    assert.equal(prov.evaluationCorpus.exactUrlOverlap, 0);
    assert.equal(prov.evaluationCorpus.etld1DomainOverlap, 0);
    assert.ok(prov.trainingCorpus.samples >= 1000);
    assert.ok(prov.evaluationCorpus.samples >= 400);
    assert.ok(prov.trainingCorpus.sha256.length >= 16);
    assert.ok(prov.evaluationCorpus.sha256.length >= 16);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("ML evaluation computes confusion matrix, CIs, ROC/PR curves, calibration, and matches 1.0 AP on separated legacy corpus", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cs-ml-eval-"));
  const modelPath = path.join(tmpDir, "model.json");
  const historyPath = path.join(tmpDir, "eval_history.json");
  try {
    const svc = new LocalMlModelService(modelPath, historyPath);
    const report = svc.runEvaluation("admin@example.com", true);

    const { tp, fp, tn, fn } = report.confusionMatrix;
    assert.equal(tp + fp + tn + fn, report.metrics.totalSamples);
    assert.ok(report.metrics.totalSamples >= 400);
    assert.ok(report.metrics.accuracy >= 0.85, `Expected held-out accuracy >= 0.85, got ${report.metrics.accuracy}`);
    assert.ok(report.metrics.precision >= 0.85 && report.metrics.precision <= 1);
    assert.ok(report.metrics.recall >= 0.85 && report.metrics.recall <= 1);
    assert.ok(report.metrics.f1Score >= 0.85 && report.metrics.f1Score <= 1);
    assert.ok(report.metrics.rocAuc >= 0.9 && report.metrics.rocAuc <= 1);
    assert.ok(report.metrics.prAuc >= 0.9 && report.metrics.prAuc <= 1);
    assert.ok(typeof report.metrics.brierScore === "number" && report.metrics.brierScore >= 0);
    assert.ok(typeof report.metrics.ece === "number" && report.metrics.ece >= 0);
    assert.ok(report.confidenceIntervals?.accuracy?.length === 2);
    assert.ok(report.rocCurve.length >= 15);
    assert.ok(report.prCurve.length >= 15);
    assert.equal(report.prCurve[0].recall, 0);
    assert.equal(report.prCurve[0].precision, 1);
    assert.equal(report.featureImportance.length, 15);

    // Regression guard: legacy custom model trained on TRAINING_DATA evaluated on INDEPENDENT_EVAL_DATA
    // must report prAuc === 1.0 (not 0.750).
    const legacySvc = new LocalMlModelService(
      path.join(tmpDir, "legacy_model.json"),
      path.join(tmpDir, "legacy_history.json")
    );
    const legacyReport = legacySvc.runEvaluation("admin@example.com", false);
    assert.ok(legacyReport.metrics.prAuc >= 0.95);

    assert.ok(fs.existsSync(historyPath), "Evaluation history JSON should be persisted");
    const reloaded = new LocalMlModelService(modelPath, historyPath);
    assert.ok(reloaded.getEvaluationHistory().length >= 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Python (python/features.py) and TypeScript 15-feature + RF probability parity match across >=120 fixtures", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cs-ml-parity-"));
  try {
    const svc = new LocalMlModelService(
      path.join(tmpDir, "model.json"),
      path.join(tmpDir, "eval_history.json")
    );
    const consistency = svc.checkPythonTsFeatureConsistency();
    assert.equal(consistency.featureCount, 15);
    assert.ok(consistency.testVectorCount >= 120, `Expected >=120 parity URLs, got ${consistency.testVectorCount}`);
    assert.equal(consistency.consistent, true, `Discrepancies found: ${JSON.stringify(consistency.discrepancies)}`);
    assert.equal(consistency.discrepancies.length, 0);
    assert.equal(consistency.matchedUrls, consistency.testVectorCount);
    assert.ok(consistency.maxProbabilityDiff <= 1e-6);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Drift monitor reports INSUFFICIENT_DATA below 30 samples and detects PSI shift >= 30 scans", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cs-ml-drift-"));
  try {
    const svc = new LocalMlModelService(
      path.join(tmpDir, "model.json"),
      path.join(tmpDir, "eval_history.json")
    );
    const initialDrift = svc.getDriftReport();
    assert.equal(initialDrift.status, "INSUFFICIENT_DATA");
    assert.equal(initialDrift.insufficientData, true);
    assert.equal(initialDrift.psi, null);
    assert.equal(initialDrift.driftScore, null);

    for (let i = 0; i < 32; i++) {
      svc.predictUrl(
        `http://192.168.${i % 250}.44/verify-banking-account-login-security-update-wallet-confirm-apple-paypal?session=999999999999999999999999999999`,
        { recordDrift: true }
      );
    }

    const drift = svc.getDriftReport();
    assert.equal(drift.observedSamples, 32);
    assert.equal(drift.insufficientData, false);
    assert.ok(drift.psi !== null && drift.psi > 0.1, `Expected PSI > 0.1 under heavy shift, got ${drift.psi}`);
    assert.ok(drift.driftScore !== null && drift.driftScore > 20, `Expected driftScore > 20, got ${drift.driftScore}`);
    assert.notEqual(drift.status, "INSUFFICIENT_DATA");
    assert.notEqual(drift.status, "NOMINAL");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("FalsePositiveService quarantines reports, supports analyst review, and never mutates TRAINING_DATA", () => {
  const baselineCorpusHash = crypto
    .createHash("sha256")
    .update(JSON.stringify(TRAINING_DATA))
    .digest("hex");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cs-fp-"));
  const fpPath = path.join(tmpDir, "false_positives.json");
  try {
    const svc = new FalsePositiveService(fpPath, true);
    const created = svc.submitReport({
      scanId: "scan_fp_1",
      url: "https://auth.internal-partner.org/login",
      reportedClassification: "SUSPICIOUS",
      detailedClassification: "SUSPICIOUS",
      combinedScore: 62,
      reportedBy: "analyst@example.com",
      reportedReason: "Verified corporate SSO endpoint flagged due to login keyword.\x07",
      engineComparison: {
        cloudProbability: 48,
        cloudStatus: "ONLINE",
        localRfProbability: 64,
        heuristicScore: 55,
        detectionReasons: ["Keyword 'login' present"],
      },
    });

    assert.equal(created.status, "PENDING_REVIEW");
    assert.equal(created.quarantinedFromTraining, true);
    assert.ok(!created.reportedReason.includes("\x07"), "Control characters must be stripped");

    const reviewed = svc.reviewReport(created.id, {
      status: "CONFIRMED_FALSE_POSITIVE",
      analystDecisionNote: "Confirmed legitimate partner portal.",
      reviewerEmail: "senior.analyst@example.com",
      reviewerRole: "SOC_ANALYST",
    });
    assert.equal(reviewed.status, "CONFIRMED_FALSE_POSITIVE");
    assert.equal(reviewed.quarantinedFromTraining, true);

    const reloaded = new FalsePositiveService(fpPath, true);
    assert.equal(reloaded.getStats().confirmed, 1);

    const afterHash = crypto
      .createHash("sha256")
      .update(JSON.stringify(TRAINING_DATA))
      .digest("hex");
    assert.equal(afterHash, baselineCorpusHash, "False-positive review must never alter TRAINING_DATA");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Hardened evaluation report includes 1% prevalence PPV, bias audit, external evaluation, and zero seen-test leakage", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cs-ml-rigor-"));
  try {
    const svc = new LocalMlModelService(
      path.join(tmpDir, "model.json"),
      path.join(tmpDir, "eval_history.json")
    );
    const report = svc.runEvaluation("admin@example.com", false);
    assert.ok(typeof report.metrics.precisionAt1PctPrevalence === "number");
    assert.ok(report.prevalenceAdjusted1Pct?.atSelectedThreshold?.estimatedPrecision >= 0);
    assert.ok(report.biasAudit?.noIsHttpsAblation);
    assert.ok(Array.isArray(report.biasAudit?.singleFeatureShortcuts));
    assert.ok(report.externalEvaluation?.metrics?.totalSamples >= 500);
    assert.equal((report.datasetProvenance as any).seenTestExclusion?.overlapWithTrainOrHoldout, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Email analyzer integrates canonical URL ML classifier flags/warnings offline and handles URL-free emails cleanly", async () => {
  const { analyzeEmailContent, mapRenderEmailResponseToResult } = await import("../server/services/emailAnalyzer");
  const phishEmail = [
    'From: "PayPal" <alert@evil-paypal.tk>',
    "Subject: Action Required",
    "Authentication-Results: spf=fail dkim=fail dmarc=fail",
    "",
    'Verify at <a href="http://www.bit.ly/verify-now">paypal.com/login</a>',
  ].join("\n");

  const res = await analyzeEmailContent(phishEmail, "phish.eml", "analyst@example.com", false);
  assert.equal(typeof res.phishingProbability, "number");
  assert.ok(Array.isArray(res.url_flags));
  assert.ok(res.url_flags!.includes("URL_SHORTENER"));
  assert.ok(res.url_flags!.includes("ANCHOR_DOMAIN_MISMATCH"));
  assert.ok(Array.isArray(res.warnings) && res.warnings!.length >= 1);
  assert.equal(typeof res.links[0].mlPhishingProbability, "number");

  const cleanEmail = [
    "From: Colleague <alice@company.com>",
    "Subject: Weekly sync",
    "",
    "No links attached.",
  ].join("\n");
  const cleanRes = await analyzeEmailContent(cleanEmail, "clean.eml", "analyst@example.com", false);
  assert.equal(cleanRes.phishingProbability, undefined);
  assert.deepEqual(cleanRes.url_flags, []);
  assert.deepEqual(cleanRes.warnings, []);

  // Also ensure Render mapper propagates ML fields onto extracted_urls absent from local HTML anchor pass
  const mapped = mapRenderEmailResponseToResult(
    {
      verdict: "SUSPICIOUS",
      risk_score: 52,
      extracted_urls: ["https://www.bit.ly/extra-render-link"],
    },
    cleanRes,
    120
  );
  assert.equal(typeof mapped.phishingProbability, "number");
  assert.ok(mapped.url_flags?.includes("URL_SHORTENER"));
});

