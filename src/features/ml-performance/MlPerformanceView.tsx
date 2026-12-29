import React, { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  Copy,
  Cpu,
  Database,
  Download,
  Eye,
  GitBranch,
  Lock,
  RefreshCw,
  ShieldAlert,
  Sliders,
  TrendingUp,
  X,
} from "lucide-react";
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  BarChart,
  Bar,
  LineChart,
  Line,
  ComposedChart,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  ReferenceLine,
  ReferenceDot,
} from "recharts";
import { useAuth } from "../../context/AuthContext";
import {
  ApiError,
  downloadMlExport,
  fetchMlDashboard,
  triggerMlEvaluation,
} from "../../services/api";
import type { MlDashboardPayload, MlThresholdMetricsSnapshot } from "../../types";

function safeNum(value: unknown, fallback = 0): number {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function fmtPct(ratio: unknown, decimals = 1): string {
  return `${(safeNum(ratio, 0) * 100).toFixed(decimals)}%`;
}

function fmtScore(value: unknown, decimals = 3): string {
  return safeNum(value, 0).toFixed(decimals);
}

function fmtCiPct(ci?: [number, number] | null): string | null {
  if (!ci || ci.length < 2) return null;
  const lo = Number(ci[0]);
  const hi = Number(ci[1]);
  if (!Number.isFinite(lo) || !Number.isFinite(hi)) return null;
  return `CI ${(lo * 100).toFixed(1)}–${(hi * 100).toFixed(1)}%`;
}

function fmtCiScore(ci?: [number, number] | null): string | null {
  if (!ci || ci.length < 2) return null;
  const lo = Number(ci[0]);
  const hi = Number(ci[1]);
  if (!Number.isFinite(lo) || !Number.isFinite(hi)) return null;
  return `CI ${lo.toFixed(3)}–${hi.toFixed(3)}`;
}

type OperatingPresetKey = "default_0_50" | "val_best_f1" | "val_low_fpr";
type AnalyticsTab = "calibration" | "threshold" | "comparison" | "errors" | "history";
type ErrorFilter = "ALL" | "FP" | "FN" | "LOW_MARGIN";

export default function MlPerformanceView() {
  const { isAdmin, rbacRole } = useAuth();
  const [data, setData] = useState<MlDashboardPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [evaluating, setEvaluating] = useState(false);
  const [cooldownSec, setCooldownSec] = useState(0);
  const [error, setError] = useState<string | null>(null);

  const [exportMenuOpen, setExportMenuOpen] = useState(false);
  const [exportingFormat, setExportingFormat] = useState<string | null>(null);
  const [copiedHash, setCopiedHash] = useState<string | null>(null);
  const [showParityModal, setShowParityModal] = useState(false);

  const [cmPreset, setCmPreset] = useState<OperatingPresetKey>("default_0_50");
  const [importanceMode, setImportanceMode] = useState<"permutation" | "gini">("permutation");
  const [activeTab, setActiveTab] = useState<AnalyticsTab>("calibration");
  const [sweepThreshold, setSweepThreshold] = useState<number>(0.5);
  const [errorFilter, setErrorFilter] = useState<ErrorFilter>("ALL");

  const loadDashboard = async (signal?: AbortSignal, bypassCache = false) => {
    setError(null);
    try {
      const payload = await fetchMlDashboard(signal, bypassCache);
      setData(payload);
    } catch (err: any) {
      if (!signal?.aborted) {
        setError(err?.message || "Failed to load ML Model Performance metrics.");
      }
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  };

  useEffect(() => {
    if (!isAdmin) {
      setLoading(false);
      return;
    }
    const controller = new AbortController();
    void loadDashboard(controller.signal, false);
    return () => controller.abort();
  }, [isAdmin]);

  useEffect(() => {
    if (cooldownSec <= 0) return;
    const timer = window.setInterval(() => {
      setCooldownSec((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [cooldownSec]);

  const handleReevaluate = async () => {
    if (!isAdmin || evaluating || cooldownSec > 0) return;
    setEvaluating(true);
    setError(null);
    try {
      const updated = await triggerMlEvaluation();
      setData(updated);
      setCooldownSec(30);
    } catch (err: any) {
      if (err instanceof ApiError && err.isRateLimited && err.retryAfterSec > 0) {
        setCooldownSec(err.retryAfterSec);
      }
      setError(err?.message || "Evaluation failed.");
    } finally {
      setEvaluating(false);
    }
  };

  const handleExport = async (format: "json" | "csv" | "latex") => {
    setExportMenuOpen(false);
    setExportingFormat(format);
    setError(null);
    try {
      await downloadMlExport(format);
    } catch (err: any) {
      setError(err?.message || `Failed to export ${format.toUpperCase()} report.`);
    } finally {
      setExportingFormat(null);
    }
  };

  const handleCopyHash = (hash: string) => {
    if (!hash || typeof navigator === "undefined" || !navigator.clipboard) return;
    void navigator.clipboard.writeText(hash).then(() => {
      setCopiedHash(hash);
      window.setTimeout(() => setCopiedHash((prev) => (prev === hash ? null : prev)), 1500);
    });
  };

  const evalReport = data?.latestEvaluation;
  const metrics = evalReport?.metrics;
  const evalCorpus = evalReport?.datasetProvenance?.evaluationCorpus ?? data?.provenance?.evaluationCorpus;
  const trainCorpus = data?.provenance?.trainingCorpus ?? evalReport?.datasetProvenance?.trainingCorpus;
  const provenance = data?.provenance ?? evalReport?.datasetProvenance;
  const history = data?.evaluationHistory || [];
  const ciMap = evalReport?.confidenceIntervals;
  const diagnostics = evalReport?.diagnostics;

  const activePresetSnapshot: MlThresholdMetricsSnapshot = useMemo(() => {
    const presets = evalReport?.operatingPoints?.presets;
    const chosen = presets?.[cmPreset];
    if (chosen) return chosen;
    return {
      threshold: evalReport?.threshold ?? 0.5,
      confusionMatrix: evalReport?.confusionMatrix ?? { tp: 0, fp: 0, tn: 0, fn: 0 },
      accuracy: metrics?.accuracy ?? 0,
      precision: metrics?.precision ?? 0,
      recall: metrics?.recall ?? 0,
      f1Score: metrics?.f1Score ?? 0,
      specificity: metrics?.specificity ?? 0,
      falsePositiveRate: metrics?.falsePositiveRate ?? 0,
      falseNegativeRate: metrics?.falseNegativeRate ?? 0,
      balancedAccuracy: metrics?.balancedAccuracy,
      mcc: metrics?.mcc,
      totalSamples: metrics?.totalSamples ?? evalCorpus?.samples ?? 0,
    };
  }, [cmPreset, evalReport, metrics, evalCorpus]);

  const rocPoints = useMemo(() => {
    return [...(evalReport?.rocCurve || [])]
      .filter((p) => p && Number.isFinite(Number(p.fpr)) && Number.isFinite(Number(p.tpr)))
      .sort((a, b) => safeNum(a.fpr) - safeNum(b.fpr) || safeNum(a.tpr) - safeNum(b.tpr))
      .map((p) => ({
        fpr: Number((safeNum(p.fpr) * 100).toFixed(2)),
        tpr: Number((safeNum(p.tpr) * 100).toFixed(2)),
        threshold: safeNum(p.threshold),
      }));
  }, [evalReport]);

  const prPoints = useMemo(() => {
    const pts = [...(evalReport?.prCurve || [])]
      .filter((p) => p && Number.isFinite(Number(p.recall)) && Number.isFinite(Number(p.precision)))
      .sort((a, b) => safeNum(a.recall) - safeNum(b.recall) || safeNum(b.precision) - safeNum(a.precision))
      .map((p) => ({
        recall: Number((safeNum(p.recall) * 100).toFixed(2)),
        precision: Number((safeNum(p.precision) * 100).toFixed(2)),
        threshold: safeNum(p.threshold),
      }));
    if (pts.length > 0 && pts[0].recall > 0) {
      pts.unshift({ recall: 0, precision: 100, threshold: 1 });
    }
    return pts;
  }, [evalReport]);

  const hasPermutation = useMemo(
    () => (evalReport?.featureImportance || []).some((f) => typeof f.permutationMean === "number"),
    [evalReport]
  );

  const featureImportanceRows = useMemo(() => {
    const items = [...(evalReport?.featureImportance || [])];
    if (importanceMode === "permutation" && hasPermutation) {
      items.sort((a, b) => safeNum(b.permutationMean, 0) - safeNum(a.permutationMean, 0));
      return items.slice(0, 12).map((f) => ({
        name: f.feature,
        value: Number((safeNum(f.permutationMean, 0) * 100).toFixed(2)),
        sd: Number((safeNum(f.permutationStd, 0) * 100).toFixed(2)),
      }));
    }
    items.sort((a, b) => safeNum(b.giniImportance ?? b.importance, 0) - safeNum(a.giniImportance ?? a.importance, 0));
    return items.slice(0, 12).map((f) => ({
      name: f.feature,
      value: Number((safeNum(f.giniImportance ?? f.importance, 0) * 100).toFixed(2)),
      sd: 0,
    }));
  }, [evalReport, importanceMode, hasPermutation]);

  const calibrationPoints = useMemo(() => {
    return (evalReport?.calibration?.bins || [])
      .filter((b) => b.count > 0 && b.meanPredicted !== null && b.observedFraction !== null)
      .map((b) => ({
        predictedPct: Number((safeNum(b.meanPredicted) * 100).toFixed(1)),
        observedPct: Number((safeNum(b.observedFraction) * 100).toFixed(1)),
        count: b.count,
        range: `${Math.round(b.binLower * 100)}–${Math.round(b.binUpper * 100)}%`,
      }));
  }, [evalReport]);

  const thresholdSweepChartData = useMemo(() => {
    return (evalReport?.thresholdSweep || []).map((s) => ({
      thresholdPct: Math.round(s.threshold * 100),
      threshold: s.threshold,
      precisionPct: Number((s.precision * 100).toFixed(1)),
      recallPct: Number((s.recall * 100).toFixed(1)),
      f1Pct: Number((s.f1Score * 100).toFixed(1)),
      fprPct: Number((s.falsePositiveRate * 100).toFixed(1)),
      raw: s,
    }));
  }, [evalReport]);

  const closestSweepPoint = useMemo(() => {
    if (!thresholdSweepChartData.length) return null;
    return thresholdSweepChartData.reduce((best, cur) =>
      Math.abs(cur.threshold - sweepThreshold) < Math.abs(best.threshold - sweepThreshold) ? cur : best
    );
  }, [thresholdSweepChartData, sweepThreshold]);

  const filteredErrors = useMemo(() => {
    const list = evalReport?.errorAnalysis || [];
    if (errorFilter === "ALL") return list;
    return list.filter((e) => e.errorType === errorFilter);
  }, [evalReport, errorFilter]);

  if (!isAdmin) {
    return (
      <div className="p-8 rounded-xl bg-[#0f0f10] border border-rose-900/50 text-center space-y-3">
        <div className="w-12 h-12 rounded-full bg-rose-500/10 border border-rose-500/30 text-rose-400 flex items-center justify-center mx-auto">
          <Lock size={22} />
        </div>
        <h2 className="text-lg font-bold font-mono text-zinc-100">
          Administrator Clearance Required
        </h2>
        <p className="text-xs font-mono text-zinc-400 max-w-md mx-auto">
          ML Model Performance, evaluation datasets, confusion matrices, and drift telemetry are strictly restricted to ADMIN accounts. Current role: {rbacRole}.
        </p>
      </div>
    );
  }

  const cm = activePresetSnapshot.confusionMatrix;
  const cmActualPos = cm.tp + cm.fn;
  const cmActualNeg = cm.tn + cm.fp;

  const driftStatus = data?.drift?.status || "INSUFFICIENT_DATA";
  const minDriftSamples = data?.drift?.minSamplesRequired ?? 30;
  const observedSamples = data?.drift?.observedSamples ?? 0;
  const driftInsufficient = Boolean(data?.drift?.insufficientData) || driftStatus === "INSUFFICIENT_DATA";
  const topFeatureDrifts = data?.drift?.featureDrifts || [];

  const consistency = data?.consistency;
  const consistencyStatus = consistency?.status || (consistency?.consistent ? "LIVE_PYTHON3" : "MISMATCH");

  const activeDotFpr = Number((activePresetSnapshot.falsePositiveRate * 100).toFixed(2));
  const activeDotTpr = Number((activePresetSnapshot.recall * 100).toFixed(2));
  const activeDotPrecision = Number((activePresetSnapshot.precision * 100).toFixed(2));
  const baseRatePct = Number(((metrics?.positiveBaseRate ?? 0.5) * 100).toFixed(1));

  const showSampleSizeWarn = Boolean(diagnostics?.sampleSizeWarning) || (evalCorpus?.samples ?? 0) < 200;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 p-5 rounded-xl bg-white dark:bg-[#0f0f10] border border-zinc-200 dark:border-zinc-800">
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <Cpu size={18} className="text-emerald-400" />
            <h1 className="text-xl font-bold font-mono text-zinc-900 dark:text-zinc-100">
              ML Model Performance & Validation
            </h1>
            <span className="px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-[10px] font-mono font-bold text-emerald-400">
              ADMIN ONLY
            </span>
            {evalReport?.benchmarkType && (
              <span className="px-2 py-0.5 rounded bg-blue-500/10 border border-blue-500/30 text-[10px] font-mono font-bold text-blue-400">
                {evalReport.benchmarkType}
              </span>
            )}
            {showSampleSizeWarn && (
              <span className="px-2 py-0.5 rounded bg-amber-500/10 border border-amber-500/30 text-[10px] font-mono font-bold text-amber-400">
                SAMPLE-SIZE WARNING (&lt;200)
              </span>
            )}
            {diagnostics?.overfittingWarning && (
              <span className="px-2 py-0.5 rounded bg-rose-500/10 border border-rose-500/30 text-[10px] font-mono font-bold text-rose-400">
                OVERFITTING GAP WARNING
              </span>
            )}
            {diagnostics?.schemeShortcutWarning && (
              <span className="px-2 py-0.5 rounded bg-amber-500/10 border border-amber-500/30 text-[10px] font-mono font-bold text-amber-400">
                HTTPS SCHEME IMBALANCE ({diagnostics.httpsSchemeGapPct}%)
              </span>
            )}
          </div>
          <p className="text-xs text-zinc-500 font-mono">
            Leakage-free eTLD+1 held-out URL evaluation, 5-fold StratifiedGroupKFold CV, external newer-source validation, calibration, Python-TS parity, and PSI drift for the {data?.model?.nEstimators ?? 51}-tree {data?.model?.algorithm === "GradientBoostedTrees" ? "Gradient Boosted Trees" : "Random Forest"}.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="relative">
            <button
              type="button"
              onClick={() => setExportMenuOpen((prev) => !prev)}
              disabled={!evalReport || Boolean(exportingFormat)}
              className="px-3.5 py-2.5 rounded-lg bg-[#141416] hover:bg-zinc-800 border border-zinc-700 disabled:opacity-50 text-zinc-200 font-mono font-bold text-xs flex items-center gap-2 cursor-pointer"
            >
              <Download size={14} className="text-blue-400" />
              <span>{exportingFormat ? `Exporting ${exportingFormat.toUpperCase()}...` : "Export"}</span>
              <ChevronDown size={13} />
            </button>
            {exportMenuOpen && (
              <div className="absolute right-0 mt-1.5 w-44 rounded-lg bg-[#141416] border border-zinc-700 shadow-xl z-30 py-1 font-mono text-xs">
                <button
                  type="button"
                  onClick={() => void handleExport("json")}
                  className="w-full text-left px-3 py-2 hover:bg-zinc-800 text-zinc-200 cursor-pointer"
                >
                  JSON Eval Report
                </button>
                <button
                  type="button"
                  onClick={() => void handleExport("csv")}
                  className="w-full text-left px-3 py-2 hover:bg-zinc-800 text-zinc-200 cursor-pointer"
                >
                  CSV Model Comparison
                </button>
                <button
                  type="button"
                  onClick={() => void handleExport("latex")}
                  className="w-full text-left px-3 py-2 hover:bg-zinc-800 text-zinc-200 cursor-pointer"
                >
                  LaTeX Summary Table
                </button>
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={() => void handleReevaluate()}
            disabled={evaluating || loading || cooldownSec > 0}
            className="px-4 py-2.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white font-mono font-bold text-xs flex items-center gap-2 cursor-pointer"
          >
            <RefreshCw size={14} className={evaluating ? "animate-spin" : ""} />
            <span>
              {evaluating
                ? "Evaluating Held-Out Set..."
                : cooldownSec > 0
                ? `Cooldown (${cooldownSec}s)`
                : "Re-evaluate Held-Out Corpus"}
            </span>
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-400 text-xs font-mono flex items-center gap-2">
          <AlertTriangle size={14} />
          <span>{error}</span>
        </div>
      )}

      {loading && !data ? (
        <div className="p-10 rounded-xl bg-[#0f0f10] border border-zinc-800 text-center text-xs font-mono text-zinc-500">
          Loading ML validation metrics...
        </div>
      ) : evalReport && metrics && data ? (
        <>
          {/* Primary Metric KPI Cards with 95% CIs */}
          <div className="space-y-3">
            <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-3">
              {[
                { label: "Accuracy", value: fmtPct(metrics.accuracy), ci: fmtCiPct(ciMap?.accuracy), tone: "text-emerald-400" },
                { label: "Precision", value: fmtPct(metrics.precision), ci: fmtCiPct(ciMap?.precision), tone: "text-blue-400" },
                { label: "Recall", value: fmtPct(metrics.recall), ci: fmtCiPct(ciMap?.recall), tone: "text-cyan-400" },
                { label: "F1-Score", value: fmtPct(metrics.f1Score), ci: fmtCiPct(ciMap?.f1Score), tone: "text-emerald-300" },
                { label: "FPR", value: fmtPct(metrics.falsePositiveRate), ci: fmtCiPct(ciMap?.falsePositiveRate), tone: "text-amber-400" },
                { label: "FNR", value: fmtPct(metrics.falseNegativeRate), ci: fmtCiPct(ciMap?.falseNegativeRate), tone: "text-rose-400" },
                { label: "ROC-AUC", value: fmtScore(metrics.rocAuc, 3), ci: fmtCiScore(ciMap?.rocAuc), tone: "text-zinc-100" },
                { label: "PR-AUC (AP)", value: fmtScore(metrics.prAuc, 3), ci: fmtCiScore(ciMap?.prAuc), tone: "text-zinc-100" },
              ].map((kpi) => (
                <div
                  key={kpi.label}
                  className="p-3.5 rounded-xl bg-white dark:bg-[#0f0f10] border border-zinc-200 dark:border-zinc-800"
                >
                  <div className="text-[10px] font-mono uppercase text-zinc-500">{kpi.label}</div>
                  <div className={`text-lg font-bold font-mono mt-1 ${kpi.tone}`}>{kpi.value}</div>
                  <div className="text-[10px] font-mono text-zinc-500 mt-0.5 truncate" title={kpi.ci || undefined}>
                    {kpi.ci || "95% CI —"}
                  </div>
                </div>
              ))}
            </div>

            {/* Secondary Statistical & Calibration Strip */}
            <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-2 px-4 py-2.5 rounded-xl bg-[#0f0f10] border border-zinc-800 font-mono text-[11px]">
              <div>
                <span className="text-zinc-500">MCC: </span>
                <span className="text-zinc-200 font-bold">{fmtScore(metrics.mcc ?? 0, 3)}</span>
              </div>
              <div>
                <span className="text-zinc-500">Bal. Acc: </span>
                <span className="text-zinc-200 font-bold">{fmtPct(metrics.balancedAccuracy ?? metrics.accuracy)}</span>
              </div>
              <div>
                <span className="text-zinc-500">Brier: </span>
                <span className="text-zinc-200 font-bold">{fmtScore(metrics.brierScore ?? 0, 4)}</span>
              </div>
              <div>
                <span className="text-zinc-500">Log Loss: </span>
                <span className="text-zinc-200 font-bold">{fmtScore(metrics.logLoss ?? 0, 4)}</span>
              </div>
              <div>
                <span className="text-zinc-500">ECE (10-bin): </span>
                <span className="text-zinc-200 font-bold">{fmtScore(metrics.ece ?? 0, 4)}</span>
              </div>
              <div>
                <span className="text-zinc-500">5-Fold CV F1: </span>
                <span className="text-emerald-400 font-bold">
                  {evalReport.cvSummary?.f1Score
                    ? `${fmtScore(evalReport.cvSummary.f1Score.mean, 3)} ± ${fmtScore(evalReport.cvSummary.f1Score.std, 3)}`
                    : "—"}
                </span>
              </div>
              <div>
                <span className="text-zinc-500">Prec @ 1% Prev: </span>
                <span
                  className="text-amber-400 font-bold"
                  title={
                    typeof metrics.precisionAt1PctPrevalenceLowFpr === "number"
                      ? `Low-FPR preset PPV @ 1% prevalence: ${(metrics.precisionAt1PctPrevalenceLowFpr * 100).toFixed(1)}%`
                      : undefined
                  }
                >
                  {typeof metrics.precisionAt1PctPrevalence === "number"
                    ? fmtPct(metrics.precisionAt1PctPrevalence, 1)
                    : typeof evalReport.prevalenceAdjusted1Pct?.atSelectedThreshold?.estimatedPrecision === "number"
                    ? fmtPct(evalReport.prevalenceAdjusted1Pct.atSelectedThreshold.estimatedPrecision, 1)
                    : "—"}
                </span>
              </div>
              <div>
                <span className="text-zinc-500">Latency / Gap: </span>
                <span className="text-zinc-200 font-bold">
                  {fmtScore(metrics.latencyP50Ms ?? 0, 2)}/{fmtScore(metrics.latencyP95Ms ?? 0, 2)} ms · ΔF1 {fmtScore(diagnostics?.trainTestF1Gap ?? 0, 3)}
                </span>
              </div>
            </div>
          </div>

          {/* Confusion Matrix + Provenance + Drift */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* 2x2 Confusion Matrix with Operating Threshold Presets */}
            <div className="p-5 rounded-xl bg-white dark:bg-[#0f0f10] border border-zinc-200 dark:border-zinc-800 space-y-3.5">
              <div className="flex items-center justify-between border-b border-zinc-200 dark:border-zinc-800 pb-2.5">
                <h2 className="text-sm font-bold font-mono text-zinc-900 dark:text-zinc-100">
                  Confusion Matrix
                </h2>
                <span className="text-[10px] font-mono text-zinc-500">
                  n = {activePresetSnapshot.totalSamples ?? metrics.totalSamples ?? 0} ({evalCorpus?.phishingCount ?? cmActualPos} Phish / {evalCorpus?.legitimateCount ?? cmActualNeg} Benign)
                </span>
              </div>

              <div className="flex flex-wrap gap-1.5 font-mono text-[10px]">
                {[
                  { key: "default_0_50" as const, label: "Default (0.50)" },
                  {
                    key: "val_best_f1" as const,
                    label: `Val Best F1 (${fmtScore(evalReport.operatingPoints?.bestF1Threshold ?? 0.5, 2)})`,
                  },
                  {
                    key: "val_low_fpr" as const,
                    label: `Low-FPR <=1% (${fmtScore(evalReport.operatingPoints?.lowFprThreshold ?? 0.5, 2)})`,
                  },
                ].map((opt) => (
                  <button
                    key={opt.key}
                    type="button"
                    onClick={() => setCmPreset(opt.key)}
                    className={`px-2 py-1 rounded border cursor-pointer ${
                      cmPreset === opt.key
                        ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-300 font-bold"
                        : "bg-[#141416] border-zinc-800 text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>

              <div className="grid grid-cols-2 gap-3 text-center font-mono">
                <div className="p-3.5 rounded-lg bg-emerald-500/10 border border-emerald-500/30">
                  <div className="text-[10px] text-emerald-300 uppercase">True Positive</div>
                  <div className="text-2xl font-bold text-emerald-400 mt-1">{cm.tp}</div>
                  <div className="text-[10px] text-emerald-300/80 mt-0.5">
                    TPR {fmtPct(cmActualPos ? cm.tp / cmActualPos : 0)}
                  </div>
                </div>
                <div className="p-3.5 rounded-lg bg-amber-500/10 border border-amber-500/30">
                  <div className="text-[10px] text-amber-300 uppercase">False Positive</div>
                  <div className="text-2xl font-bold text-amber-400 mt-1">{cm.fp}</div>
                  <div className="text-[10px] text-amber-300/80 mt-0.5">
                    FPR {fmtPct(cmActualNeg ? cm.fp / cmActualNeg : 0)}
                  </div>
                </div>
                <div className="p-3.5 rounded-lg bg-rose-500/10 border border-rose-500/30">
                  <div className="text-[10px] text-rose-300 uppercase">False Negative</div>
                  <div className="text-2xl font-bold text-rose-400 mt-1">{cm.fn}</div>
                  <div className="text-[10px] text-rose-300/80 mt-0.5">
                    FNR {fmtPct(cmActualPos ? cm.fn / cmActualPos : 0)}
                  </div>
                </div>
                <div className="p-3.5 rounded-lg bg-blue-500/10 border border-blue-500/30">
                  <div className="text-[10px] text-blue-300 uppercase">True Negative</div>
                  <div className="text-2xl font-bold text-blue-400 mt-1">{cm.tn}</div>
                  <div className="text-[10px] text-blue-300/80 mt-0.5">
                    TNR {fmtPct(cmActualNeg ? cm.tn / cmActualNeg : 0)}
                  </div>
                </div>
              </div>

              <div className="flex justify-between text-[10px] font-mono text-zinc-400 pt-1 border-t border-zinc-800/70">
                <span>Threshold: <strong className="text-zinc-200">{fmtScore(activePresetSnapshot.threshold, 2)}</strong></span>
                <span>Prec: <strong className="text-blue-400">{fmtPct(activePresetSnapshot.precision)}</strong></span>
                <span>F1: <strong className="text-emerald-400">{fmtPct(activePresetSnapshot.f1Score)}</strong></span>
              </div>
            </div>

            {/* Model Version & Dataset Provenance */}
            <div className="p-5 rounded-xl bg-white dark:bg-[#0f0f10] border border-zinc-200 dark:border-zinc-800 space-y-3 font-mono text-xs">
              <div className="flex items-center justify-between border-b border-zinc-200 dark:border-zinc-800 pb-2.5">
                <h2 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                  <Database size={14} className="text-blue-400" />
                  <span>Provenance & Version</span>
                </h2>
                <span className="px-2 py-0.5 rounded bg-zinc-900 border border-zinc-700 text-[10px] text-zinc-300">
                  {data.model?.version || evalReport.modelVersion}
                </span>
              </div>
              <div className="space-y-2 text-[11px]">
                <div className="flex flex-col gap-0.5">
                  <span className="text-zinc-500">Algorithm / Ensemble:</span>
                  <span className="text-zinc-200 break-words">
                    {data.model?.algorithm || evalReport.algorithm} · {data.model?.nEstimators ?? evalReport.nEstimators} trees · depth {data.model?.maxDepth ?? evalReport.maxDepth} · OOB {fmtPct(metrics.oobAccuracy)}
                  </span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-zinc-500">Train Corpus:</span>
                  <span className="text-zinc-200 text-right">
                    {trainCorpus?.name || "train"} ({trainCorpus?.samples ?? 0} · {trainCorpus?.uniqueEtld1Count ?? "—"} eTLD+1)
                  </span>
                </div>
                <div className="flex justify-between items-center gap-2">
                  <span className="text-zinc-500">Train SHA-256:</span>
                  <button
                    type="button"
                    onClick={() => trainCorpus?.sha256 && handleCopyHash(trainCorpus.sha256)}
                    className="flex items-center gap-1 text-zinc-400 hover:text-zinc-200 cursor-pointer"
                    title={trainCorpus?.sha256}
                  >
                    <span className="max-w-[140px] truncate">{trainCorpus?.sha256 || "—"}</span>
                    {trainCorpus?.sha256 && (copiedHash === trainCorpus.sha256 ? <Check size={11} className="text-emerald-400" /> : <Copy size={11} />)}
                  </button>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-zinc-500">Test Corpus:</span>
                  <span className="text-zinc-200 text-right">
                    {evalCorpus?.name || "test"} ({evalCorpus?.samples ?? 0} · {evalCorpus?.uniqueEtld1Count ?? "—"} eTLD+1)
                  </span>
                </div>
                <div className="flex justify-between items-center gap-2">
                  <span className="text-zinc-500">Test SHA-256:</span>
                  <button
                    type="button"
                    onClick={() => evalCorpus?.sha256 && handleCopyHash(evalCorpus.sha256)}
                    className="flex items-center gap-1 text-zinc-400 hover:text-zinc-200 cursor-pointer"
                    title={evalCorpus?.sha256}
                  >
                    <span className="max-w-[140px] truncate">{evalCorpus?.sha256 || "—"}</span>
                    {evalCorpus?.sha256 && (copiedHash === evalCorpus.sha256 ? <Check size={11} className="text-emerald-400" /> : <Copy size={11} />)}
                  </button>
                </div>
                {typeof evalCorpus?.phishingHttpsPct === "number" && (
                  <div className="flex justify-between gap-2">
                    <span className="text-zinc-500">Test % HTTPS (Phish / Benign):</span>
                    <span className="text-zinc-200">
                      {evalCorpus.phishingHttpsPct.toFixed(1)}% / {safeNum(evalCorpus.benignHttpsPct).toFixed(1)}%
                    </span>
                  </div>
                )}
                {provenance?.sources && provenance.sources.length > 0 && (
                  <div className="text-[10px] text-zinc-500 truncate" title={provenance.sources.map((s) => s.name).join(", ")}>
                    Sources: {provenance.sources.map((s) => s.name).join(" · ")}
                  </div>
                )}
                {evalReport.externalEvaluation?.metrics && (
                  <div className="flex justify-between gap-2 pt-0.5 text-[10px]">
                    <span className="text-zinc-500">External Newer-Source:</span>
                    <span className="text-blue-400 text-right">
                      n={safeNum(evalReport.externalEvaluation.metrics.totalSamples)} · AUC {fmtScore(evalReport.externalEvaluation.metrics.rocAuc, 3)} · F1 {fmtPct(evalReport.externalEvaluation.metrics.f1Score)}
                    </span>
                  </div>
                )}
                <div className="grid grid-cols-2 gap-2 pt-1">
                  <div className={`px-2 py-1 rounded text-center text-[10px] font-bold ${(evalCorpus?.exactUrlOverlap ?? 0) === 0 ? "bg-emerald-500/10 text-emerald-400" : "bg-rose-500/10 text-rose-400"}`}>
                    {(evalCorpus?.exactUrlOverlap ?? 0) === 0 ? "URL DISJOINT (0)" : `URL OVERLAP (${evalCorpus?.exactUrlOverlap})`}
                  </div>
                  <div className={`px-2 py-1 rounded text-center text-[10px] font-bold ${(evalCorpus?.etld1DomainOverlap ?? (evalCorpus?.disjointFromTraining ? 0 : 1)) === 0 ? "bg-emerald-500/10 text-emerald-400" : "bg-rose-500/10 text-rose-400"}`}>
                    {(evalCorpus?.etld1DomainOverlap ?? (evalCorpus?.disjointFromTraining ? 0 : 1)) === 0
                      ? "eTLD+1 DISJOINT (0)"
                      : `eTLD+1 OVERLAP (${evalCorpus?.etld1DomainOverlap})`}
                  </div>
                </div>
              </div>
            </div>

            {/* Drift & Python-TS Feature Consistency */}
            <div className="p-5 rounded-xl bg-white dark:bg-[#0f0f10] border border-zinc-200 dark:border-zinc-800 space-y-3 font-mono text-xs">
              <div className="flex items-center justify-between border-b border-zinc-200 dark:border-zinc-800 pb-2.5">
                <h2 className="text-sm font-bold text-zinc-900 dark:text-zinc-100 flex items-center gap-2">
                  <Activity size={14} className="text-amber-400" />
                  <span>Parity & Drift Monitor</span>
                </h2>
                <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                  driftInsufficient
                    ? "bg-zinc-800 text-zinc-400 border border-zinc-700"
                    : driftStatus === "SIGNIFICANT_DRIFT" || driftStatus === "HIGH_DRIFT"
                    ? "bg-rose-500/10 text-rose-400"
                    : driftStatus === "MODERATE_SHIFT" || driftStatus === "MODERATE_DRIFT"
                    ? "bg-amber-500/10 text-amber-400"
                    : "bg-emerald-500/10 text-emerald-400"
                }`}>
                  {driftInsufficient ? "INSUFFICIENT DATA" : `DRIFT: ${driftStatus}`}
                </span>
              </div>

              <div className="p-2.5 rounded-lg bg-[#141416] border border-zinc-800/80 space-y-1.5 text-[11px]">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-zinc-400">
                    Python ↔ TS {consistency?.featureCount ?? 15}-Feature & RF Parity
                  </span>
                  <span className={`font-bold ${
                    consistencyStatus === "LIVE_PYTHON3"
                      ? "text-emerald-400"
                      : consistencyStatus === "PRECOMPUTED_ARTIFACT"
                      ? "text-blue-400"
                      : "text-rose-400"
                  }`}>
                    {consistencyStatus}
                  </span>
                </div>
                <div className="text-[10px] text-zinc-400 flex flex-wrap justify-between gap-1">
                  <span>
                    URLs: {consistency?.matchedUrls ?? (consistency?.consistent ? consistency?.testVectorCount : 0)}/{consistency?.testVectorCount ?? 0} · Feats: {consistency?.matchedFeatureChecks ?? 0}/{consistency?.totalFeatureChecks ?? 0}
                  </span>
                  <span>
                    RF Prob max |Δ|: {consistency?.maxProbabilityDiff ?? 0}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => setShowParityModal(true)}
                  className="text-[10px] text-blue-400 hover:text-blue-300 flex items-center gap-1 cursor-pointer pt-0.5"
                >
                  <Eye size={11} />
                  <span>Inspect Parity Vectors ({consistency?.discrepancies?.length ?? 0} mismatches)</span>
                </button>
              </div>

              <div className="p-2.5 rounded-lg bg-[#141416] border border-zinc-800/80 space-y-1 text-[11px]">
                <div className="flex justify-between">
                  <span className="text-zinc-500">Observed Scan Window:</span>
                  <span className="text-zinc-200">
                    {observedSamples} / {minDriftSamples} scans {driftInsufficient ? "needed" : "collected"}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">PSI / Drift Index:</span>
                  <span className="text-zinc-200">
                    {driftInsufficient || data.drift?.psi === null || data.drift?.psi === undefined
                      ? "—"
                      : `${fmtScore(data.drift.psi, 4)} (${safeNum(data.drift.driftScore)}/100)`}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">Positive Rate Shift:</span>
                  <span className="text-zinc-200">
                    {driftInsufficient || data.drift?.positiveRateShift === null || data.drift?.positiveRateShift === undefined
                      ? "—"
                      : fmtPct(data.drift.positiveRateShift, 2)}
                  </span>
                </div>
                {!driftInsufficient && topFeatureDrifts.length > 0 && topFeatureDrifts[0].zShift !== null ? (
                  <div className="text-[10px] text-zinc-500 pt-1 border-t border-zinc-800/60">
                    Top Z-shift: {topFeatureDrifts[0].feature} ({fmtScore(topFeatureDrifts[0].zShift, 2)}σ)
                  </div>
                ) : (
                  <div className="text-[10px] text-zinc-500 pt-1 border-t border-zinc-800/60">
                    Waiting for {Math.max(0, minDriftSamples - observedSamples)} more live URL scans to compute PSI & z-shifts.
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* ROC Curve, PR Curve, Feature Importance */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="p-5 rounded-xl bg-white dark:bg-[#0f0f10] border border-zinc-200 dark:border-zinc-800 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-bold font-mono uppercase text-zinc-200 flex items-center gap-1.5">
                  <TrendingUp size={13} className="text-emerald-400" />
                  ROC Curve (TPR vs FPR %)
                </h3>
                <span className="text-[10px] font-mono text-zinc-400">ROC-AUC {fmtScore(metrics.rocAuc, 3)}</span>
              </div>
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={rocPoints} margin={{ top: 10, right: 12, left: -14, bottom: 4 }}>
                    <CartesianGrid strokeDasharray="2 2" stroke="#222" />
                    <XAxis
                      type="number"
                      dataKey="fpr"
                      domain={[0, 100]}
                      ticks={[0, 20, 40, 60, 80, 100]}
                      tick={{ fill: "#71717a", fontSize: 10 }}
                      unit="%"
                    />
                    <YAxis
                      type="number"
                      domain={[0, 100]}
                      ticks={[0, 20, 40, 60, 80, 100]}
                      tick={{ fill: "#71717a", fontSize: 10 }}
                      unit="%"
                    />
                    <Tooltip
                      contentStyle={{ backgroundColor: "#111", borderColor: "#27272a", fontSize: "11px", fontFamily: "monospace" }}
                      formatter={(val: any, name: any) => [`${val}%`, name]}
                      labelFormatter={(lbl) => `FPR: ${lbl}%`}
                    />
                    <ReferenceLine
                      segment={[{ x: 0, y: 0 }, { x: 100, y: 100 }]}
                      stroke="#52525b"
                      strokeDasharray="4 4"
                    />
                    <Area type="linear" dataKey="tpr" stroke="#10b981" fill="#10b981" fillOpacity={0.18} name="TPR" isAnimationActive={false} />
                    <ReferenceDot x={activeDotFpr} y={activeDotTpr} r={4} fill="#f59e0b" stroke="#0f0f10" />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="p-5 rounded-xl bg-white dark:bg-[#0f0f10] border border-zinc-200 dark:border-zinc-800 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-bold font-mono uppercase text-zinc-200">
                  Precision-Recall Curve (%)
                </h3>
                <span className="text-[10px] font-mono text-zinc-400">
                  AP {fmtScore(metrics.prAuc, 3)}
                  {typeof metrics.trapezoidPrAuc === "number" ? ` (Trap ${fmtScore(metrics.trapezoidPrAuc, 3)})` : ""}
                </span>
              </div>
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={prPoints} margin={{ top: 10, right: 12, left: -14, bottom: 4 }}>
                    <CartesianGrid strokeDasharray="2 2" stroke="#222" />
                    <XAxis
                      type="number"
                      dataKey="recall"
                      domain={[0, 100]}
                      ticks={[0, 20, 40, 60, 80, 100]}
                      tick={{ fill: "#71717a", fontSize: 10 }}
                      unit="%"
                    />
                    <YAxis
                      type="number"
                      domain={[0, 100]}
                      ticks={[0, 20, 40, 60, 80, 100]}
                      tick={{ fill: "#71717a", fontSize: 10 }}
                      unit="%"
                    />
                    <Tooltip
                      contentStyle={{ backgroundColor: "#111", borderColor: "#27272a", fontSize: "11px", fontFamily: "monospace" }}
                      formatter={(val: any, name: any) => [`${val}%`, name]}
                      labelFormatter={(lbl) => `Recall: ${lbl}%`}
                    />
                    <ReferenceLine
                      y={baseRatePct}
                      stroke="#52525b"
                      strokeDasharray="4 4"
                    />
                    <Area type="linear" dataKey="precision" stroke="#3b82f6" fill="#3b82f6" fillOpacity={0.18} name="Precision" isAnimationActive={false} />
                    <ReferenceDot x={activeDotTpr} y={activeDotPrecision} r={4} fill="#f59e0b" stroke="#0f0f10" />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="p-5 rounded-xl bg-white dark:bg-[#0f0f10] border border-zinc-200 dark:border-zinc-800 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-xs font-bold font-mono uppercase text-zinc-200">
                  Feature Importance
                </h3>
                <div className="flex gap-1 font-mono text-[10px]">
                  {hasPermutation && (
                    <button
                      type="button"
                      onClick={() => setImportanceMode("permutation")}
                      className={`px-1.5 py-0.5 rounded border cursor-pointer ${
                        importanceMode === "permutation"
                          ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-300"
                          : "border-zinc-800 text-zinc-400"
                      }`}
                    >
                      Permutation
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => setImportanceMode("gini")}
                    className={`px-1.5 py-0.5 rounded border cursor-pointer ${
                      importanceMode === "gini" || !hasPermutation
                        ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-300"
                        : "border-zinc-800 text-zinc-400"
                    }`}
                  >
                    Gini / MDI
                  </button>
                </div>
              </div>
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={featureImportanceRows} layout="vertical" margin={{ top: 4, right: 16, left: 6, bottom: 4 }}>
                    <XAxis type="number" tick={{ fill: "#71717a", fontSize: 10 }} />
                    <YAxis
                      type="category"
                      dataKey="name"
                      interval={0}
                      tick={{ fill: "#a1a1aa", fontSize: 9 }}
                      width={112}
                    />
                    <Tooltip
                      contentStyle={{ backgroundColor: "#111", borderColor: "#27272a", fontSize: "11px", fontFamily: "monospace" }}
                      formatter={(val: any, _n: any, entry: any) => [
                        entry?.payload?.sd > 0 ? `${val}% (±${entry.payload.sd}%)` : `${val}%`,
                        importanceMode === "permutation" && hasPermutation ? "F1 Drop" : "Gini Weight",
                      ]}
                    />
                    <Bar dataKey="value" fill="#10b981" radius={[0, 4, 4, 0]} isAnimationActive={false} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Detailed Analytics Tabs */}
          <div className="p-5 rounded-xl bg-white dark:bg-[#0f0f10] border border-zinc-200 dark:border-zinc-800 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 pb-3">
              <div className="flex flex-wrap gap-1.5 font-mono text-xs">
                {[
                  { id: "calibration" as const, label: "Calibration Curve" },
                  { id: "threshold" as const, label: "Threshold Sweep" },
                  { id: "comparison" as const, label: "Model Comparison & Ablation" },
                  { id: "errors" as const, label: `Error Analysis (${evalReport.errorAnalysis?.length ?? evalReport.misclassifications.length})` },
                  { id: "history" as const, label: `Eval History (${history.length})` },
                ].map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setActiveTab(tab.id)}
                    className={`px-3 py-1.5 rounded-lg border cursor-pointer ${
                      activeTab === tab.id
                        ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-300 font-bold"
                        : "bg-[#141416] border-zinc-800 text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>
            </div>

            {activeTab === "calibration" && (
              <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                <div className="lg:col-span-2 h-64">
                  <ResponsiveContainer width="100%" height="100%">
                    <ComposedChart data={calibrationPoints} margin={{ top: 10, right: 16, left: -12, bottom: 4 }}>
                      <CartesianGrid strokeDasharray="2 2" stroke="#222" />
                      <XAxis
                        type="number"
                        dataKey="predictedPct"
                        domain={[0, 100]}
                        ticks={[0, 20, 40, 60, 80, 100]}
                        tick={{ fill: "#71717a", fontSize: 10 }}
                        unit="%"
                      />
                      <YAxis
                        type="number"
                        domain={[0, 100]}
                        ticks={[0, 20, 40, 60, 80, 100]}
                        tick={{ fill: "#71717a", fontSize: 10 }}
                        unit="%"
                      />
                      <Tooltip
                        contentStyle={{ backgroundColor: "#111", borderColor: "#27272a", fontSize: "11px", fontFamily: "monospace" }}
                        formatter={(val: any, _n: any, entry: any) => [
                          `${val}% (n=${entry?.payload?.count ?? 0})`,
                          "Observed Phishing",
                        ]}
                        labelFormatter={(lbl) => `Mean Predicted: ${lbl}%`}
                      />
                      <ReferenceLine segment={[{ x: 0, y: 0 }, { x: 100, y: 100 }]} stroke="#52525b" strokeDasharray="4 4" />
                      <Line
                        type="monotone"
                        dataKey="observedPct"
                        stroke="#10b981"
                        strokeWidth={2}
                        dot={{ r: 4, fill: "#10b981" }}
                        isAnimationActive={false}
                      />
                    </ComposedChart>
                  </ResponsiveContainer>
                </div>
                <div className="space-y-3 font-mono text-xs">
                  <div className="p-3.5 rounded-lg bg-[#141416] border border-zinc-800 space-y-1">
                    <div className="text-[10px] text-zinc-500 uppercase">Brier Score (lower is better)</div>
                    <div className="text-lg font-bold text-emerald-400">
                      {fmtScore(evalReport.calibration?.brierScore ?? metrics.brierScore ?? 0, 4)}
                    </div>
                    <div className="text-[10px] text-zinc-500">Mean squared probability error vs 0/1 labels.</div>
                  </div>
                  <div className="p-3.5 rounded-lg bg-[#141416] border border-zinc-800 space-y-1">
                    <div className="text-[10px] text-zinc-500 uppercase">Log Loss (Cross-Entropy)</div>
                    <div className="text-lg font-bold text-blue-400">
                      {fmtScore(evalReport.calibration?.logLoss ?? metrics.logLoss ?? 0, 4)}
                    </div>
                    <div className="text-[10px] text-zinc-500">Penalizes confident misclassifications sharply.</div>
                  </div>
                  <div className="p-3.5 rounded-lg bg-[#141416] border border-zinc-800 space-y-1">
                    <div className="text-[10px] text-zinc-500 uppercase">Expected Calibration Error (ECE)</div>
                    <div className="text-lg font-bold text-amber-400">
                      {fmtScore(evalReport.calibration?.ece ?? metrics.ece ?? 0, 4)}
                    </div>
                    <div className="text-[10px] text-zinc-500">Weighted |confidence − observed accuracy| across 10 bins.</div>
                  </div>
                </div>
              </div>
            )}

            {activeTab === "threshold" && (
              <div className="space-y-4">
                <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 p-3.5 rounded-lg bg-[#141416] border border-zinc-800 font-mono text-xs">
                  <div className="flex items-center gap-3 flex-1">
                    <Sliders size={14} className="text-emerald-400 shrink-0" />
                    <span className="text-zinc-400 shrink-0">Threshold: {sweepThreshold.toFixed(2)}</span>
                    <input
                      type="range"
                      min={0.05}
                      max={0.95}
                      step={0.05}
                      value={sweepThreshold}
                      onChange={(e) => setSweepThreshold(Number(e.target.value))}
                      className="w-full max-w-xs accent-emerald-500 cursor-pointer"
                    />
                  </div>
                  {closestSweepPoint && (
                    <div className="flex flex-wrap gap-4 text-[11px]">
                      <span>Prec: <strong className="text-blue-400">{closestSweepPoint.precisionPct}%</strong></span>
                      <span>Rec: <strong className="text-cyan-400">{closestSweepPoint.recallPct}%</strong></span>
                      <span>F1: <strong className="text-emerald-400">{closestSweepPoint.f1Pct}%</strong></span>
                      <span>FPR: <strong className="text-amber-400">{closestSweepPoint.fprPct}%</strong></span>
                      <span className="text-zinc-400">
                        TP {closestSweepPoint.raw.confusionMatrix.tp} · FP {closestSweepPoint.raw.confusionMatrix.fp} · FN {closestSweepPoint.raw.confusionMatrix.fn}
                      </span>
                    </div>
                  )}
                </div>
                <div className="h-64 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={thresholdSweepChartData} margin={{ top: 10, right: 16, left: -12, bottom: 4 }}>
                      <CartesianGrid strokeDasharray="2 2" stroke="#222" />
                      <XAxis
                        type="number"
                        dataKey="thresholdPct"
                        domain={[5, 95]}
                        tick={{ fill: "#71717a", fontSize: 10 }}
                        unit="%"
                      />
                      <YAxis domain={[0, 100]} tick={{ fill: "#71717a", fontSize: 10 }} unit="%" />
                      <Tooltip
                        contentStyle={{ backgroundColor: "#111", borderColor: "#27272a", fontSize: "11px", fontFamily: "monospace" }}
                        labelFormatter={(lbl) => `Threshold: ${(Number(lbl) / 100).toFixed(2)}`}
                      />
                      <ReferenceLine x={Math.round(sweepThreshold * 100)} stroke="#f59e0b" strokeDasharray="3 3" />
                      <Line type="monotone" dataKey="precisionPct" stroke="#3b82f6" dot={false} name="Precision %" isAnimationActive={false} />
                      <Line type="monotone" dataKey="recallPct" stroke="#06b6d4" dot={false} name="Recall %" isAnimationActive={false} />
                      <Line type="monotone" dataKey="f1Pct" stroke="#10b981" strokeWidth={2} dot={false} name="F1 %" isAnimationActive={false} />
                      <Line type="monotone" dataKey="fprPct" stroke="#f59e0b" dot={false} name="FPR %" isAnimationActive={false} />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              </div>
            )}

            {activeTab === "comparison" && (
              <div className="space-y-4">
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-[11px] font-mono">
                    <thead className="border-b border-zinc-800 text-zinc-500 uppercase">
                      <tr>
                        <th className="py-2 pr-3">Model / Variant</th>
                        <th className="py-2 pr-3">5-Fold CV F1</th>
                        <th className="py-2 pr-3">Test Acc</th>
                        <th className="py-2 pr-3">Prec</th>
                        <th className="py-2 pr-3">Rec</th>
                        <th className="py-2 pr-3">F1</th>
                        <th className="py-2 pr-3">FPR</th>
                        <th className="py-2 pr-3">ROC-AUC</th>
                        <th className="py-2 pr-3">PR-AUC</th>
                        <th className="py-2 pr-3">Brier</th>
                        <th className="py-2">Latency p50/p95</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-800/60">
                      {(evalReport.modelComparison || []).map((row) => (
                        <tr key={row.modelName} className={row.modelName.includes("Active") ? "bg-emerald-500/5" : ""}>
                          <td className="py-2.5 pr-3 text-zinc-100 font-bold">{row.modelName}</td>
                          <td className="py-2.5 pr-3 text-zinc-300">
                            {row.cv?.f1Score ? `${fmtScore(row.cv.f1Score.mean, 3)} ± ${fmtScore(row.cv.f1Score.std, 3)}` : "—"}
                          </td>
                          <td className="py-2.5 pr-3 text-emerald-400">{fmtPct(row.test?.accuracy)}</td>
                          <td className="py-2.5 pr-3 text-blue-400">{fmtPct(row.test?.precision)}</td>
                          <td className="py-2.5 pr-3 text-cyan-400">{fmtPct(row.test?.recall)}</td>
                          <td className="py-2.5 pr-3 text-emerald-300">{fmtPct(row.test?.f1Score)}</td>
                          <td className="py-2.5 pr-3 text-amber-400">{fmtPct(row.test?.falsePositiveRate)}</td>
                          <td className="py-2.5 pr-3 text-zinc-200">{fmtScore(row.test?.rocAuc, 3)}</td>
                          <td className="py-2.5 pr-3 text-zinc-200">{fmtScore(row.test?.prAuc, 3)}</td>
                          <td className="py-2.5 pr-3 text-zinc-400">{fmtScore(row.test?.brierScore, 4)}</td>
                          <td className="py-2.5 text-zinc-400">
                            {fmtScore(row.latency?.p50Ms, 2)} / {fmtScore(row.latency?.p95Ms, 2)} ms
                          </td>
                        </tr>
                      ))}
                      {(!evalReport.modelComparison || evalReport.modelComparison.length === 0) && (
                        <tr>
                          <td colSpan={11} className="py-6 text-center text-zinc-500">
                            No baseline comparison rows present in active evaluation report.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>

                {(evalReport.externalEvaluation?.metrics || evalReport.biasAudit) && (
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2 border-t border-zinc-800/80 font-mono text-[11px]">
                    {evalReport.externalEvaluation?.metrics && (
                      <div className="p-3.5 rounded-lg bg-[#141416] border border-zinc-800 space-y-1.5">
                        <div className="text-[10px] uppercase text-blue-400 font-bold">
                          External Newer-Source Validation (n={safeNum(evalReport.externalEvaluation.metrics.totalSamples)})
                        </div>
                        <div className="text-zinc-400">
                          OpenPhish Live + PhishStats vs Majestic Million (CC BY 3.0) — 0 eTLD+1 domain overlap
                        </div>
                        <div className="flex flex-wrap gap-x-4 gap-y-1 text-zinc-200 pt-1">
                          <span>Acc: <strong className="text-emerald-400">{fmtPct(evalReport.externalEvaluation.metrics.accuracy)}</strong></span>
                          <span>Prec: <strong className="text-blue-400">{fmtPct(evalReport.externalEvaluation.metrics.precision)}</strong></span>
                          <span>Rec: <strong className="text-cyan-400">{fmtPct(evalReport.externalEvaluation.metrics.recall)}</strong></span>
                          <span>F1: <strong className="text-emerald-300">{fmtPct(evalReport.externalEvaluation.metrics.f1Score)}</strong></span>
                          <span>FPR: <strong className="text-amber-400">{fmtPct(evalReport.externalEvaluation.metrics.falsePositiveRate)}</strong></span>
                          <span>AUC: <strong>{fmtScore(evalReport.externalEvaluation.metrics.rocAuc, 3)}</strong></span>
                          <span>PR-AUC: <strong>{fmtScore(evalReport.externalEvaluation.metrics.prAuc, 3)}</strong></span>
                        </div>
                      </div>
                    )}
                    {evalReport.biasAudit && (
                      <div className="p-3.5 rounded-lg bg-[#141416] border border-zinc-800 space-y-1.5">
                        <div className="text-[10px] uppercase text-emerald-400 font-bold">
                          Shortcut & HTTPS Bias Audit
                        </div>
                        <div className="text-zinc-400">
                          Holdout HTTPS gap: <strong className="text-zinc-200">{safeNum(evalReport.biasAudit?.schemeBalance?.holdoutHttpsGapPct, 0).toFixed(1)}%</strong>
                          {" · "}No-HTTPS ΔCV-F1: <strong className="text-zinc-200">{fmtScore(evalReport.biasAudit?.noIsHttpsAblation?.cvF1Delta, 4)}</strong>
                        </div>
                        {Array.isArray(evalReport.biasAudit.singleFeatureShortcuts) && (
                          <div className="text-zinc-300 pt-1">
                            Single-feature holdout AUCs:{" "}
                            {evalReport.biasAudit.singleFeatureShortcuts
                              .slice(0, 4)
                              .map((s: any) => `${s.feature}=${fmtScore(s.holdoutSingleFeatureRocAuc, 3)}`)
                              .join(" · ")}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}

            {activeTab === "errors" && (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                  <div className="flex gap-1.5">
                    {(["ALL", "FP", "FN", "LOW_MARGIN"] as const).map((f) => (
                      <button
                        key={f}
                        type="button"
                        onClick={() => setErrorFilter(f)}
                        className={`px-2.5 py-1 rounded border cursor-pointer ${
                          errorFilter === f
                            ? "bg-amber-500/15 border-amber-500/40 text-amber-300 font-bold"
                            : "bg-[#141416] border-zinc-800 text-zinc-400"
                        }`}
                      >
                        {f}
                      </button>
                    ))}
                  </div>
                  <span className="text-zinc-500">All URLs rendered defanged as plain text.</span>
                </div>
                {filteredErrors.length === 0 ? (
                  <div className="py-8 text-center text-xs font-mono text-emerald-400 flex items-center justify-center gap-2">
                    <CheckCircle2 size={14} />
                    <span>Zero matching error records for this filter.</span>
                  </div>
                ) : (
                  <div className="overflow-x-auto max-h-80 overflow-y-auto">
                    <table className="w-full text-left text-[11px] font-mono">
                      <thead className="border-b border-zinc-800 text-zinc-500 uppercase">
                        <tr>
                          <th className="py-2 pr-2">Type</th>
                          <th className="py-2 pr-2">Defanged URL</th>
                          <th className="py-2 pr-2">eTLD+1</th>
                          <th className="py-2 pr-2">True / Pred</th>
                          <th className="py-2 pr-2">p(Phish)</th>
                          <th className="py-2">Top Feature Deviations</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-zinc-800/60">
                        {filteredErrors.map((errItem, idx) => (
                          <tr key={`${errItem.defangedUrl}-${idx}`}>
                            <td className="py-2 pr-2">
                              <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                                errItem.errorType === "FP"
                                  ? "bg-amber-500/10 text-amber-400"
                                  : errItem.errorType === "FN"
                                  ? "bg-rose-500/10 text-rose-400"
                                  : "bg-zinc-800 text-zinc-300"
                              }`}>
                                {errItem.errorType}
                              </span>
                            </td>
                            <td className="py-2 pr-2 text-zinc-200 max-w-xs truncate" title={errItem.defangedUrl}>
                              {errItem.defangedUrl}
                            </td>
                            <td className="py-2 pr-2 text-zinc-400">{errItem.etld1}</td>
                            <td className="py-2 pr-2">
                              <span className="text-emerald-400">{errItem.actualLabel === 1 ? "PHISH" : "BENIGN"}</span>
                              {" / "}
                              <span className={errItem.actualLabel === errItem.predictedLabel ? "text-zinc-300" : "text-rose-400"}>
                                {errItem.predictedLabel === 1 ? "PHISH" : "BENIGN"}
                              </span>
                            </td>
                            <td className="py-2 pr-2 text-zinc-200">{fmtScore(errItem.probability, 3)}</td>
                            <td className="py-2 text-zinc-400">
                              {errItem.topSignals
                                .slice(0, 3)
                                .map((s) => `${s.feature}=${Number.isInteger(s.value) ? s.value : s.value.toFixed(2)}`)
                                .join(", ")}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}

            {activeTab === "history" && (
              <div className="overflow-x-auto max-h-72 overflow-y-auto">
                <table className="w-full text-left text-[11px] font-mono">
                  <thead className="border-b border-zinc-800 text-zinc-500 uppercase">
                    <tr>
                      <th className="py-2 pr-2">Version</th>
                      <th className="py-2 pr-2">Corpus</th>
                      <th className="py-2 pr-2">Acc</th>
                      <th className="py-2 pr-2">F1</th>
                      <th className="py-2 pr-2">ROC-AUC</th>
                      <th className="py-2 pr-2">PR-AUC</th>
                      <th className="py-2">Timestamp</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/60">
                    {history.map((h) => (
                      <tr key={h.evaluationId}>
                        <td className="py-2 pr-2 text-zinc-200">{h.modelVersion}</td>
                        <td className="py-2 pr-2 text-zinc-400">{h.benchmarkType || "PUBLIC_BENCHMARK"}</td>
                        <td className="py-2 pr-2 text-emerald-400">{fmtPct(h.metrics?.accuracy)}</td>
                        <td className="py-2 pr-2 text-blue-400">{fmtPct(h.metrics?.f1Score)}</td>
                        <td className="py-2 pr-2 text-zinc-300">{fmtScore(h.metrics?.rocAuc, 3)}</td>
                        <td className="py-2 pr-2 text-zinc-300">{fmtScore(h.metrics?.prAuc, 3)}</td>
                        <td className="py-2 text-zinc-500">{new Date(h.evaluatedAt).toLocaleString()}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Parity Details Modal */}
          {showParityModal && consistency && (
            <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
              <div className="w-full max-w-3xl max-h-[85vh] overflow-hidden rounded-xl bg-[#0f0f10] border border-zinc-700 flex flex-col font-mono">
                <div className="flex items-center justify-between px-5 py-3.5 border-b border-zinc-800">
                  <div className="flex items-center gap-2">
                    <GitBranch size={15} className="text-emerald-400" />
                    <h3 className="text-sm font-bold text-zinc-100">
                      Python ↔ TypeScript Feature & RF Probability Parity ({consistencyStatus})
                    </h3>
                  </div>
                  <button
                    type="button"
                    onClick={() => setShowParityModal(false)}
                    className="p-1 rounded hover:bg-zinc-800 text-zinc-400 cursor-pointer"
                  >
                    <X size={16} />
                  </button>
                </div>
                <div className="p-5 overflow-y-auto space-y-4 text-xs">
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                    <div className="p-2.5 rounded bg-[#141416] border border-zinc-800">
                      <div className="text-[10px] text-zinc-500">URLs Matched</div>
                      <div className="text-sm font-bold text-emerald-400">
                        {consistency.matchedUrls ?? 0} / {consistency.testVectorCount}
                      </div>
                    </div>
                    <div className="p-2.5 rounded bg-[#141416] border border-zinc-800">
                      <div className="text-[10px] text-zinc-500">Feature Checks</div>
                      <div className="text-sm font-bold text-blue-400">
                        {consistency.matchedFeatureChecks ?? 0} / {consistency.totalFeatureChecks ?? 0}
                      </div>
                    </div>
                    <div className="p-2.5 rounded bg-[#141416] border border-zinc-800">
                      <div className="text-[10px] text-zinc-500">RF Prob Matches</div>
                      <div className="text-sm font-bold text-cyan-400">
                        {consistency.probabilityMatchedCount ?? 0} / {consistency.testVectorCount}
                      </div>
                    </div>
                    <div className="p-2.5 rounded bg-[#141416] border border-zinc-800">
                      <div className="text-[10px] text-zinc-500">Max |Δ Prob|</div>
                      <div className="text-sm font-bold text-zinc-200">{consistency.maxProbabilityDiff ?? 0}</div>
                    </div>
                  </div>

                  {consistency.discrepancies.length > 0 && (
                    <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 space-y-1">
                      <div className="font-bold text-rose-400">Discrepancies ({consistency.discrepancies.length})</div>
                      {consistency.discrepancies.slice(0, 20).map((d, idx) => (
                        <div key={idx} className="text-[11px] text-rose-300">
                          {d.url} · {d.feature}: {d.reason}
                        </div>
                      ))}
                    </div>
                  )}

                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-[11px]">
                      <thead className="border-b border-zinc-800 text-zinc-500 uppercase">
                        <tr>
                          <th className="py-2 pr-2">Defanged Parity Vector</th>
                          <th className="py-2 pr-2">TS Prob</th>
                          <th className="py-2 pr-2">Py Prob</th>
                          <th className="py-2">Status</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-zinc-800/60">
                        {consistency.sampleResults.map((row, i) => (
                          <tr key={i}>
                            <td className="py-2 pr-2 text-zinc-200 max-w-md truncate" title={row.url}>{row.url}</td>
                            <td className="py-2 pr-2 text-zinc-300">{row.tsProbability ?? "—"}</td>
                            <td className="py-2 pr-2 text-zinc-300">{row.pythonProbability ?? "—"}</td>
                            <td className="py-2">
                              <span className={row.pythonMatched ? "text-emerald-400 font-bold" : "text-rose-400 font-bold"}>
                                {row.pythonMatched ? "MATCH" : "MISMATCH"}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              </div>
            </div>
          )}
        </>
      ) : null}
    </div>
  );
}
