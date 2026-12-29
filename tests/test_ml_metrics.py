import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "ml"))
sys.path.insert(0, str(ROOT / "python"))

from build_dataset import clean_and_resolve_conflicts
from email_analyzer_patch import analyze_eml_bytes_with_url_ml
from features import extract_url_features, extract_url_flags_and_warnings
from metrics_lib import (
    classification_metrics,
    compute_calibration,
    compute_pr_and_ap,
    compute_roc_and_auc,
    defang_url,
    precision_at_prevalence,
)
from models_lib import FEATURE_NAMES, LogisticRegressionBaseline
from psl import PublicSuffixMatcher


class TestMlMetricsAndLeakage(unittest.TestCase):
    def test_perfectly_separated_scores_yield_auc_and_ap_one(self):
        # Regression guard for the old 0.750 PR-AUC bug where missing (recall=0, prec=1)
        # anchor dropped 0.25 of the area under tied top-threshold scores.
        y_true = [1] * 20 + [0] * 20
        y_prob = [1.0] * 5 + [0.9] * 15 + [0.1] * 15 + [0.0] * 5

        roc_auc, roc_curve = compute_roc_and_auc(y_true, y_prob)
        ap, trap_pr_auc, pr_curve = compute_pr_and_ap(y_true, y_prob)

        self.assertEqual(roc_auc, 1.0)
        self.assertEqual(ap, 1.0)
        self.assertEqual(trap_pr_auc, 1.0)
        self.assertEqual(pr_curve[0]["recall"], 0.0)
        self.assertEqual(pr_curve[0]["precision"], 1.0)
        self.assertEqual(roc_curve[0]["fpr"], 0.0)
        self.assertEqual(roc_curve[0]["tpr"], 0.0)

        m = classification_metrics(y_true, y_prob, threshold=0.5)
        self.assertEqual(m["f1Score"], 1.0)
        self.assertEqual(m["mcc"], 1.0)

    def test_calibration_on_perfect_vs_uncertain_probs(self):
        cal_perfect = compute_calibration([1, 0, 1, 0], [1.0, 0.0, 1.0, 0.0])
        self.assertEqual(cal_perfect["brierScore"], 0.0)
        self.assertLess(cal_perfect["ece"], 0.1)

        cal_mid = compute_calibration([1, 0], [0.5, 0.5])
        self.assertAlmostEqual(cal_mid["brierScore"], 0.25, places=4)

    def test_psl_etld_plus_one_handles_multi_suffixes_and_ips(self):
        psl = PublicSuffixMatcher()
        self.assertEqual(psl.extract_etld_plus_one("https://www.bbc.co.uk/news"), "bbc.co.uk")
        self.assertEqual(psl.extract_etld_plus_one("https://portal.tax.gov.in/login"), "tax.gov.in")
        self.assertEqual(psl.extract_etld_plus_one("https://phish-page.pages.dev/login"), "phish-page.pages.dev")
        self.assertEqual(psl.extract_etld_plus_one("http://192.168.1.44:8080/update"), "192.168.1.44")

    def test_clean_and_resolve_conflicts_removes_duplicates_and_cross_class_conflicts(self):
        psl = PublicSuffixMatcher()
        phish = [
            {"url": "HTTPS://Evil.Example.com/login", "source": "Test"},
            {"url": "https://evil.example.com/login", "source": "Test"},  # duplicate after canonicalization
            {"url": "https://conflict-both.org/path", "source": "Test"},
            {"url": "http://sub.shared-domain.net/a", "source": "Test"},
        ]
        benign = [
            (1, "https://conflict-both.org/path", "Benign"),  # exact URL conflict with phish
            (2, "www.shared-domain.net", "Benign"),  # same eTLD+1 domain conflict
            (3, "trusted-org.com", "Benign"),
            (4, "trusted-org.com", "Benign"),  # duplicate benign domain
        ]
        p_clean, b_clean, audit = clean_and_resolve_conflicts(phish, benign, psl)
        self.assertEqual(len(p_clean), 2)
        self.assertEqual([b[1] for b in b_clean], ["trusted-org.com"])
        self.assertEqual(audit["phishDuplicatesRemoved"], 1)
        self.assertEqual(audit["benignDuplicatesRemoved"], 1)
        self.assertEqual(audit["conflictingUrlsRemoved"], 1)
        self.assertGreaterEqual(audit["conflictingLabelsRemovedTotal"], 2)

    def test_zero_domain_overlap_across_train_holdout_seen_v2_and_external(self):
        dataset_path = ROOT / "ml" / "artifacts" / "benchmark_dataset.json"
        external_path = ROOT / "ml" / "artifacts" / "external_test_dataset.json"
        seen_path = ROOT / "ml" / "data" / "seen_v2_benchmark.json"
        self.assertTrue(dataset_path.exists(), "benchmark_dataset.json must exist")
        self.assertTrue(external_path.exists(), "external_test_dataset.json must exist")

        ds = json.loads(dataset_path.read_text(encoding="utf-8"))
        ext = json.loads(external_path.read_text(encoding="utf-8"))
        seen = json.loads(seen_path.read_text(encoding="utf-8")) if seen_path.exists() else {}

        train_urls = {r["url"] for r in ds["train"]}
        test_urls = {r["url"] for r in ds["test"]}
        ext_urls = {r["url"] for r in ext["records"]}
        seen_urls = set(seen.get("seenTestUrls", []))

        self.assertEqual(len(train_urls & test_urls), 0)
        self.assertEqual(len((train_urls | test_urls) & ext_urls), 0)
        self.assertEqual(len((train_urls | test_urls | ext_urls) & seen_urls), 0)

        train_domains = {r["etld1"] for r in ds["train"]}
        test_domains = {r["etld1"] for r in ds["test"]}
        ext_domains = {r["etld1"] for r in ext["records"]}
        seen_domains = set(seen.get("seenTestEtld1Domains", []))

        self.assertEqual(len(train_domains & test_domains), 0)
        self.assertEqual(len((train_domains | test_domains) & ext_domains), 0)
        self.assertEqual(len((train_domains | test_domains | ext_domains) & seen_domains), 0)
        self.assertGreaterEqual(len(ds["train"]) + len(ds["test"]), 1500)

    def test_fold_only_preprocessing_scaler_has_no_test_leakage(self):
        train_x = [[1.0, 2.0], [3.0, 4.0], [5.0, 6.0], [7.0, 8.0]]
        train_y = [0, 0, 1, 1]
        lr = LogisticRegressionBaseline(epochs=20).fit(train_x, train_y)
        self.assertAlmostEqual(lr.means[0], 4.0, places=6)
        self.assertAlmostEqual(lr.means[1], 5.0, places=6)
        # Scoring extreme validation/test rows must not mutate training fold stats
        probs = lr.predict_proba([[10000.0, 10000.0], [-10000.0, -10000.0]])
        self.assertEqual(len(probs), 2)
        self.assertAlmostEqual(lr.means[0], 4.0, places=6)

    def test_precision_at_1pct_prevalence_bayes_formula(self):
        ppv = precision_at_prevalence(recall=0.90, fpr=0.02, prevalence=0.01)
        expected = (0.90 * 0.01) / (0.90 * 0.01 + 0.02 * 0.99)
        self.assertAlmostEqual(ppv, expected, places=6)
        self.assertAlmostEqual(ppv, 0.3125, places=4)

    def test_parity_fixture_urls_edge_cases_and_email_patch(self):
        parity_path = ROOT / "ml" / "fixtures" / "parity_urls.json"
        urls = json.loads(parity_path.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(urls), 120)
        for u in urls:
            feats = extract_url_features(u)
            self.assertEqual(set(feats.keys()), set(FEATURE_NAMES))

        edge_short = extract_url_features("HTTPS://User:Pass@www.BIT.LY:8443/Verify/")
        self.assertEqual(edge_short["is_https"], 1)
        self.assertEqual(edge_short["is_shortened"], 1)
        self.assertEqual(edge_short["domain_length"], len("www.bit.ly"))
        self.assertEqual(edge_short["num_at"], 1)

        ipv6_feats = extract_url_features("https://[2001:db8::1]:8443/account/signin")
        self.assertEqual(ipv6_feats["domain_length"], len("2001:db8::1"))

        flags_info = extract_url_flags_and_warnings("http://www.bit.ly/reset", 0.55, threshold=0.50)
        self.assertIn("URL_SHORTENER", flags_info["url_flags"])
        self.assertIn("LOW_CONFIDENCE_MARGIN", flags_info["url_flags"])
        self.assertGreaterEqual(len(flags_info["warnings"]), 2)

        sample_eml = (
            b"From: Alert <security@example-bank.tk>\r\n"
            b"Reply-To: collector@evil.xyz\r\n"
            b"Subject: Verify Now\r\n"
            b"Authentication-Results: spf=fail dkim=fail dmarc=fail\r\n"
            b"\r\n"
            b"Click https://www.bit.ly/urgent-reset or http://192.168.1.9/paypal/login\r\n"
        )
        res = analyze_eml_bytes_with_url_ml(sample_eml)
        self.assertEqual(res["verdict"], "PHISHING")
        self.assertGreaterEqual(res["risk_score"], 65)
        self.assertIsInstance(res["phishingProbability"], int)
        self.assertIn("URL_SHORTENER", res["url_flags"])
        self.assertGreaterEqual(len(res["warnings"]), 1)

        clean_no_url_eml = (
            b"From: Colleague <alice@company.com>\r\n"
            b"Subject: Lunch?\r\n"
            b"\r\n"
            b"See you at noon.\r\n"
        )
        clean_res = analyze_eml_bytes_with_url_ml(clean_no_url_eml)
        self.assertIsNone(clean_res["phishingProbability"])
        self.assertEqual(clean_res["url_flags"], [])

        # Missing model artifact fallback must not crash
        fallback_res = analyze_eml_bytes_with_url_ml(sample_eml, model_path=ROOT / "ml" / "artifacts" / "does_not_exist.json")
        self.assertIsNone(fallback_res["phishingProbability"])
        self.assertIn("URL_SHORTENER", fallback_res["url_flags"])

        self.assertEqual(defang_url("https://evil.example.com/login?x=1"), "hxxps://evil[.]example[.]com/login?x=1")
        self.assertEqual(defang_url("http://192.168.1.1/admin"), "hxxp://192[.]168[.]1[.]1/admin")


if __name__ == "__main__":
    unittest.main()
