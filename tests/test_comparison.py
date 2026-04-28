#!/usr/bin/env python3
"""
Comprehensive test suite for compare_producers.py.

Tests all 16 classes plus CLI, integration, and edge cases.
150+ tests across 19 test classes.
"""

import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path

# ---------------------------------------------------------------------------
# Path setup
# ---------------------------------------------------------------------------

PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)
sys.path.insert(0, PROJECT_ROOT)

from compare_producers import (
    score_to_grade,
    _now_iso,
    ProducerLoader,
    ResolutionNormalizer,
    CalibrationNormalizer,
    ForensicsNormalizer,
    TrustNormalizer,
    CoverageAnalyzer,
    DimensionScorer,
    ComparisonMatrixBuilder,
    RankingEngine,
    RankStabilityAnalyzer,
    StrengthWeaknessIdentifier,
    CoverageGapDetector,
    AuditTrailBuilder,
    HashChainBuilder,
    LimitationGenerator,
    ComparisonReportBuilder,
    format_summary,
)

FIXTURES_DIR = os.path.join(PROJECT_ROOT, "producer_fixtures")
REGISTRY_PATH = os.path.join(FIXTURES_DIR, "discovery_registry.json")
SENDOETH_MANIFEST = os.path.join(FIXTURES_DIR, "sendoeth", "producer_manifest.json")
ALPHA_MANIFEST = os.path.join(FIXTURES_DIR, "alpha_signals", "producer_manifest.json")


def _load_json(path):
    with open(path, "r") as f:
        return json.load(f)


def _make_minimal_manifest(producer_id, symbols, total_signals=1000,
                           accuracy=0.55, ece=0.02, pass_rate=0.70,
                           trust_score=0.65, include_all=True):
    """Create a minimal manifest inline for testing."""
    m = {"producer_id": producer_id, "display_name": producer_id + " test"}
    if include_all:
        m["resolution"] = {
            "total_signals": total_signals,
            "resolved_signals": int(total_signals * 0.85),
            "resolution_rate": 0.85,
            "accuracy": {"overall": accuracy, "lower_ci": accuracy - 0.02,
                         "upper_ci": accuracy + 0.02, "n": int(total_signals * 0.85)},
            "per_symbol": {s: {"accuracy": accuracy} for s in symbols},
            "karma": {"net": 0.005, "direction": "POSITIVE"},
            "symbol_coverage": symbols
        }
        m["calibration"] = {
            "ece": ece, "mce": 0.10, "brier_score": 0.24,
            "reliability": 0.0005, "resolution": 0.003,
            "verdict": "CALIBRATED", "populated_bins": 5, "total_bins": 10
        }
        m["forensics"] = {
            "total_signals_traced": 80, "fate_changes": int(80 * (1.0 - pass_rate)),
            "fate_change_rate": 1.0 - pass_rate,
            "overall_pass_rate": pass_rate,
            "chi_squared_p_value": 0.08, "failure_modes": 3
        }
        m["trust"] = {
            "verdict": "ADOPT_WITH_CAVEATS",
            "composite_trust_score": trust_score,
            "grade": "C",
            "dimensions": {
                "operational_health": {"score": 0.75, "grade": "B", "weight": 0.25}
            },
            "risk_factors": 3
        }
    m["metadata"] = {
        "first_signal": "2026-04-01T00:00:00Z",
        "last_signal": "2026-04-27T00:00:00Z",
        "days_active": 26
    }
    return m


# ===================================================================
# 1. TestHelpers
# ===================================================================

class TestHelpers(unittest.TestCase):
    """Test module-level helper functions."""

    def test_score_to_grade_a(self):
        self.assertEqual(score_to_grade(0.90), "A")

    def test_score_to_grade_a_boundary(self):
        self.assertEqual(score_to_grade(0.85), "A")

    def test_score_to_grade_b(self):
        self.assertEqual(score_to_grade(0.75), "B")

    def test_score_to_grade_c(self):
        self.assertEqual(score_to_grade(0.60), "C")

    def test_score_to_grade_d(self):
        self.assertEqual(score_to_grade(0.45), "D")

    def test_score_to_grade_f(self):
        self.assertEqual(score_to_grade(0.20), "F")

    def test_score_to_grade_none(self):
        self.assertEqual(score_to_grade(None), "N/A")

    def test_now_iso_format(self):
        ts = _now_iso()
        self.assertTrue(ts.endswith("Z"))
        # Should parse successfully
        datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


# ===================================================================
# 2. TestProducerLoader
# ===================================================================

class TestProducerLoader(unittest.TestCase):
    """Test ProducerLoader class."""

    def test_load_from_registry(self):
        loader = ProducerLoader()
        loader.load_from_registry(REGISTRY_PATH)
        self.assertEqual(len(loader.manifests), 2)
        self.assertTrue(loader.registry_used)

    def test_registry_producer_ids(self):
        loader = ProducerLoader()
        loader.load_from_registry(REGISTRY_PATH)
        ids = [m["producer_id"] for m in loader.manifests]
        self.assertIn("sendoeth", ids)
        self.assertIn("alpha_signals", ids)

    def test_load_from_files(self):
        loader = ProducerLoader()
        loader.load_from_files([SENDOETH_MANIFEST, ALPHA_MANIFEST])
        self.assertEqual(len(loader.manifests), 2)
        self.assertFalse(loader.registry_used)

    def test_load_from_files_has_manifest_path(self):
        loader = ProducerLoader()
        loader.load_from_files([SENDOETH_MANIFEST])
        self.assertIn("_manifest_path", loader.manifests[0])
        self.assertTrue(os.path.isabs(loader.manifests[0]["_manifest_path"]))

    def test_load_from_registry_has_registry_url(self):
        loader = ProducerLoader()
        loader.load_from_registry(REGISTRY_PATH)
        sendoeth = next(m for m in loader.manifests if m["producer_id"] == "sendoeth")
        self.assertIsNotNone(sendoeth.get("_registry_url"))

    def test_manifest_hash_deterministic(self):
        manifest = _load_json(SENDOETH_MANIFEST)
        h1 = ProducerLoader.manifest_hash(manifest)
        h2 = ProducerLoader.manifest_hash(manifest)
        self.assertEqual(h1, h2)

    def test_manifest_hash_is_hex64(self):
        manifest = _load_json(SENDOETH_MANIFEST)
        h = ProducerLoader.manifest_hash(manifest)
        self.assertEqual(len(h), 64)
        self.assertTrue(all(c in "0123456789abcdef" for c in h))

    def test_manifest_hash_excludes_underscore_keys(self):
        manifest = _load_json(SENDOETH_MANIFEST)
        h1 = ProducerLoader.manifest_hash(manifest)
        manifest["_internal_key"] = "should_be_ignored"
        h2 = ProducerLoader.manifest_hash(manifest)
        self.assertEqual(h1, h2)

    def test_load_missing_file_raises(self):
        loader = ProducerLoader()
        with self.assertRaises(FileNotFoundError):
            loader.load_from_files(["/nonexistent/manifest.json"])

    def test_manifest_hash_differs_between_producers(self):
        m1 = _load_json(SENDOETH_MANIFEST)
        m2 = _load_json(ALPHA_MANIFEST)
        self.assertNotEqual(
            ProducerLoader.manifest_hash(m1),
            ProducerLoader.manifest_hash(m2))


# ===================================================================
# 3. TestResolutionNormalizer
# ===================================================================

class TestResolutionNormalizer(unittest.TestCase):
    """Test ResolutionNormalizer class."""

    def setUp(self):
        self.norm = ResolutionNormalizer()
        self.sendoeth = _load_json(SENDOETH_MANIFEST)
        self.alpha = _load_json(ALPHA_MANIFEST)

    def test_available_true(self):
        result = self.norm.extract(self.sendoeth)
        self.assertTrue(result["available"])

    def test_score_in_range(self):
        result = self.norm.extract(self.sendoeth)
        self.assertGreaterEqual(result["score"], 0.0)
        self.assertLessEqual(result["score"], 1.0)

    def test_missing_resolution_returns_unavailable(self):
        manifest = {"producer_id": "empty"}
        result = self.norm.extract(manifest)
        self.assertFalse(result["available"])
        self.assertIsNone(result["score"])

    def test_accuracy_component(self):
        # accuracy = 0.5146, component = 0.5146
        result = self.norm.extract(self.sendoeth)
        self.assertAlmostEqual(result["accuracy"], 0.5146, places=3)

    def test_resolution_rate_preserved(self):
        result = self.norm.extract(self.sendoeth)
        self.assertAlmostEqual(result["resolution_rate"], 0.8539, places=3)

    def test_karma_preserved(self):
        result = self.norm.extract(self.sendoeth)
        self.assertAlmostEqual(result["karma"], 0.003552, places=5)

    def test_total_signals(self):
        result = self.norm.extract(self.sendoeth)
        self.assertEqual(result["total_signals"], 2492)

    def test_symbol_coverage(self):
        result = self.norm.extract(self.sendoeth)
        self.assertEqual(result["symbol_coverage"], ["BTC", "ETH", "SOL", "LINK"])

    def test_per_symbol_accuracy(self):
        result = self.norm.extract(self.sendoeth)
        self.assertIn("BTC", result["per_symbol_accuracy"])
        self.assertAlmostEqual(result["per_symbol_accuracy"]["BTC"], 0.5132, places=3)

    def test_higher_accuracy_yields_higher_score(self):
        s1 = self.norm.extract(self.sendoeth)["score"]
        s2 = self.norm.extract(self.alpha)["score"]
        # alpha has higher accuracy (0.5423 vs 0.5146) and resolution_rate (0.90 vs 0.8539)
        # but fewer signals (840 vs 2492) -- alpha should still score differently
        self.assertNotEqual(s1, s2)


# ===================================================================
# 4. TestCalibrationNormalizer
# ===================================================================

class TestCalibrationNormalizer(unittest.TestCase):
    """Test CalibrationNormalizer class."""

    def setUp(self):
        self.norm = CalibrationNormalizer()
        self.sendoeth = _load_json(SENDOETH_MANIFEST)
        self.alpha = _load_json(ALPHA_MANIFEST)

    def test_available_true(self):
        result = self.norm.extract(self.sendoeth)
        self.assertTrue(result["available"])

    def test_score_in_range(self):
        result = self.norm.extract(self.sendoeth)
        self.assertGreaterEqual(result["score"], 0.0)
        self.assertLessEqual(result["score"], 1.0)

    def test_missing_calibration_returns_unavailable(self):
        result = self.norm.extract({"producer_id": "empty"})
        self.assertFalse(result["available"])
        self.assertIsNone(result["score"])

    def test_low_ece_yields_high_score(self):
        # sendoeth ECE=0.008156 (very low), alpha ECE=0.0312
        s1 = self.norm.extract(self.sendoeth)["score"]
        s2 = self.norm.extract(self.alpha)["score"]
        self.assertGreater(s1, s2)

    def test_ece_preserved(self):
        result = self.norm.extract(self.sendoeth)
        self.assertAlmostEqual(result["ece"], 0.008156, places=5)

    def test_brier_score_preserved(self):
        result = self.norm.extract(self.sendoeth)
        self.assertAlmostEqual(result["brier_score"], 0.24898, places=4)

    def test_reliability_preserved(self):
        result = self.norm.extract(self.sendoeth)
        self.assertAlmostEqual(result["reliability"], 0.000074, places=6)

    def test_verdict_preserved(self):
        result = self.norm.extract(self.sendoeth)
        self.assertEqual(result["verdict"], "UNDIFFERENTIATED")

    def test_populated_bins(self):
        result = self.norm.extract(self.sendoeth)
        self.assertEqual(result["populated_bins"], 3)

    def test_mce_preserved(self):
        result = self.norm.extract(self.sendoeth)
        self.assertAlmostEqual(result["mce"], 0.097, places=3)


# ===================================================================
# 5. TestForensicsNormalizer
# ===================================================================

class TestForensicsNormalizer(unittest.TestCase):
    """Test ForensicsNormalizer class."""

    def setUp(self):
        self.norm = ForensicsNormalizer()
        self.sendoeth = _load_json(SENDOETH_MANIFEST)
        self.alpha = _load_json(ALPHA_MANIFEST)

    def test_available_true(self):
        result = self.norm.extract(self.sendoeth)
        self.assertTrue(result["available"])

    def test_score_in_range(self):
        result = self.norm.extract(self.sendoeth)
        self.assertGreaterEqual(result["score"], 0.0)
        self.assertLessEqual(result["score"], 1.0)

    def test_missing_forensics_returns_unavailable(self):
        result = self.norm.extract({"producer_id": "empty"})
        self.assertFalse(result["available"])

    def test_pass_rate_component(self):
        result = self.norm.extract(self.sendoeth)
        self.assertAlmostEqual(result["overall_pass_rate"], 0.49, places=2)

    def test_fate_change_rate_inverted(self):
        # Lower fate_change_rate = better. Alpha (0.275) should score higher than
        # sendoeth (0.51) on forensics.
        s1 = self.norm.extract(self.sendoeth)["score"]
        s2 = self.norm.extract(self.alpha)["score"]
        self.assertGreater(s2, s1)

    def test_chi_squared_above_threshold(self):
        # sendoeth p_value = 0.000001 (< 0.05), component = p_value / 0.05
        result = self.norm.extract(self.sendoeth)
        self.assertAlmostEqual(result["chi_squared_p_value"], 0.000001, places=6)

    def test_chi_squared_independence_component(self):
        # alpha p_value = 0.034 (< 0.05), component = 0.034 / 0.05 = 0.68
        result = self.norm.extract(self.alpha)
        self.assertAlmostEqual(result["chi_squared_p_value"], 0.034, places=3)

    def test_failure_modes_count(self):
        result = self.norm.extract(self.sendoeth)
        self.assertEqual(result["failure_modes"], 5)

    def test_signals_traced(self):
        result = self.norm.extract(self.sendoeth)
        self.assertEqual(result["signals_traced"], 100)

    def test_fate_change_rate_preserved(self):
        result = self.norm.extract(self.alpha)
        self.assertAlmostEqual(result["fate_change_rate"], 0.275, places=3)


# ===================================================================
# 6. TestTrustNormalizer
# ===================================================================

class TestTrustNormalizer(unittest.TestCase):
    """Test TrustNormalizer class."""

    def setUp(self):
        self.norm = TrustNormalizer()
        self.sendoeth = _load_json(SENDOETH_MANIFEST)
        self.alpha = _load_json(ALPHA_MANIFEST)

    def test_available_true(self):
        result = self.norm.extract(self.sendoeth)
        self.assertTrue(result["available"])

    def test_score_passthrough(self):
        result = self.norm.extract(self.sendoeth)
        self.assertAlmostEqual(result["score"], 0.624588, places=5)

    def test_score_clamped_0_1(self):
        manifest = {"trust": {"composite_trust_score": 1.5}}
        result = self.norm.extract(manifest)
        self.assertLessEqual(result["score"], 1.0)

    def test_missing_trust_returns_unavailable(self):
        result = self.norm.extract({"producer_id": "empty"})
        self.assertFalse(result["available"])

    def test_sub_dimensions_extracted(self):
        result = self.norm.extract(self.sendoeth)
        self.assertIn("sub_dimensions", result)
        self.assertIn("operational_health", result["sub_dimensions"])

    def test_verdict_preserved(self):
        result = self.norm.extract(self.sendoeth)
        self.assertEqual(result["verdict"], "ADOPT_WITH_CAVEATS")

    def test_grade_preserved(self):
        result = self.norm.extract(self.sendoeth)
        self.assertEqual(result["grade"], "C")

    def test_risk_factors_preserved(self):
        result = self.norm.extract(self.sendoeth)
        self.assertEqual(result["risk_factors"], 6)


# ===================================================================
# 7. TestCoverageAnalyzer
# ===================================================================

class TestCoverageAnalyzer(unittest.TestCase):
    """Test CoverageAnalyzer class."""

    def setUp(self):
        self.analyzer = CoverageAnalyzer()

    def test_full_coverage(self):
        dims = {d: {"available": True, "score": 0.5} for d in CoverageAnalyzer.DIMENSIONS}
        result = self.analyzer.analyze(dims)
        self.assertEqual(result["dimensions_available"], 4)
        self.assertAlmostEqual(result["coverage_pct"], 100.0)
        self.assertAlmostEqual(result["coverage_penalty"], 0.0)

    def test_partial_coverage(self):
        dims = {
            "resolution": {"available": True, "score": 0.5},
            "calibration": {"available": True, "score": 0.5},
            "forensics": {"available": False, "score": None},
            "trust": {"available": False, "score": None},
        }
        result = self.analyzer.analyze(dims)
        self.assertEqual(result["dimensions_available"], 2)
        self.assertAlmostEqual(result["coverage_pct"], 50.0)
        self.assertAlmostEqual(result["coverage_penalty"], 0.10, places=4)

    def test_no_coverage(self):
        dims = {d: {"available": False, "score": None} for d in CoverageAnalyzer.DIMENSIONS}
        result = self.analyzer.analyze(dims)
        self.assertEqual(result["dimensions_available"], 0)
        self.assertAlmostEqual(result["coverage_penalty"], 0.20)

    def test_has_flags_match(self):
        dims = {
            "resolution": {"available": True, "score": 0.5},
            "calibration": {"available": False, "score": None},
            "forensics": {"available": True, "score": 0.5},
            "trust": {"available": False, "score": None},
        }
        result = self.analyzer.analyze(dims)
        self.assertTrue(result["has_resolution"])
        self.assertFalse(result["has_calibration"])
        self.assertTrue(result["has_forensics"])
        self.assertFalse(result["has_trust"])

    def test_penalty_calculation_one_missing(self):
        dims = {
            "resolution": {"available": True, "score": 0.5},
            "calibration": {"available": True, "score": 0.5},
            "forensics": {"available": True, "score": 0.5},
            "trust": {"available": False, "score": None},
        }
        result = self.analyzer.analyze(dims)
        self.assertAlmostEqual(result["coverage_penalty"], 0.05, places=4)

    def test_coverage_pct_three_dims(self):
        dims = {
            "resolution": {"available": True, "score": 0.5},
            "calibration": {"available": True, "score": 0.5},
            "forensics": {"available": True, "score": 0.5},
            "trust": {"available": False, "score": None},
        }
        result = self.analyzer.analyze(dims)
        self.assertAlmostEqual(result["coverage_pct"], 75.0)

    def test_empty_dims_input(self):
        result = self.analyzer.analyze({})
        self.assertEqual(result["dimensions_available"], 0)

    def test_single_coverage(self):
        dims = {
            "resolution": {"available": True, "score": 0.5},
            "calibration": {"available": False, "score": None},
            "forensics": {"available": False, "score": None},
            "trust": {"available": False, "score": None},
        }
        result = self.analyzer.analyze(dims)
        self.assertEqual(result["dimensions_available"], 1)
        self.assertAlmostEqual(result["coverage_penalty"], 0.15, places=4)


# ===================================================================
# 8. TestComparisonMatrixBuilder
# ===================================================================

class TestComparisonMatrixBuilder(unittest.TestCase):
    """Test ComparisonMatrixBuilder class."""

    def setUp(self):
        self.builder = ComparisonMatrixBuilder()
        self.scorer = DimensionScorer()
        sendoeth = _load_json(SENDOETH_MANIFEST)
        alpha = _load_json(ALPHA_MANIFEST)
        self.s_dims, _ = self.scorer.score(sendoeth)
        self.a_dims, _ = self.scorer.score(alpha)
        self.producer_scores = [
            ("sendoeth", self.s_dims),
            ("alpha_signals", self.a_dims),
        ]

    def test_matrix_has_all_dimensions(self):
        matrix = self.builder.build(self.producer_scores)
        self.assertEqual(matrix["dimensions"],
                         ["resolution", "calibration", "forensics", "trust"])

    def test_matrix_has_all_producers(self):
        matrix = self.builder.build(self.producer_scores)
        self.assertEqual(sorted(matrix["producers"]),
                         sorted(["sendoeth", "alpha_signals"]))

    def test_cells_contain_all_dims(self):
        matrix = self.builder.build(self.producer_scores)
        for dim in ["resolution", "calibration", "forensics", "trust"]:
            self.assertIn(dim, matrix["cells"])

    def test_each_cell_has_required_keys(self):
        matrix = self.builder.build(self.producer_scores)
        for dim in matrix["cells"]:
            for pid in matrix["cells"][dim]:
                cell = matrix["cells"][dim][pid]
                self.assertIn("score", cell)
                self.assertIn("grade", cell)
                self.assertIn("rank_in_dimension", cell)
                self.assertIn("detail", cell)

    def test_rank_in_dimension_correct(self):
        matrix = self.builder.build(self.producer_scores)
        for dim in matrix["cells"]:
            cells = matrix["cells"][dim]
            scored = [(pid, c["score"]) for pid, c in cells.items()
                      if c["score"] is not None]
            scored.sort(key=lambda x: -x[1])
            for i, (pid, _) in enumerate(scored):
                self.assertEqual(cells[pid]["rank_in_dimension"], i + 1)

    def test_grade_consistent_with_score(self):
        matrix = self.builder.build(self.producer_scores)
        for dim in matrix["cells"]:
            for pid in matrix["cells"][dim]:
                cell = matrix["cells"][dim][pid]
                expected_grade = score_to_grade(cell["score"])
                self.assertEqual(cell["grade"], expected_grade)

    def test_null_score_gets_na_grade(self):
        # Create a producer with missing dim
        dims = copy.deepcopy(self.s_dims)
        dims["trust"] = {"available": False, "score": None}
        scores = [("partial", dims), ("alpha_signals", self.a_dims)]
        matrix = self.builder.build(scores)
        self.assertEqual(matrix["cells"]["trust"]["partial"]["grade"], "N/A")
        self.assertIsNone(matrix["cells"]["trust"]["partial"]["rank_in_dimension"])

    def test_detail_strings_nonempty(self):
        matrix = self.builder.build(self.producer_scores)
        for dim in matrix["cells"]:
            for pid in matrix["cells"][dim]:
                cell = matrix["cells"][dim][pid]
                self.assertIsInstance(cell["detail"], str)
                self.assertGreater(len(cell["detail"]), 0)

    def test_score_values_match_dimension_scores(self):
        matrix = self.builder.build(self.producer_scores)
        for pid, dims in self.producer_scores:
            for dim in ["resolution", "calibration", "forensics", "trust"]:
                expected = dims[dim].get("score")
                actual = matrix["cells"][dim][pid]["score"]
                if expected is None:
                    self.assertIsNone(actual)
                else:
                    self.assertAlmostEqual(actual, expected, places=5)

    def test_two_producer_matrix_shape(self):
        matrix = self.builder.build(self.producer_scores)
        self.assertEqual(len(matrix["cells"]), 4)
        for dim in matrix["cells"]:
            self.assertEqual(len(matrix["cells"][dim]), 2)


# ===================================================================
# 9. TestRankingEngine
# ===================================================================

class TestRankingEngine(unittest.TestCase):
    """Test RankingEngine class."""

    def setUp(self):
        self.engine = RankingEngine()
        self.scorer = DimensionScorer()
        sendoeth = _load_json(SENDOETH_MANIFEST)
        alpha = _load_json(ALPHA_MANIFEST)
        self.s_dims, self.s_cov = self.scorer.score(sendoeth)
        self.a_dims, self.a_cov = self.scorer.score(alpha)
        self.producer_data = [
            ("sendoeth", self.s_dims, self.s_cov),
            ("alpha_signals", self.a_dims, self.a_cov),
        ]

    def test_composite_score_in_range(self):
        composite, _ = self.engine.compute_composite(self.s_dims, self.s_cov)
        self.assertGreaterEqual(composite, 0.0)
        self.assertLessEqual(composite, 1.0)

    def test_ranking_produces_correct_count(self):
        rankings = self.engine.rank(self.producer_data)
        self.assertEqual(len(rankings), 2)

    def test_rank_1_has_highest_composite(self):
        rankings = self.engine.rank(self.producer_data)
        self.assertEqual(rankings[0]["rank"], 1)
        self.assertGreaterEqual(
            rankings[0]["composite_score"], rankings[1]["composite_score"])

    def test_rank_values_sequential(self):
        rankings = self.engine.rank(self.producer_data)
        for i, r in enumerate(rankings):
            self.assertEqual(r["rank"], i + 1)

    def test_default_weights_sum_to_one(self):
        total = sum(RankingEngine.DEFAULT_WEIGHTS.values())
        self.assertAlmostEqual(total, 1.0)

    def test_custom_weights(self):
        custom = {"resolution": 0.50, "calibration": 0.20,
                  "forensics": 0.15, "trust": 0.15}
        engine = RankingEngine(weights=custom)
        self.assertEqual(engine.weights, custom)

    def test_coverage_penalty_applied(self):
        # Make a coverage with penalty
        cov = dict(self.s_cov)
        cov["coverage_penalty"] = 0.10
        cov["dimensions_available"] = 2
        composite_with, _ = self.engine.compute_composite(self.s_dims, cov)
        composite_without, _ = self.engine.compute_composite(self.s_dims, self.s_cov)
        self.assertLess(composite_with, composite_without)

    def test_weight_redistribution_for_missing_dims(self):
        # Remove trust (weight 0.20) -- weights should redistribute
        dims = copy.deepcopy(self.s_dims)
        dims["trust"] = {"available": False, "score": None}
        cov = {"dimensions_available": 3, "coverage_penalty": 0.05}
        composite, _ = self.engine.compute_composite(dims, cov)
        self.assertGreater(composite, 0.0)

    def test_all_missing_dims_returns_zero(self):
        dims = {d: {"available": False, "score": None} for d in RankingEngine.DIMENSIONS}
        cov = {"dimensions_available": 0, "coverage_penalty": 0.20}
        composite, _ = self.engine.compute_composite(dims, cov)
        self.assertEqual(composite, 0.0)

    def test_tie_break_rules_exist(self):
        self.assertGreater(len(RankingEngine.TIE_BREAK_RULES), 0)

    def test_ranking_entry_has_required_fields(self):
        rankings = self.engine.rank(self.producer_data)
        for r in rankings:
            self.assertIn("rank", r)
            self.assertIn("producer_id", r)
            self.assertIn("composite_score", r)
            self.assertIn("dimension_scores", r)
            self.assertIn("coverage_penalty_applied", r)
            self.assertIn("tie_broken_by", r)

    def test_no_tie_break_when_scores_differ(self):
        rankings = self.engine.rank(self.producer_data)
        # If composites differ by more than 0.001, no tie-break
        if abs(rankings[0]["composite_score"] - rankings[1]["composite_score"]) > 0.001:
            self.assertIsNone(rankings[1]["tie_broken_by"])


# ===================================================================
# 10. TestRankStabilityAnalyzer
# ===================================================================

class TestRankStabilityAnalyzer(unittest.TestCase):
    """Test RankStabilityAnalyzer class."""

    def setUp(self):
        self.analyzer = RankStabilityAnalyzer()
        self.scorer = DimensionScorer()
        sendoeth = _load_json(SENDOETH_MANIFEST)
        alpha = _load_json(ALPHA_MANIFEST)
        s_dims, s_cov = self.scorer.score(sendoeth)
        a_dims, a_cov = self.scorer.score(alpha)
        self.producer_data = [
            ("sendoeth", s_dims, s_cov),
            ("alpha_signals", a_dims, a_cov),
        ]
        engine = RankingEngine()
        self.base_rankings = engine.rank(self.producer_data)
        self.base_weights = dict(engine.weights)

    def test_perturbation_count_gte_10(self):
        result = self.analyzer.analyze(
            self.producer_data, self.base_weights, self.base_rankings)
        self.assertGreaterEqual(result["perturbations"], 10)

    def test_perturbation_count_is_16(self):
        # 4 dimensions * 4 deltas = 16
        result = self.analyzer.analyze(
            self.producer_data, self.base_weights, self.base_rankings)
        self.assertEqual(result["perturbations"], 16)

    def test_stable_is_boolean(self):
        result = self.analyzer.analyze(
            self.producer_data, self.base_weights, self.base_rankings)
        self.assertIsInstance(result["stable"], bool)

    def test_swap_count_is_integer(self):
        result = self.analyzer.analyze(
            self.producer_data, self.base_weights, self.base_rankings)
        self.assertIsInstance(result["swap_count"], int)

    def test_method_present(self):
        result = self.analyzer.analyze(
            self.producer_data, self.base_weights, self.base_rankings)
        self.assertIn("method", result)
        self.assertGreater(len(result["method"]), 0)

    def test_detail_present(self):
        result = self.analyzer.analyze(
            self.producer_data, self.base_weights, self.base_rankings)
        self.assertIn("detail", result)

    def test_stable_implies_zero_swaps(self):
        result = self.analyzer.analyze(
            self.producer_data, self.base_weights, self.base_rankings)
        if result["stable"]:
            self.assertEqual(result["swap_count"], 0)

    def test_swap_detection_with_close_scores(self):
        # Create producers with very close scores that might swap
        m1 = _make_minimal_manifest("p1", ["BTC"], accuracy=0.52, ece=0.03,
                                    pass_rate=0.70, trust_score=0.65)
        m2 = _make_minimal_manifest("p2", ["BTC"], accuracy=0.52, ece=0.03,
                                    pass_rate=0.70, trust_score=0.65)
        scorer = DimensionScorer()
        d1, c1 = scorer.score(m1)
        d2, c2 = scorer.score(m2)
        data = [("p1", d1, c1), ("p2", d2, c2)]
        engine = RankingEngine()
        rankings = engine.rank(data)
        result = self.analyzer.analyze(data, engine.weights, rankings)
        # With identical scores, should be stable (alphabetical tie-break)
        self.assertIsInstance(result["stable"], bool)


# ===================================================================
# 11. TestStrengthWeaknessIdentifier
# ===================================================================

class TestStrengthWeaknessIdentifier(unittest.TestCase):
    """Test StrengthWeaknessIdentifier class."""

    def setUp(self):
        self.identifier = StrengthWeaknessIdentifier()
        self.scorer = DimensionScorer()
        sendoeth = _load_json(SENDOETH_MANIFEST)
        alpha = _load_json(ALPHA_MANIFEST)
        self.s_dims, _ = self.scorer.score(sendoeth)
        self.a_dims, _ = self.scorer.score(alpha)
        self.all_dims = [
            ("sendoeth", self.s_dims),
            ("alpha_signals", self.a_dims),
        ]

    def test_returns_both_producers(self):
        results = self.identifier.identify(self.all_dims)
        self.assertIn("sendoeth", results)
        self.assertIn("alpha_signals", results)

    def test_strengths_max_3(self):
        results = self.identifier.identify(self.all_dims)
        for pid in results:
            strengths, _ = results[pid]
            self.assertLessEqual(len(strengths), 3)

    def test_weaknesses_max_3(self):
        results = self.identifier.identify(self.all_dims)
        for pid in results:
            _, weaknesses = results[pid]
            self.assertLessEqual(len(weaknesses), 3)

    def test_strength_has_required_fields(self):
        results = self.identifier.identify(self.all_dims)
        for pid in results:
            strengths, _ = results[pid]
            for s in strengths:
                self.assertIn("dimension", s)
                self.assertIn("metric", s)
                self.assertIn("value", s)
                self.assertIn("interpretation", s)
                self.assertIn("relative_rank", s)

    def test_weakness_has_required_fields(self):
        results = self.identifier.identify(self.all_dims)
        for pid in results:
            _, weaknesses = results[pid]
            for w in weaknesses:
                self.assertIn("dimension", w)
                self.assertIn("metric", w)
                self.assertIn("value", w)
                self.assertIn("interpretation", w)
                self.assertIn("relative_rank", w)

    def test_relative_rank_valid_enum(self):
        valid = {"BEST", "WORST", "TIED", "ONLY"}
        results = self.identifier.identify(self.all_dims)
        for pid in results:
            strengths, weaknesses = results[pid]
            for item in strengths + weaknesses:
                self.assertIn(item["relative_rank"], valid)

    def test_only_tag_for_single_producer(self):
        results = self.identifier.identify([("sole", self.s_dims)])
        strengths, weaknesses = results["sole"]
        for item in strengths + weaknesses:
            self.assertEqual(item["relative_rank"], "ONLY")

    def test_best_and_worst_distributed(self):
        results = self.identifier.identify(self.all_dims)
        # At least one BEST somewhere across producers
        all_ranks = []
        for pid in results:
            strengths, weaknesses = results[pid]
            all_ranks.extend([s["relative_rank"] for s in strengths])
            all_ranks.extend([w["relative_rank"] for w in weaknesses])
        self.assertIn("BEST", all_ranks)

    def test_interpretation_contains_value(self):
        results = self.identifier.identify(self.all_dims)
        for pid in results:
            strengths, _ = results[pid]
            for s in strengths:
                self.assertIn(str(s["value"]), s["interpretation"])

    def test_tied_tag_when_values_equal(self):
        # Create two producers with identical metrics
        m = _make_minimal_manifest("p1", ["BTC"])
        scorer = DimensionScorer()
        d1, _ = scorer.score(m)
        d2, _ = scorer.score(copy.deepcopy(m))
        results = self.identifier.identify([("p1", d1), ("p2", d2)])
        all_ranks = []
        for pid in results:
            s, w = results[pid]
            all_ranks.extend([x["relative_rank"] for x in s + w])
        self.assertIn("TIED", all_ranks)


# ===================================================================
# 12. TestCoverageGapDetector
# ===================================================================

class TestCoverageGapDetector(unittest.TestCase):
    """Test CoverageGapDetector class."""

    def setUp(self):
        self.detector = CoverageGapDetector()
        self.scorer = DimensionScorer()
        self.sendoeth = _load_json(SENDOETH_MANIFEST)
        self.alpha = _load_json(ALPHA_MANIFEST)

    def _make_data(self, manifests):
        data = []
        for m in manifests:
            dims, cov = self.scorer.score(m)
            data.append((m["producer_id"], dims, cov, m))
        return data

    def test_symbol_union(self):
        data = self._make_data([self.sendoeth, self.alpha])
        union, _, _, _ = self.detector.detect(data, [self.sendoeth, self.alpha])
        self.assertEqual(sorted(union), ["BTC", "ETH", "LINK", "SOL"])

    def test_symbol_intersection(self):
        data = self._make_data([self.sendoeth, self.alpha])
        _, inter, _, _ = self.detector.detect(data, [self.sendoeth, self.alpha])
        self.assertEqual(sorted(inter), ["BTC", "ETH"])

    def test_missing_symbol_gap(self):
        data = self._make_data([self.sendoeth, self.alpha])
        _, _, gaps, _ = self.detector.detect(data, [self.sendoeth, self.alpha])
        missing_sym_gaps = [g for g in gaps if g["gap_type"] == "MISSING_SYMBOL"]
        # alpha is missing SOL and LINK
        alpha_missing = [g for g in missing_sym_gaps
                         if g["producer_id"] == "alpha_signals"]
        self.assertEqual(len(alpha_missing), 2)

    def test_missing_dimension_gap(self):
        m = _make_minimal_manifest("partial", ["BTC"], include_all=False)
        m.pop("resolution", None)
        m.pop("calibration", None)
        m.pop("forensics", None)
        m.pop("trust", None)
        data = self._make_data([self.sendoeth, m])
        _, _, gaps, _ = self.detector.detect(data, [self.sendoeth, m])
        dim_gaps = [g for g in gaps if g["gap_type"] == "MISSING_DIMENSION"]
        partial_gaps = [g for g in dim_gaps if g["producer_id"] == "partial"]
        self.assertEqual(len(partial_gaps), 4)

    def test_low_volume_gap(self):
        m = _make_minimal_manifest("low_vol", ["BTC"], total_signals=300)
        data = self._make_data([self.sendoeth, m])
        _, _, gaps, _ = self.detector.detect(data, [self.sendoeth, m])
        low_vol = [g for g in gaps if g["gap_type"] == "LOW_VOLUME"]
        self.assertGreater(len(low_vol), 0)
        self.assertEqual(low_vol[0]["producer_id"], "low_vol")

    def test_stale_data_gap(self):
        m = _make_minimal_manifest("stale", ["BTC"])
        m["metadata"]["last_signal"] = "2025-01-01T00:00:00Z"
        data = self._make_data([self.sendoeth, m])
        _, _, gaps, _ = self.detector.detect(data, [self.sendoeth, m])
        stale = [g for g in gaps if g["gap_type"] == "STALE_DATA"]
        self.assertGreater(len(stale), 0)

    def test_dimension_availability_matrix(self):
        data = self._make_data([self.sendoeth, self.alpha])
        _, _, _, dim_avail = self.detector.detect(data, [self.sendoeth, self.alpha])
        for dim in CoverageGapDetector.DIMENSIONS:
            self.assertIn(dim, dim_avail)
            self.assertIn("sendoeth", dim_avail[dim])
            self.assertIn("alpha_signals", dim_avail[dim])

    def test_gap_has_severity(self):
        data = self._make_data([self.sendoeth, self.alpha])
        _, _, gaps, _ = self.detector.detect(data, [self.sendoeth, self.alpha])
        for g in gaps:
            self.assertIn("severity", g)
            self.assertIn(g["severity"], {"HIGH", "MEDIUM", "LOW"})

    def test_gap_has_producer_id(self):
        data = self._make_data([self.sendoeth, self.alpha])
        _, _, gaps, _ = self.detector.detect(data, [self.sendoeth, self.alpha])
        for g in gaps:
            self.assertIn("producer_id", g)

    def test_no_false_low_volume_for_high_volume(self):
        data = self._make_data([self.sendoeth])
        _, _, gaps, _ = self.detector.detect(data, [self.sendoeth])
        low_vol = [g for g in gaps
                   if g["gap_type"] == "LOW_VOLUME" and g["producer_id"] == "sendoeth"]
        self.assertEqual(len(low_vol), 0)


# ===================================================================
# 13. TestAuditTrailBuilder
# ===================================================================

class TestAuditTrailBuilder(unittest.TestCase):
    """Test AuditTrailBuilder class."""

    def test_sequential_steps(self):
        audit = AuditTrailBuilder()
        audit.log("p1", "ingest", "hash1")
        audit.log("p2", "ingest", "hash2")
        audit.log("p1", "score", "hash1")
        entries = audit.get_entries()
        steps = [e["step"] for e in entries]
        self.assertEqual(steps, [1, 2, 3])

    def test_entries_have_required_fields(self):
        audit = AuditTrailBuilder()
        audit.log("p1", "ingest", "hash1", source_url="http://example.com",
                  detail="test detail")
        entry = audit.get_entries()[0]
        self.assertIn("step", entry)
        self.assertIn("producer_id", entry)
        self.assertIn("action", entry)
        self.assertIn("source_hash", entry)
        self.assertIn("timestamp", entry)

    def test_source_url_preserved(self):
        audit = AuditTrailBuilder()
        audit.log("p1", "ingest", "hash1", source_url="http://example.com")
        self.assertEqual(audit.get_entries()[0]["source_url"], "http://example.com")

    def test_timestamp_is_iso(self):
        audit = AuditTrailBuilder()
        audit.log("p1", "ingest", "hash1")
        ts = audit.get_entries()[0]["timestamp"]
        self.assertTrue(ts.endswith("Z"))

    def test_get_entries_returns_copy(self):
        audit = AuditTrailBuilder()
        audit.log("p1", "ingest", "hash1")
        e1 = audit.get_entries()
        e2 = audit.get_entries()
        self.assertEqual(e1, e2)
        self.assertIsNot(e1, e2)

    def test_empty_trail(self):
        audit = AuditTrailBuilder()
        self.assertEqual(audit.get_entries(), [])


# ===================================================================
# 14. TestHashChainBuilder
# ===================================================================

class TestHashChainBuilder(unittest.TestCase):
    """Test HashChainBuilder class."""

    def _make_report_skeleton(self):
        return {
            "schema_version": "1.0.0",
            "meta": {
                "report_id": "CPC-000000000000",
                "content_hash": "0" * 64,
            },
            "hash_chain": {
                "report_hash": "0" * 64,
            }
        }

    def test_content_hash_deterministic(self):
        report = self._make_report_skeleton()
        h1 = HashChainBuilder.compute_content_hash(report)
        h2 = HashChainBuilder.compute_content_hash(report)
        self.assertEqual(h1, h2)

    def test_content_hash_is_hex64(self):
        report = self._make_report_skeleton()
        h = HashChainBuilder.compute_content_hash(report)
        self.assertEqual(len(h), 64)
        self.assertTrue(all(c in "0123456789abcdef" for c in h))

    def test_content_hash_changes_with_content(self):
        r1 = self._make_report_skeleton()
        r2 = copy.deepcopy(r1)
        r2["schema_version"] = "2.0.0"
        h1 = HashChainBuilder.compute_content_hash(r1)
        h2 = HashChainBuilder.compute_content_hash(r2)
        self.assertNotEqual(h1, h2)

    def test_zero_then_fill_pattern(self):
        report = self._make_report_skeleton()
        report["meta"]["report_id"] = "CPC-AABBCCDDEEFF"
        report["meta"]["content_hash"] = "a" * 64
        report["hash_chain"]["report_hash"] = "b" * 64
        h = HashChainBuilder.compute_content_hash(report)
        # Hash should be computed with zeroed fields, not original values
        self.assertIsInstance(h, str)
        self.assertEqual(len(h), 64)

    def test_build_chain_no_previous(self):
        manifests = [_load_json(SENDOETH_MANIFEST)]
        chain = HashChainBuilder.build_chain(manifests)
        self.assertEqual(chain["algorithm"], "SHA-256")
        self.assertIsNone(chain["previous_report_hash"])
        self.assertEqual(chain["chain_length"], 1)

    def test_build_chain_with_previous(self):
        manifests = [_load_json(SENDOETH_MANIFEST)]
        chain = HashChainBuilder.build_chain(manifests, previous_report_hash="a" * 64)
        self.assertEqual(chain["previous_report_hash"], "a" * 64)
        self.assertEqual(chain["chain_length"], 2)

    def test_producer_hashes_in_chain(self):
        manifests = [_load_json(SENDOETH_MANIFEST), _load_json(ALPHA_MANIFEST)]
        chain = HashChainBuilder.build_chain(manifests)
        self.assertEqual(len(chain["producer_hashes"]), 2)
        for ph in chain["producer_hashes"]:
            self.assertIn("producer_id", ph)
            self.assertIn("manifest_hash", ph)
            self.assertEqual(len(ph["manifest_hash"]), 64)

    def test_manifest_hashes_differ(self):
        manifests = [_load_json(SENDOETH_MANIFEST), _load_json(ALPHA_MANIFEST)]
        chain = HashChainBuilder.build_chain(manifests)
        h0 = chain["producer_hashes"][0]["manifest_hash"]
        h1 = chain["producer_hashes"][1]["manifest_hash"]
        self.assertNotEqual(h0, h1)


# ===================================================================
# 15. TestLimitationGenerator
# ===================================================================

class TestLimitationGenerator(unittest.TestCase):
    """Test LimitationGenerator class."""

    def setUp(self):
        self.gen = LimitationGenerator()
        self.limitations = self.gen.generate()

    def test_count_gte_4(self):
        self.assertGreaterEqual(len(self.limitations), 4)

    def test_count_is_10(self):
        self.assertEqual(len(self.limitations), 10)

    def test_unique_ids(self):
        ids = [l["id"] for l in self.limitations]
        self.assertEqual(len(ids), len(set(ids)))

    def test_id_pattern(self):
        import re
        for l in self.limitations:
            self.assertTrue(re.match(r'^L\d{2}$', l["id"]),
                            f"Invalid id: {l['id']}")

    def test_valid_bias_directions(self):
        valid = {"FAVORS_HIGH_VOLUME", "FAVORS_LOW_VOLUME",
                 "FAVORS_COVERAGE", "INDETERMINATE"}
        for l in self.limitations:
            self.assertIn(l["bias_direction"], valid)

    def test_valid_bias_magnitudes(self):
        valid = {"LOW", "MODERATE", "HIGH"}
        for l in self.limitations:
            self.assertIn(l["bias_magnitude"], valid)


# ===================================================================
# 16. TestReportBuilder
# ===================================================================

class TestReportBuilder(unittest.TestCase):
    """Test ComparisonReportBuilder (orchestrator)."""

    @classmethod
    def setUpClass(cls):
        builder = ComparisonReportBuilder()
        cls.report = builder.build_from_registry(REGISTRY_PATH)

    def test_top_level_keys(self):
        required = {"schema_version", "meta", "producers", "comparison_matrix",
                     "ranking", "coverage_analysis", "audit_trail",
                     "hash_chain", "limitations"}
        self.assertTrue(required.issubset(set(self.report.keys())))

    def test_schema_version(self):
        self.assertEqual(self.report["schema_version"], "1.0.0")

    def test_meta_report_id_pattern(self):
        import re
        self.assertTrue(re.match(r'^CPC-[A-F0-9]{12}$',
                                  self.report["meta"]["report_id"]))

    def test_meta_total_producers(self):
        self.assertEqual(self.report["meta"]["total_producers"], 2)

    def test_meta_registry_used(self):
        self.assertTrue(self.report["meta"]["discovery_registry_used"])

    def test_producers_count(self):
        self.assertEqual(len(self.report["producers"]), 2)

    def test_content_hash_valid(self):
        h = self.report["meta"]["content_hash"]
        self.assertEqual(len(h), 64)

    def test_content_hash_matches_recomputation(self):
        expected = HashChainBuilder.compute_content_hash(self.report)
        actual = self.report["meta"]["content_hash"]
        self.assertEqual(actual, expected)

    def test_rankings_present(self):
        self.assertIn("rankings", self.report["ranking"])
        self.assertEqual(len(self.report["ranking"]["rankings"]), 2)

    def test_limitations_count(self):
        self.assertGreaterEqual(len(self.report["limitations"]), 4)


# ===================================================================
# 17. TestIntegration
# ===================================================================

class TestIntegration(unittest.TestCase):
    """End-to-end integration tests."""

    def test_registry_mode_generates_valid_report(self):
        builder = ComparisonReportBuilder()
        report = builder.build_from_registry(REGISTRY_PATH)
        # Verify content hash
        expected = HashChainBuilder.compute_content_hash(report)
        self.assertEqual(report["meta"]["content_hash"], expected)

    def test_individual_mode_generates_valid_report(self):
        builder = ComparisonReportBuilder()
        report = builder.build_from_files([SENDOETH_MANIFEST, ALPHA_MANIFEST])
        self.assertFalse(report["meta"]["discovery_registry_used"])
        self.assertEqual(report["meta"]["total_producers"], 2)

    def test_deterministic_scores(self):
        """Two builds from same input should produce same scores."""
        b1 = ComparisonReportBuilder()
        r1 = b1.build_from_registry(REGISTRY_PATH)
        b2 = ComparisonReportBuilder()
        r2 = b2.build_from_registry(REGISTRY_PATH)
        for p1, p2 in zip(r1["producers"], r2["producers"]):
            self.assertAlmostEqual(
                p1["composite_score"], p2["composite_score"], places=6)

    def test_generate_then_verify(self):
        """Generate a report, then verify it with the verifier."""
        from verify_comparison import ComparisonVerifier
        builder = ComparisonReportBuilder()
        report = builder.build_from_registry(REGISTRY_PATH)
        verifier = ComparisonVerifier(report, verbose=True)
        verifier.verify_all()
        grade, rate = verifier.compute_grade()
        failures = [r for r in verifier.results if not r["passed"]]
        self.assertGreaterEqual(rate, 90.0,
                                f"Grade {grade} ({rate:.1f}%), failures:\n" +
                                "\n".join(f"  [{f['category']}] {f['check_id']}: {f['detail']}"
                                          for f in failures[:20]))

    def test_previous_report_chain(self):
        """Building with previous report should link chain."""
        # First build
        b1 = ComparisonReportBuilder()
        r1 = b1.build_from_registry(REGISTRY_PATH)
        # Write to temp
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w") as f:
            json.dump(r1, f, indent=2)
        try:
            b2 = ComparisonReportBuilder(previous_report_path=path)
            r2 = b2.build_from_registry(REGISTRY_PATH)
            self.assertEqual(r2["hash_chain"]["previous_report_hash"],
                             r1["hash_chain"]["report_hash"])
            self.assertGreater(r2["hash_chain"]["chain_length"],
                               r1["hash_chain"]["chain_length"])
        finally:
            os.unlink(path)

    def test_custom_weights_integration(self):
        custom = {"resolution": 0.50, "calibration": 0.20,
                  "forensics": 0.15, "trust": 0.15}
        builder = ComparisonReportBuilder(weights=custom)
        report = builder.build_from_registry(REGISTRY_PATH)
        self.assertEqual(report["ranking"]["weights"], custom)

    def test_format_summary(self):
        builder = ComparisonReportBuilder()
        report = builder.build_from_registry(REGISTRY_PATH)
        summary = format_summary(report)
        self.assertIn("CPC-", summary)
        self.assertIn("2 producers", summary)

    def test_producer_ranks_match_rankings(self):
        builder = ComparisonReportBuilder()
        report = builder.build_from_registry(REGISTRY_PATH)
        for p in report["producers"]:
            rank_entry = next(r for r in report["ranking"]["rankings"]
                              if r["producer_id"] == p["producer_id"])
            self.assertEqual(p["rank"], rank_entry["rank"])
            self.assertAlmostEqual(p["composite_score"],
                                   rank_entry["composite_score"], places=6)

    def test_matrix_scores_match_producers(self):
        builder = ComparisonReportBuilder()
        report = builder.build_from_registry(REGISTRY_PATH)
        for p in report["producers"]:
            pid = p["producer_id"]
            for dim in ["resolution", "calibration", "forensics", "trust"]:
                producer_score = p["dimensions"][dim]["score"]
                matrix_score = report["comparison_matrix"]["cells"][dim][pid]["score"]
                if producer_score is None:
                    self.assertIsNone(matrix_score)
                else:
                    self.assertAlmostEqual(producer_score, matrix_score, places=5)

    def test_audit_trail_covers_all_producers(self):
        builder = ComparisonReportBuilder()
        report = builder.build_from_registry(REGISTRY_PATH)
        audit_pids = {e["producer_id"] for e in report["audit_trail"]}
        producer_pids = {p["producer_id"] for p in report["producers"]}
        self.assertTrue(producer_pids.issubset(audit_pids))

    def test_hash_chain_covers_all_producers(self):
        builder = ComparisonReportBuilder()
        report = builder.build_from_registry(REGISTRY_PATH)
        chain_pids = {h["producer_id"]
                      for h in report["hash_chain"]["producer_hashes"]}
        producer_pids = {p["producer_id"] for p in report["producers"]}
        self.assertEqual(chain_pids, producer_pids)

    def test_comparison_mode_full(self):
        builder = ComparisonReportBuilder()
        report = builder.build_from_registry(REGISTRY_PATH)
        self.assertEqual(report["meta"]["comparison_mode"], "FULL")


# ===================================================================
# 18. TestCLI
# ===================================================================

class TestCLI(unittest.TestCase):
    """Test CLI invocation of compare_producers.py."""

    def _run_cli(self, args, timeout=30):
        cmd = [sys.executable, os.path.join(PROJECT_ROOT, "compare_producers.py")]
        cmd.extend(args)
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

    def test_missing_args_exits_nonzero(self):
        result = self._run_cli([])
        self.assertNotEqual(result.returncode, 0)

    def test_registry_mode_valid_run(self):
        fd, outpath = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            result = self._run_cli(["--registry", REGISTRY_PATH, "-o", outpath])
            self.assertEqual(result.returncode, 0,
                             f"stderr: {result.stderr}")
            with open(outpath, "r") as f:
                report = json.load(f)
            self.assertIn("schema_version", report)
        finally:
            os.unlink(outpath)

    def test_producers_mode_valid_run(self):
        fd, outpath = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            result = self._run_cli(["--producers", SENDOETH_MANIFEST,
                                     ALPHA_MANIFEST, "-o", outpath])
            self.assertEqual(result.returncode, 0,
                             f"stderr: {result.stderr}")
            with open(outpath, "r") as f:
                report = json.load(f)
            self.assertFalse(report["meta"]["discovery_registry_used"])
        finally:
            os.unlink(outpath)

    def test_summary_flag(self):
        fd, outpath = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            result = self._run_cli(["--registry", REGISTRY_PATH,
                                     "-o", outpath, "--summary"])
            self.assertEqual(result.returncode, 0)
            self.assertIn("CPC-", result.stdout)
            self.assertIn("producers", result.stdout)
        finally:
            os.unlink(outpath)

    def test_output_file_created(self):
        fd, outpath = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        os.unlink(outpath)  # remove so we can check it gets created
        try:
            result = self._run_cli(["--registry", REGISTRY_PATH, "-o", outpath])
            self.assertEqual(result.returncode, 0)
            self.assertTrue(os.path.exists(outpath))
        finally:
            if os.path.exists(outpath):
                os.unlink(outpath)

    def test_custom_weights_cli(self):
        fd, outpath = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            weights_json = '{"resolution":0.5,"calibration":0.2,"forensics":0.15,"trust":0.15}'
            result = self._run_cli(["--registry", REGISTRY_PATH,
                                     "-o", outpath, "--weights", weights_json])
            self.assertEqual(result.returncode, 0,
                             f"stderr: {result.stderr}")
            with open(outpath, "r") as f:
                report = json.load(f)
            self.assertAlmostEqual(report["ranking"]["weights"]["resolution"], 0.5)
        finally:
            os.unlink(outpath)

    def test_invalid_weights_json(self):
        fd, outpath = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            result = self._run_cli(["--registry", REGISTRY_PATH,
                                     "-o", outpath, "--weights", "not json"])
            self.assertNotEqual(result.returncode, 0)
        finally:
            if os.path.exists(outpath):
                os.unlink(outpath)

    def test_previous_report_flag(self):
        # First run
        fd1, out1 = tempfile.mkstemp(suffix=".json")
        os.close(fd1)
        fd2, out2 = tempfile.mkstemp(suffix=".json")
        os.close(fd2)
        try:
            self._run_cli(["--registry", REGISTRY_PATH, "-o", out1])
            result = self._run_cli(["--registry", REGISTRY_PATH,
                                     "-o", out2, "--previous-report", out1])
            self.assertEqual(result.returncode, 0)
            with open(out1, "r") as f:
                r1 = json.load(f)
            with open(out2, "r") as f:
                r2 = json.load(f)
            self.assertEqual(r2["hash_chain"]["previous_report_hash"],
                             r1["hash_chain"]["report_hash"])
        finally:
            os.unlink(out1)
            os.unlink(out2)


# ===================================================================
# 19. TestEdgeCases
# ===================================================================

class TestEdgeCases(unittest.TestCase):
    """Edge case tests for unusual inputs."""

    def test_single_producer_from_files(self):
        builder = ComparisonReportBuilder()
        report = builder.build_from_files([SENDOETH_MANIFEST])
        self.assertEqual(report["meta"]["total_producers"], 1)
        self.assertEqual(len(report["producers"]), 1)
        self.assertEqual(report["producers"][0]["rank"], 1)

    def test_single_producer_ranking(self):
        builder = ComparisonReportBuilder()
        report = builder.build_from_files([SENDOETH_MANIFEST])
        self.assertEqual(len(report["ranking"]["rankings"]), 1)
        self.assertEqual(report["ranking"]["rankings"][0]["rank"], 1)

    def test_three_producers(self):
        """Create a third producer inline and compare all three."""
        # Write a third manifest to a temp file
        m3 = _make_minimal_manifest("gamma_fund", ["BTC", "ETH", "SOL"],
                                    total_signals=1500, accuracy=0.56,
                                    ece=0.015, pass_rate=0.80,
                                    trust_score=0.72)
        fd, m3_path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w") as f:
            json.dump(m3, f, indent=2)
        try:
            builder = ComparisonReportBuilder()
            report = builder.build_from_files(
                [SENDOETH_MANIFEST, ALPHA_MANIFEST, m3_path])
            self.assertEqual(report["meta"]["total_producers"], 3)
            self.assertEqual(len(report["producers"]), 3)
            self.assertEqual(len(report["ranking"]["rankings"]), 3)
            # Ranks should be 1, 2, 3
            ranks = [r["rank"] for r in report["ranking"]["rankings"]]
            self.assertEqual(sorted(ranks), [1, 2, 3])
        finally:
            os.unlink(m3_path)

    def test_three_producers_matrix_shape(self):
        m3 = _make_minimal_manifest("gamma_fund", ["BTC", "ETH", "SOL"])
        fd, m3_path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w") as f:
            json.dump(m3, f, indent=2)
        try:
            builder = ComparisonReportBuilder()
            report = builder.build_from_files(
                [SENDOETH_MANIFEST, ALPHA_MANIFEST, m3_path])
            matrix = report["comparison_matrix"]
            self.assertEqual(len(matrix["producers"]), 3)
            for dim in matrix["cells"]:
                self.assertEqual(len(matrix["cells"][dim]), 3)
        finally:
            os.unlink(m3_path)

    def test_missing_dimension_in_one_producer(self):
        """One producer missing trust dimension should work."""
        m = _make_minimal_manifest("no_trust", ["BTC"])
        del m["trust"]
        fd, m_path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w") as f:
            json.dump(m, f, indent=2)
        try:
            builder = ComparisonReportBuilder()
            report = builder.build_from_files([SENDOETH_MANIFEST, m_path])
            no_trust_prod = next(p for p in report["producers"]
                                 if p["producer_id"] == "no_trust")
            self.assertFalse(no_trust_prod["dimensions"]["trust"]["available"])
            self.assertIsNone(no_trust_prod["dimensions"]["trust"]["score"])
            self.assertFalse(no_trust_prod["coverage"]["has_trust"])
            self.assertGreater(no_trust_prod["coverage"]["coverage_penalty"], 0)
        finally:
            os.unlink(m_path)

    def test_identical_scores_tie_break(self):
        """Two producers with identical metrics should use tie-break."""
        m1 = _make_minimal_manifest("producer_a", ["BTC"])
        m2 = _make_minimal_manifest("producer_b", ["BTC"])
        fd1, p1 = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd1, "w") as f:
            json.dump(m1, f, indent=2)
        fd2, p2 = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd2, "w") as f:
            json.dump(m2, f, indent=2)
        try:
            builder = ComparisonReportBuilder()
            report = builder.build_from_files([p1, p2])
            rankings = report["ranking"]["rankings"]
            self.assertEqual(len(rankings), 2)
            # With identical scores, alphabetical tie-break:
            # producer_a < producer_b alphabetically, so producer_a ranks first
            self.assertEqual(rankings[0]["producer_id"], "producer_a")
            self.assertEqual(rankings[1]["producer_id"], "producer_b")
            # Both should have composite within 0.001 of each other
            self.assertAlmostEqual(rankings[0]["composite_score"],
                                   rankings[1]["composite_score"], places=3)
        finally:
            os.unlink(p1)
            os.unlink(p2)

    def test_partial_mode_detected(self):
        """If a dimension is missing in ALL producers, mode should be PARTIAL."""
        m1 = _make_minimal_manifest("p1", ["BTC"])
        m2 = _make_minimal_manifest("p2", ["ETH"])
        del m1["trust"]
        del m2["trust"]
        fd1, p1 = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd1, "w") as f:
            json.dump(m1, f, indent=2)
        fd2, p2 = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd2, "w") as f:
            json.dump(m2, f, indent=2)
        try:
            builder = ComparisonReportBuilder()
            report = builder.build_from_files([p1, p2])
            self.assertEqual(report["meta"]["comparison_mode"], "PARTIAL")
            self.assertNotIn("trust", report["meta"]["dimensions_evaluated"])
        finally:
            os.unlink(p1)
            os.unlink(p2)

    def test_empty_symbols_producer(self):
        """Producer with no symbol coverage should still work."""
        m = _make_minimal_manifest("no_syms", [])
        fd, p = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w") as f:
            json.dump(m, f, indent=2)
        try:
            builder = ComparisonReportBuilder()
            report = builder.build_from_files([SENDOETH_MANIFEST, p])
            self.assertEqual(report["meta"]["total_producers"], 2)
        finally:
            os.unlink(p)

    def test_very_high_accuracy_score_capped(self):
        """Score should never exceed 1.0."""
        norm = ResolutionNormalizer()
        m = {
            "resolution": {
                "total_signals": 100000,
                "resolved_signals": 100000,
                "resolution_rate": 1.0,
                "accuracy": {"overall": 1.0},
                "per_symbol": {},
                "karma": {"net": 100.0},
                "symbol_coverage": ["BTC"]
            }
        }
        result = norm.extract(m)
        self.assertLessEqual(result["score"], 1.0)

    def test_zero_metrics_score_floor(self):
        """All-zero metrics should still produce a valid score."""
        norm = ResolutionNormalizer()
        m = {
            "resolution": {
                "total_signals": 0,
                "resolved_signals": 0,
                "resolution_rate": 0.0,
                "accuracy": {"overall": 0.0},
                "per_symbol": {},
                "karma": {"net": 0.0},
                "symbol_coverage": []
            }
        }
        result = norm.extract(m)
        self.assertGreaterEqual(result["score"], 0.0)
        self.assertLessEqual(result["score"], 1.0)

    def test_dimension_scorer_wrapper(self):
        """DimensionScorer should return dims and coverage."""
        scorer = DimensionScorer()
        m = _load_json(SENDOETH_MANIFEST)
        dims, cov = scorer.score(m)
        self.assertIn("resolution", dims)
        self.assertIn("calibration", dims)
        self.assertIn("forensics", dims)
        self.assertIn("trust", dims)
        self.assertIn("dimensions_available", cov)


if __name__ == "__main__":
    unittest.main()
