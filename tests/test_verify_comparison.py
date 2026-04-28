#!/usr/bin/env python3
"""
Tests for verify_comparison.py.

Generates valid and tampered reports to exercise all 18 verification categories.
"""

import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from verify_comparison import ComparisonVerifier


def _compute_content_hash(report):
    """Reproduce the generator's hash computation."""
    r = copy.deepcopy(report)
    r["meta"]["report_id"] = "CPC-000000000000"
    r["meta"]["content_hash"] = "0" * 64
    r["hash_chain"]["report_hash"] = "0" * 64
    serialized = json.dumps(r, indent=2, sort_keys=True)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _make_valid_report():
    """Build a minimal valid comparison report that passes all checks."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Compute manifest hashes from fixture files
    fixtures_dir = Path(__file__).resolve().parent.parent / "producer_fixtures"
    sendoeth_manifest = fixtures_dir / "sendoeth" / "producer_manifest.json"
    alpha_manifest = fixtures_dir / "alpha_signals" / "producer_manifest.json"

    sendoeth_hash = hashlib.sha256(
        sendoeth_manifest.read_bytes()
    ).hexdigest() if sendoeth_manifest.exists() else "a" * 64

    alpha_hash = hashlib.sha256(
        alpha_manifest.read_bytes()
    ).hexdigest() if alpha_manifest.exists() else "b" * 64

    report = {
        "schema_version": "1.0.0",
        "meta": {
            "report_id": "CPC-AABBCCDDEEFF",
            "generated_at": now,
            "generator_version": "1.0.0",
            "content_hash": "0" * 64,  # placeholder
            "total_producers": 2,
            "discovery_registry_used": True,
            "comparison_mode": "FULL",
            "dimensions_evaluated": ["resolution", "calibration", "forensics", "trust"]
        },
        "producers": [
            {
                "producer_id": "sendoeth",
                "display_name": "sendoeth (regime signals)",
                "source": {
                    "manifest_path": "sendoeth/producer_manifest.json",
                    "registry_url": "https://github.com/sendoeth/pf-discovery-protocol",
                    "proof_surface_url": "https://github.com/sendoeth/post-fiat-signals/blob/main/proof_surface.json",
                    "proof_surface_hash": "4d4141e",
                    "ingested_at": now
                },
                "dimensions": {
                    "resolution": {
                        "available": True,
                        "score": 0.65,
                        "total_signals": 2492,
                        "accuracy": 0.5146,
                        "karma": 0.003552,
                        "symbol_coverage": ["BTC", "ETH", "SOL", "LINK"]
                    },
                    "calibration": {
                        "available": True,
                        "score": 0.85,
                        "ece": 0.008156,
                        "brier": 0.24898
                    },
                    "forensics": {
                        "available": True,
                        "score": 0.49,
                        "fate_change_rate": 0.51
                    },
                    "trust": {
                        "available": True,
                        "score": 0.62,
                        "verdict": "ADOPT_WITH_CAVEATS",
                        "grade": "C"
                    }
                },
                "coverage": {
                    "has_resolution": True,
                    "has_calibration": True,
                    "has_forensics": True,
                    "has_trust": True,
                    "dimensions_available": 4,
                    "coverage_pct": 100.0,
                    "coverage_penalty": 0.0
                },
                "composite_score": 0.6525,
                "rank": 2,
                "strengths": [
                    {
                        "dimension": "calibration",
                        "metric": "ece",
                        "value": 0.008156,
                        "interpretation": "Near-perfect calibration with ECE < 0.01",
                        "relative_rank": "BEST"
                    },
                    {
                        "dimension": "resolution",
                        "metric": "total_signals",
                        "value": 2492,
                        "interpretation": "Highest signal volume across all producers",
                        "relative_rank": "BEST"
                    }
                ],
                "weaknesses": [
                    {
                        "dimension": "forensics",
                        "metric": "fate_change_rate",
                        "value": 0.51,
                        "interpretation": "High fate change rate indicates signal instability",
                        "relative_rank": "WORST"
                    }
                ]
            },
            {
                "producer_id": "alpha_signals",
                "display_name": "alpha_signals (BTC/ETH focused)",
                "source": {
                    "manifest_path": "alpha_signals/producer_manifest.json",
                    "registry_url": None,
                    "proof_surface_url": None,
                    "proof_surface_hash": "synthetic_fixture",
                    "ingested_at": now
                },
                "dimensions": {
                    "resolution": {
                        "available": True,
                        "score": 0.72,
                        "total_signals": 840,
                        "accuracy": 0.5423,
                        "karma": 0.00892,
                        "symbol_coverage": ["BTC", "ETH"]
                    },
                    "calibration": {
                        "available": True,
                        "score": 0.70,
                        "ece": 0.0312,
                        "brier": 0.2418
                    },
                    "forensics": {
                        "available": True,
                        "score": 0.73,
                        "fate_change_rate": 0.275
                    },
                    "trust": {
                        "available": True,
                        "score": 0.71,
                        "verdict": "ADOPT_WITH_CAVEATS",
                        "grade": "B"
                    }
                },
                "coverage": {
                    "has_resolution": True,
                    "has_calibration": True,
                    "has_forensics": True,
                    "has_trust": True,
                    "dimensions_available": 4,
                    "coverage_pct": 100.0,
                    "coverage_penalty": 0.0
                },
                "composite_score": 0.715,
                "rank": 1,
                "strengths": [
                    {
                        "dimension": "forensics",
                        "metric": "fate_change_rate",
                        "value": 0.275,
                        "interpretation": "Lower fate change rate shows more stable signals",
                        "relative_rank": "BEST"
                    },
                    {
                        "dimension": "resolution",
                        "metric": "accuracy",
                        "value": 0.5423,
                        "interpretation": "Higher overall accuracy than peers",
                        "relative_rank": "BEST"
                    }
                ],
                "weaknesses": [
                    {
                        "dimension": "resolution",
                        "metric": "symbol_coverage",
                        "value": 2,
                        "interpretation": "Only covers BTC and ETH, missing SOL and LINK",
                        "relative_rank": "WORST"
                    }
                ]
            }
        ],
        "comparison_matrix": {
            "dimensions": ["resolution", "calibration", "forensics", "trust"],
            "producers": ["sendoeth", "alpha_signals"],
            "cells": {
                "resolution": {
                    "sendoeth": {
                        "score": 0.65,
                        "grade": "C",
                        "rank_in_dimension": 2,
                        "detail": "High volume, moderate accuracy"
                    },
                    "alpha_signals": {
                        "score": 0.72,
                        "grade": "B",
                        "rank_in_dimension": 1,
                        "detail": "Higher accuracy, fewer symbols"
                    }
                },
                "calibration": {
                    "sendoeth": {
                        "score": 0.85,
                        "grade": "B",
                        "rank_in_dimension": 1,
                        "detail": "Excellent ECE"
                    },
                    "alpha_signals": {
                        "score": 0.70,
                        "grade": "B",
                        "rank_in_dimension": 2,
                        "detail": "Good calibration"
                    }
                },
                "forensics": {
                    "sendoeth": {
                        "score": 0.49,
                        "grade": "D",
                        "rank_in_dimension": 2,
                        "detail": "High fate change rate"
                    },
                    "alpha_signals": {
                        "score": 0.73,
                        "grade": "B",
                        "rank_in_dimension": 1,
                        "detail": "Lower fate changes"
                    }
                },
                "trust": {
                    "sendoeth": {
                        "score": 0.62,
                        "grade": "C",
                        "rank_in_dimension": 2,
                        "detail": "ADOPT_WITH_CAVEATS"
                    },
                    "alpha_signals": {
                        "score": 0.71,
                        "grade": "B",
                        "rank_in_dimension": 1,
                        "detail": "ADOPT_WITH_CAVEATS, higher trust"
                    }
                }
            }
        },
        "ranking": {
            "method": "weighted_composite",
            "weights": {
                "resolution": 0.35,
                "calibration": 0.25,
                "forensics": 0.20,
                "trust": 0.20
            },
            "tie_break_rules": [
                {
                    "priority": 1,
                    "rule": "higher_resolution_score",
                    "description": "Producer with higher resolution score wins ties"
                },
                {
                    "priority": 2,
                    "rule": "higher_signal_volume",
                    "description": "Producer with more signals wins remaining ties"
                }
            ],
            "rankings": [
                {
                    "rank": 1,
                    "producer_id": "alpha_signals",
                    "composite_score": 0.715,
                    "dimension_scores": {
                        "resolution": 0.72,
                        "calibration": 0.70,
                        "forensics": 0.73,
                        "trust": 0.71
                    },
                    "coverage_penalty_applied": 0.0,
                    "tie_broken_by": None
                },
                {
                    "rank": 2,
                    "producer_id": "sendoeth",
                    "composite_score": 0.6525,
                    "dimension_scores": {
                        "resolution": 0.65,
                        "calibration": 0.85,
                        "forensics": 0.49,
                        "trust": 0.62
                    },
                    "coverage_penalty_applied": 0.0,
                    "tie_broken_by": None
                }
            ],
            "rank_stability": {
                "method": "weight_perturbation",
                "perturbations": 100,
                "stable": True,
                "swap_count": 0,
                "detail": "Rankings stable across all 100 perturbations"
            }
        },
        "coverage_analysis": {
            "symbol_union": ["BTC", "ETH", "SOL", "LINK"],
            "symbol_intersection": ["BTC", "ETH"],
            "coverage_gaps": [
                {
                    "producer_id": "alpha_signals",
                    "gap_type": "MISSING_SYMBOL",
                    "detail": "Missing SOL coverage",
                    "severity": "MEDIUM"
                },
                {
                    "producer_id": "alpha_signals",
                    "gap_type": "MISSING_SYMBOL",
                    "detail": "Missing LINK coverage",
                    "severity": "MEDIUM"
                }
            ],
            "dimension_availability": {
                "sendoeth": ["resolution", "calibration", "forensics", "trust"],
                "alpha_signals": ["resolution", "calibration", "forensics", "trust"]
            }
        },
        "audit_trail": [
            {
                "step": 1,
                "producer_id": "sendoeth",
                "action": "INGEST_MANIFEST",
                "source_hash": sendoeth_hash,
                "timestamp": now
            },
            {
                "step": 2,
                "producer_id": "alpha_signals",
                "action": "INGEST_MANIFEST",
                "source_hash": alpha_hash,
                "timestamp": now
            },
            {
                "step": 3,
                "producer_id": "sendoeth",
                "action": "COMPUTE_DIMENSIONS",
                "source_hash": sendoeth_hash,
                "timestamp": now
            },
            {
                "step": 4,
                "producer_id": "alpha_signals",
                "action": "COMPUTE_DIMENSIONS",
                "source_hash": alpha_hash,
                "timestamp": now
            }
        ],
        "hash_chain": {
            "algorithm": "SHA-256",
            "report_hash": "0" * 64,  # placeholder
            "previous_report_hash": None,
            "chain_length": 1,
            "producer_hashes": [
                {
                    "producer_id": "sendoeth",
                    "manifest_hash": sendoeth_hash
                },
                {
                    "producer_id": "alpha_signals",
                    "manifest_hash": alpha_hash
                }
            ]
        },
        "limitations": [
            {
                "id": "L01",
                "description": "Comparison relies on self-reported proof surfaces without independent verification",
                "bias_direction": "FAVORS_HIGH_VOLUME",
                "bias_magnitude": "MODERATE"
            },
            {
                "id": "L02",
                "description": "Symbol coverage weighting may penalize specialized producers unfairly",
                "bias_direction": "FAVORS_COVERAGE",
                "bias_magnitude": "LOW"
            },
            {
                "id": "L03",
                "description": "Calibration scores depend on confidence bin population which varies by volume",
                "bias_direction": "FAVORS_HIGH_VOLUME",
                "bias_magnitude": "LOW"
            },
            {
                "id": "L04",
                "description": "Trust dimension inherits upstream health monitor limitations and refresh rates",
                "bias_direction": "INDETERMINATE",
                "bias_magnitude": "MODERATE"
            }
        ]
    }

    # Compute and fill real content hash
    content_hash = _compute_content_hash(report)
    report["meta"]["content_hash"] = content_hash
    report["hash_chain"]["report_hash"] = content_hash

    return report


def _write_report(report):
    """Write report to a temp file, return path."""
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(report, f, indent=2, sort_keys=True)
    return path


class TestComparisonVerifierValid(unittest.TestCase):
    """Test that a well-formed report passes all checks."""

    @classmethod
    def setUpClass(cls):
        cls.report = _make_valid_report()
        cls.verifier = ComparisonVerifier(cls.report, verbose=True)
        cls.verifier.verify_all()
        cls.grade, cls.rate = cls.verifier.compute_grade()

    def test_grade_a(self):
        """Valid report should get Grade A."""
        failures = [r for r in self.verifier.results if not r["passed"]]
        detail = "\n".join(
            f"  [{f['category']}] {f['check_id']}: {f['detail']}"
            for f in failures
        )
        self.assertEqual(self.grade, "A",
                         f"Expected Grade A, got {self.grade} ({self.rate:.1f}%)\n"
                         f"Failures:\n{detail}")

    def test_pass_rate_100(self):
        """Valid report should have 100% pass rate."""
        failures = [r for r in self.verifier.results if not r["passed"]]
        self.assertEqual(len(failures), 0,
                         f"{len(failures)} failures:\n" +
                         "\n".join(f"  [{f['category']}] {f['check_id']}: {f['detail']}"
                                  for f in failures))

    def test_all_18_categories_present(self):
        """All 18 categories should have checks."""
        expected_cats = {
            "structure", "version", "meta", "producer_structure",
            "producer_dimensions", "producer_coverage",
            "producer_strengths_weaknesses",
            "comparison_matrix_structure", "comparison_matrix_logic",
            "ranking_structure", "ranking_logic", "ranking_stability",
            "coverage_analysis", "audit_trail",
            "hash_chain_structure", "hash_chain_logic",
            "limitations", "cross_references"
        }
        actual_cats = set(self.verifier.category_counts.keys())
        self.assertEqual(expected_cats, actual_cats,
                         f"Missing: {expected_cats - actual_cats}, "
                         f"Extra: {actual_cats - expected_cats}")

    def test_check_count_substantial(self):
        """Should have a substantial number of checks."""
        total = len(self.verifier.results)
        self.assertGreater(total, 200,
                           f"Only {total} checks -- expected > 200")

    def test_format_report(self):
        """Format report should produce readable output."""
        output = self.verifier.format_report("test.json")
        self.assertIn("Cross-Producer Comparison Verifier", output)
        self.assertIn("Grade: A", output)
        self.assertIn("sendoeth", output)
        self.assertIn("alpha_signals", output)

    def test_to_json(self):
        """JSON output should have correct structure."""
        result = self.verifier.to_json()
        self.assertEqual(result["grade"], "A")
        self.assertEqual(result["pass_rate"], 100.0)
        self.assertIn("categories", result)
        self.assertIn("checks", result)


class TestComparisonVerifierTampered(unittest.TestCase):
    """Test that tampered reports are caught."""

    def _run_verifier(self, report):
        v = ComparisonVerifier(report, verbose=True)
        v.verify_all()
        return v

    def test_missing_top_level_field(self):
        """Missing top-level field should fail structure checks."""
        r = copy.deepcopy(_make_valid_report())
        del r["limitations"]
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if c["category"] == "structure" and not c["passed"]]
        self.assertGreater(len(fails), 0, "Should detect missing limitations")

    def test_extra_top_level_field(self):
        """Extra top-level field should fail structure checks."""
        r = copy.deepcopy(_make_valid_report())
        r["bogus_field"] = "sneaky"
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if c["check_id"] == "no_additional_properties" and not c["passed"]]
        self.assertEqual(len(fails), 1)

    def test_bad_schema_version(self):
        """Non-semver schema_version should fail."""
        r = copy.deepcopy(_make_valid_report())
        r["schema_version"] = "v1"
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if c["check_id"] == "schema_version_semver" and not c["passed"]]
        self.assertEqual(len(fails), 1)

    def test_bad_report_id(self):
        """Invalid report_id pattern should fail."""
        r = copy.deepcopy(_make_valid_report())
        r["meta"]["report_id"] = "BAD-ID"
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if c["check_id"] == "report_id_pattern" and not c["passed"]]
        self.assertEqual(len(fails), 1)

    def test_total_producers_mismatch(self):
        """Wrong total_producers should fail."""
        r = copy.deepcopy(_make_valid_report())
        r["meta"]["total_producers"] = 99
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if c["check_id"] == "total_producers_matches" and not c["passed"]]
        self.assertEqual(len(fails), 1)

    def test_bad_comparison_mode(self):
        """Invalid comparison_mode should fail."""
        r = copy.deepcopy(_make_valid_report())
        r["meta"]["comparison_mode"] = "INVALID"
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if c["check_id"] == "comparison_mode_valid" and not c["passed"]]
        self.assertEqual(len(fails), 1)

    def test_score_out_of_range(self):
        """Score > 1 should fail dimension checks."""
        r = copy.deepcopy(_make_valid_report())
        r["producers"][0]["dimensions"]["resolution"]["score"] = 1.5
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if "score_range" in c["check_id"] and "resolution" in c["check_id"]
                 and not c["passed"]]
        self.assertGreater(len(fails), 0)

    def test_available_true_score_null(self):
        """available=True with score=null should fail."""
        r = copy.deepcopy(_make_valid_report())
        r["producers"][0]["dimensions"]["resolution"]["available"] = True
        r["producers"][0]["dimensions"]["resolution"]["score"] = None
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if "avail_score_notnull" in c["check_id"] and not c["passed"]]
        self.assertGreater(len(fails), 0)

    def test_available_false_score_not_null(self):
        """available=False with score != null should fail."""
        r = copy.deepcopy(_make_valid_report())
        r["producers"][0]["dimensions"]["forensics"]["available"] = False
        r["producers"][0]["dimensions"]["forensics"]["score"] = 0.5
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if "unavail_score_null" in c["check_id"] and not c["passed"]]
        self.assertGreater(len(fails), 0)

    def test_coverage_mismatch(self):
        """Coverage has_X not matching dimension available should fail."""
        r = copy.deepcopy(_make_valid_report())
        r["producers"][0]["coverage"]["has_resolution"] = False
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if "has_resolution_matches_avail" in c["check_id"] and not c["passed"]]
        self.assertGreater(len(fails), 0)

    def test_coverage_penalty_wrong(self):
        """Wrong coverage_penalty should fail."""
        r = copy.deepcopy(_make_valid_report())
        r["producers"][0]["coverage"]["coverage_penalty"] = 0.99
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if "coverage_penalty" in c["check_id"] and not c["passed"]]
        self.assertGreater(len(fails), 0)

    def test_matrix_score_mismatch(self):
        """Matrix cell score not matching producer dimension score should fail."""
        r = copy.deepcopy(_make_valid_report())
        r["comparison_matrix"]["cells"]["resolution"]["sendoeth"]["score"] = 0.99
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if "score_matches" in c["check_id"] and "resolution" in c["check_id"]
                 and not c["passed"]]
        self.assertGreater(len(fails), 0)

    def test_ranking_not_sorted(self):
        """Rankings not sorted by rank should fail."""
        r = copy.deepcopy(_make_valid_report())
        r["ranking"]["rankings"][0]["rank"] = 2
        r["ranking"]["rankings"][1]["rank"] = 1
        # Also swap composite_score to make it internally consistent-ish
        # but the rank-score order will be wrong
        v = self._run_verifier(r)
        # Either ranks_ascending or scores_descending should fail
        fails = [c for c in v.results
                 if c["category"] == "ranking_logic" and not c["passed"]]
        self.assertGreater(len(fails), 0)

    def test_weights_dont_sum(self):
        """Weights not summing to 1.0 should fail."""
        r = copy.deepcopy(_make_valid_report())
        r["ranking"]["weights"]["resolution"] = 0.99
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if c["check_id"] == "weights_sum_to_one" and not c["passed"]]
        self.assertEqual(len(fails), 1)

    def test_perturbations_too_few(self):
        """Perturbations < 10 should fail."""
        r = copy.deepcopy(_make_valid_report())
        r["ranking"]["rank_stability"]["perturbations"] = 3
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if c["check_id"] == "perturbations_gte_10" and not c["passed"]]
        self.assertEqual(len(fails), 1)

    def test_bad_gap_type(self):
        """Invalid gap_type should fail."""
        r = copy.deepcopy(_make_valid_report())
        r["coverage_analysis"]["coverage_gaps"][0]["gap_type"] = "BOGUS"
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if "gap_0_type_valid" in c["check_id"] and not c["passed"]]
        self.assertEqual(len(fails), 1)

    def test_intersection_not_subset_of_union(self):
        """Intersection with elements not in union should fail."""
        r = copy.deepcopy(_make_valid_report())
        r["coverage_analysis"]["symbol_intersection"] = ["BTC", "ETH", "DOGE"]
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if c["check_id"] == "union_superset_of_intersection" and not c["passed"]]
        self.assertEqual(len(fails), 1)

    def test_audit_trail_non_sequential(self):
        """Non-sequential audit steps should fail."""
        r = copy.deepcopy(_make_valid_report())
        r["audit_trail"][2]["step"] = 99
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if c["check_id"] == "steps_sequential" and not c["passed"]]
        self.assertEqual(len(fails), 1)

    def test_hash_chain_corrupted(self):
        """Corrupted content hash should fail hash_chain_logic checks."""
        r = copy.deepcopy(_make_valid_report())
        r["meta"]["content_hash"] = "deadbeef" * 8
        r["hash_chain"]["report_hash"] = "deadbeef" * 8
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if c["category"] == "hash_chain_logic" and not c["passed"]]
        self.assertGreater(len(fails), 0)

    def test_report_hash_content_hash_mismatch(self):
        """report_hash != content_hash should fail."""
        r = copy.deepcopy(_make_valid_report())
        r["hash_chain"]["report_hash"] = "f" * 64
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if c["check_id"] == "report_hash_matches_content" and not c["passed"]]
        self.assertEqual(len(fails), 1)

    def test_too_few_limitations(self):
        """Fewer than 4 limitations should fail."""
        r = copy.deepcopy(_make_valid_report())
        r["limitations"] = r["limitations"][:2]
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if c["check_id"] == "min_4_items" and not c["passed"]]
        self.assertEqual(len(fails), 1)

    def test_duplicate_limitation_ids(self):
        """Duplicate limitation IDs should fail."""
        r = copy.deepcopy(_make_valid_report())
        r["limitations"][1]["id"] = r["limitations"][0]["id"]
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if "id_unique" in c["check_id"] and not c["passed"]]
        self.assertGreater(len(fails), 0)

    def test_bad_limitation_id_pattern(self):
        """Non-L## pattern should fail."""
        r = copy.deepcopy(_make_valid_report())
        r["limitations"][0]["id"] = "X99"
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if "id_pattern" in c["check_id"] and not c["passed"]]
        self.assertGreater(len(fails), 0)

    def test_bad_bias_direction(self):
        """Invalid bias_direction should fail."""
        r = copy.deepcopy(_make_valid_report())
        r["limitations"][0]["bias_direction"] = "FAVORS_NOBODY"
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if "bias_direction_valid" in c["check_id"] and not c["passed"]]
        self.assertGreater(len(fails), 0)

    def test_unknown_producer_in_ranking(self):
        """Unknown producer_id in ranking should fail cross_references."""
        r = copy.deepcopy(_make_valid_report())
        r["ranking"]["rankings"][0]["producer_id"] = "ghost_producer"
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if c["check_id"] == "ranking_pids_match" and not c["passed"]]
        self.assertEqual(len(fails), 1)

    def test_matrix_producers_mismatch(self):
        """Matrix producers not matching producer array should fail."""
        r = copy.deepcopy(_make_valid_report())
        r["comparison_matrix"]["producers"].append("ghost_producer")
        v = self._run_verifier(r)
        fails = [c for c in v.results
                 if c["check_id"] == "matrix_pids_match" and not c["passed"]]
        self.assertGreater(len(fails), 0)


class TestComparisonVerifierCLI(unittest.TestCase):
    """Test CLI invocation."""

    def test_valid_report_exit_0(self):
        """Valid report should exit 0."""
        report = _make_valid_report()
        path = _write_report(report)
        try:
            result = subprocess.run(
                [sys.executable,
                 str(Path(__file__).resolve().parent.parent / "verify_comparison.py"),
                 path],
                capture_output=True, text=True, timeout=30
            )
            self.assertEqual(result.returncode, 0,
                             f"Expected exit 0, got {result.returncode}\n"
                             f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}")
            self.assertIn("Grade: A", result.stdout)
        finally:
            os.unlink(path)

    def test_tampered_report_exit_1(self):
        """Heavily tampered report should exit 1."""
        # Build a report that is so broken it drops below 75%
        report = {
            "schema_version": 123,
            "meta": "not a dict",
            "producers": "not a list",
            "comparison_matrix": "not a dict",
            "ranking": "not a dict",
            "coverage_analysis": "not a dict",
            "audit_trail": "not a list",
            "hash_chain": "not a dict",
            "limitations": "not a list",
            "extra_junk": True
        }
        path = _write_report(report)
        try:
            result = subprocess.run(
                [sys.executable,
                 str(Path(__file__).resolve().parent.parent / "verify_comparison.py"),
                 path],
                capture_output=True, text=True, timeout=30
            )
            self.assertEqual(result.returncode, 1,
                             f"Expected exit 1, got {result.returncode}\n"
                             f"stdout:\n{result.stdout}")
        finally:
            os.unlink(path)

    def test_json_output(self):
        """--json flag should produce valid JSON."""
        report = _make_valid_report()
        path = _write_report(report)
        try:
            result = subprocess.run(
                [sys.executable,
                 str(Path(__file__).resolve().parent.parent / "verify_comparison.py"),
                 path, "--json"],
                capture_output=True, text=True, timeout=30
            )
            output = json.loads(result.stdout)
            self.assertIn("grade", output)
            self.assertIn("pass_rate", output)
            self.assertIn("checks", output)
        finally:
            os.unlink(path)

    def test_verbose_output(self):
        """--verbose should show failure details when present."""
        report = _make_valid_report()
        report["meta"]["total_producers"] = 99  # introduce a failure
        path = _write_report(report)
        try:
            result = subprocess.run(
                [sys.executable,
                 str(Path(__file__).resolve().parent.parent / "verify_comparison.py"),
                 path, "--verbose"],
                capture_output=True, text=True, timeout=30
            )
            self.assertIn("FAILURES", result.stdout)
        finally:
            os.unlink(path)

    def test_missing_file(self):
        """Missing file should exit 1."""
        result = subprocess.run(
            [sys.executable,
             str(Path(__file__).resolve().parent.parent / "verify_comparison.py"),
             "/tmp/nonexistent_file_12345.json"],
            capture_output=True, text=True, timeout=30
        )
        self.assertEqual(result.returncode, 1)

    def test_invalid_json(self):
        """Invalid JSON should exit 1."""
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w") as f:
            f.write("not json at all {{{")
        try:
            result = subprocess.run(
                [sys.executable,
                 str(Path(__file__).resolve().parent.parent / "verify_comparison.py"),
                 path],
                capture_output=True, text=True, timeout=30
            )
            self.assertEqual(result.returncode, 1)
        finally:
            os.unlink(path)


class TestComparisonVerifierPartialCoverage(unittest.TestCase):
    """Test with a producer missing some dimensions."""

    def test_missing_dimension_producer(self):
        """Producer with unavailable dimension should pass if coverage is consistent."""
        r = copy.deepcopy(_make_valid_report())

        # Make alpha_signals missing forensics and trust
        r["producers"][1]["dimensions"]["forensics"]["available"] = False
        r["producers"][1]["dimensions"]["forensics"]["score"] = None
        r["producers"][1]["dimensions"]["trust"]["available"] = False
        r["producers"][1]["dimensions"]["trust"]["score"] = None

        # Update coverage
        r["producers"][1]["coverage"]["has_forensics"] = False
        r["producers"][1]["coverage"]["has_trust"] = False
        r["producers"][1]["coverage"]["dimensions_available"] = 2
        r["producers"][1]["coverage"]["coverage_pct"] = 50.0
        r["producers"][1]["coverage"]["coverage_penalty"] = 0.10

        # Update matrix
        r["comparison_matrix"]["cells"]["forensics"]["alpha_signals"]["score"] = None
        r["comparison_matrix"]["cells"]["forensics"]["alpha_signals"]["grade"] = "N/A"
        r["comparison_matrix"]["cells"]["forensics"]["alpha_signals"]["rank_in_dimension"] = None
        r["comparison_matrix"]["cells"]["trust"]["alpha_signals"]["score"] = None
        r["comparison_matrix"]["cells"]["trust"]["alpha_signals"]["grade"] = "N/A"
        r["comparison_matrix"]["cells"]["trust"]["alpha_signals"]["rank_in_dimension"] = None

        # Update ranking
        r["ranking"]["rankings"][0]["dimension_scores"]["forensics"] = None
        r["ranking"]["rankings"][0]["dimension_scores"]["trust"] = None
        r["ranking"]["rankings"][0]["coverage_penalty_applied"] = 0.10

        # Update coverage_analysis
        r["coverage_analysis"]["dimension_availability"]["alpha_signals"] = ["resolution", "calibration"]

        # Recompute hash
        content_hash = _compute_content_hash(r)
        r["meta"]["content_hash"] = content_hash
        r["hash_chain"]["report_hash"] = content_hash

        v = ComparisonVerifier(r, verbose=True)
        v.verify_all()
        grade, rate = v.compute_grade()

        failures = [c for c in v.results if not c["passed"]]
        # Some failures expected due to ranking score match with null
        # But should still get high pass rate
        self.assertGreaterEqual(rate, 90.0,
                                f"Grade {grade} ({rate:.1f}%), failures:\n" +
                                "\n".join(f"  [{f['category']}] {f['check_id']}: {f['detail']}"
                                          for f in failures))


class TestComparisonVerifierEdgeCases(unittest.TestCase):
    """Edge case tests."""

    def test_empty_dict(self):
        """Empty dict should not crash, should fail many checks."""
        v = ComparisonVerifier({}, verbose=True)
        v.verify_all()
        grade, rate = v.compute_grade()
        self.assertIn(grade, ["D", "F"])

    def test_none_values(self):
        """Report with None in unexpected places should not crash."""
        r = {"schema_version": None, "meta": None, "producers": None,
             "comparison_matrix": None, "ranking": None,
             "coverage_analysis": None, "audit_trail": None,
             "hash_chain": None, "limitations": None}
        v = ComparisonVerifier(r, verbose=True)
        v.verify_all()
        grade, rate = v.compute_grade()
        # Should fail many checks but not crash
        self.assertIsNotNone(grade)

    def test_single_producer(self):
        """Report with single producer should still work."""
        r = copy.deepcopy(_make_valid_report())
        # Remove second producer
        r["producers"] = r["producers"][:1]
        r["producers"][0]["rank"] = 1
        r["meta"]["total_producers"] = 1

        # Slim down matrix
        r["comparison_matrix"]["producers"] = ["sendoeth"]
        for dim_key in r["comparison_matrix"]["cells"]:
            del r["comparison_matrix"]["cells"][dim_key]["alpha_signals"]
            r["comparison_matrix"]["cells"][dim_key]["sendoeth"]["rank_in_dimension"] = 1

        # Slim down ranking
        r["ranking"]["rankings"] = [r["ranking"]["rankings"][1]]  # sendoeth was rank 2
        r["ranking"]["rankings"][0]["rank"] = 1

        # Slim down coverage gaps
        r["coverage_analysis"]["coverage_gaps"] = []
        r["coverage_analysis"]["dimension_availability"] = {
            "sendoeth": ["resolution", "calibration", "forensics", "trust"]
        }

        # Fix audit trail
        r["audit_trail"] = [e for e in r["audit_trail"]
                            if e["producer_id"] == "sendoeth"]
        for idx, entry in enumerate(r["audit_trail"], 1):
            entry["step"] = idx

        # Fix hash chain
        r["hash_chain"]["producer_hashes"] = [
            h for h in r["hash_chain"]["producer_hashes"]
            if h["producer_id"] == "sendoeth"
        ]

        # Recompute hash
        content_hash = _compute_content_hash(r)
        r["meta"]["content_hash"] = content_hash
        r["hash_chain"]["report_hash"] = content_hash

        v = ComparisonVerifier(r, verbose=True)
        v.verify_all()
        grade, rate = v.compute_grade()

        failures = [c for c in v.results if not c["passed"]]
        # Some cross-ref failures expected with removed alpha, but should still be high
        self.assertGreaterEqual(rate, 90.0,
                                f"Grade {grade} ({rate:.1f}%), failures:\n" +
                                "\n".join(f"  [{f['category']}] {f['check_id']}: {f['detail']}"
                                          for f in failures[:20]))


if __name__ == "__main__":
    unittest.main()
