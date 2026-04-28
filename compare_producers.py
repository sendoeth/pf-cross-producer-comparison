#!/usr/bin/env python3
"""
Cross-Producer Comparison Framework
Zero-dependency tool that compares N producer proof surfaces across 4 dimensions.

Usage:
    python3 compare_producers.py --registry registry.json -o report.json
    python3 compare_producers.py --producers a.json b.json -o report.json
"""

import argparse
import copy
import hashlib
import json
import math
import os
import re
import sys
from datetime import datetime, timezone


# ---------------------------------------------------------------------------
# Grade mapping
# ---------------------------------------------------------------------------

def score_to_grade(score):
    """Map a 0-1 score to a letter grade."""
    if score is None:
        return "N/A"
    if score >= 0.85:
        return "A"
    if score >= 0.70:
        return "B"
    if score >= 0.55:
        return "C"
    if score >= 0.40:
        return "D"
    return "F"


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# 1. ProducerLoader
# ---------------------------------------------------------------------------

class ProducerLoader:
    """Load producer manifests from a discovery registry or individual files."""

    def __init__(self):
        self.manifests = []
        self.registry_used = False
        self.audit_entries = []

    def load_from_registry(self, registry_path):
        self.registry_used = True
        registry_dir = os.path.dirname(os.path.abspath(registry_path))
        with open(registry_path, "r") as f:
            registry = json.load(f)
        for entry in registry.get("producers", []):
            manifest_path = os.path.join(registry_dir, entry["manifest_path"])
            manifest = self._load_manifest(manifest_path)
            manifest["_manifest_path"] = manifest_path
            manifest["_registry_url"] = entry.get("registry_url")
            manifest["_proof_surface_url"] = entry.get("proof_surface_url")
            self.manifests.append(manifest)

    def load_from_files(self, file_paths):
        self.registry_used = False
        for fp in file_paths:
            manifest = self._load_manifest(fp)
            manifest["_manifest_path"] = os.path.abspath(fp)
            manifest["_registry_url"] = manifest.get("registry_url")
            manifest["_proof_surface_url"] = manifest.get("proof_surface_url")
            self.manifests.append(manifest)

    @staticmethod
    def _load_manifest(path):
        with open(path, "r") as f:
            return json.load(f)

    @staticmethod
    def manifest_hash(manifest):
        """SHA-256 of the manifest content (without internal underscore keys)."""
        clean = {k: v for k, v in manifest.items() if not k.startswith("_")}
        raw = json.dumps(clean, indent=2, sort_keys=True).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()


# ---------------------------------------------------------------------------
# 2-5. Dimension Normalizers
# ---------------------------------------------------------------------------

class ResolutionNormalizer:
    """Extract resolution metrics and compute a 0-1 dimension score."""

    def extract(self, manifest):
        res = manifest.get("resolution")
        if not res:
            return {"available": False, "score": None}

        accuracy = res.get("accuracy", {}).get("overall", 0.0)
        resolution_rate = res.get("resolution_rate", 0.0)
        karma_raw = res.get("karma", {}).get("net", 0.0)
        total_signals = res.get("total_signals", 0)
        resolved_signals = res.get("resolved_signals", 0)
        symbol_coverage = res.get("symbol_coverage", [])
        per_symbol = res.get("per_symbol", {})
        accuracy_ci = res.get("accuracy", {})

        accuracy_component = accuracy
        resolution_rate_component = resolution_rate
        karma_component = 0.5 + min(karma_raw * 100, 0.5)
        volume_component = min(total_signals / 5000.0, 1.0)

        score = (0.40 * accuracy_component +
                 0.25 * resolution_rate_component +
                 0.20 * karma_component +
                 0.15 * volume_component)
        score = max(0.0, min(1.0, score))

        per_symbol_accuracy = {}
        for sym, data in per_symbol.items():
            per_symbol_accuracy[sym] = data.get("accuracy", 0.0)

        result = {
            "available": True,
            "score": round(score, 6),
            "total_signals": total_signals,
            "resolved_signals": resolved_signals,
            "resolution_rate": resolution_rate,
            "accuracy": accuracy,
            "accuracy_ci": {
                "lower": accuracy_ci.get("lower_ci", 0.0),
                "upper": accuracy_ci.get("upper_ci", 0.0)
            },
            "karma": karma_raw,
            "symbol_coverage": symbol_coverage,
            "per_symbol_accuracy": per_symbol_accuracy
        }
        return result


class CalibrationNormalizer:
    """Extract calibration metrics and compute a 0-1 dimension score."""

    def extract(self, manifest):
        cal = manifest.get("calibration")
        if not cal:
            return {"available": False, "score": None}

        ece = cal.get("ece", 1.0)
        brier = cal.get("brier_score", 1.0)
        reliability = cal.get("reliability", 1.0)
        populated_bins = cal.get("populated_bins", 0)
        total_bins = cal.get("total_bins", 10)

        ece_component = max(0.0, 1.0 - ece * 10)
        brier_component = max(0.0, 1.0 - brier * 2)
        reliability_component = max(0.0, 1.0 - reliability * 1000)
        bin_coverage_component = populated_bins / max(total_bins, 1)

        score = (0.35 * ece_component +
                 0.25 * brier_component +
                 0.25 * reliability_component +
                 0.15 * bin_coverage_component)
        score = max(0.0, min(1.0, score))

        result = {
            "available": True,
            "score": round(score, 6),
            "ece": ece,
            "mce": cal.get("mce", 0.0),
            "brier_score": brier,
            "reliability": reliability,
            "resolution_metric": cal.get("resolution", 0.0),
            "verdict": cal.get("verdict", "UNKNOWN"),
            "populated_bins": populated_bins
        }
        return result


class ForensicsNormalizer:
    """Extract forensics metrics and compute a 0-1 dimension score."""

    def extract(self, manifest):
        forn = manifest.get("forensics")
        if not forn:
            return {"available": False, "score": None}

        pass_rate = forn.get("overall_pass_rate", 0.0)
        fate_change_rate = forn.get("fate_change_rate", 1.0)
        p_value = forn.get("chi_squared_p_value", 0.0)

        pass_rate_component = pass_rate
        fate_rate_component = max(0.0, 1.0 - fate_change_rate * 2)
        independence_component = 1.0 if p_value >= 0.05 else p_value / 0.05

        score = (0.40 * pass_rate_component +
                 0.40 * fate_rate_component +
                 0.20 * independence_component)
        score = max(0.0, min(1.0, score))

        result = {
            "available": True,
            "score": round(score, 6),
            "fate_change_rate": fate_change_rate,
            "overall_pass_rate": pass_rate,
            "chi_squared_p_value": p_value,
            "failure_modes": forn.get("failure_modes", 0),
            "signals_traced": forn.get("total_signals_traced", 0)
        }
        return result


class TrustNormalizer:
    """Extract trust metrics and compute a 0-1 dimension score."""

    def extract(self, manifest):
        trust = manifest.get("trust")
        if not trust:
            return {"available": False, "score": None}

        composite = trust.get("composite_trust_score", 0.0)
        score = max(0.0, min(1.0, composite))

        sub_dims = {}
        for dim_name, dim_data in trust.get("dimensions", {}).items():
            sub_dims[dim_name] = {
                "score": dim_data.get("score", 0.0),
                "grade": dim_data.get("grade", "N/A"),
                "weight": dim_data.get("weight", 0.0)
            }

        result = {
            "available": True,
            "score": round(score, 6),
            "verdict": trust.get("verdict", "UNKNOWN"),
            "grade": trust.get("grade", "N/A"),
            "risk_factors": trust.get("risk_factors", 0),
            "sub_dimensions": sub_dims
        }
        return result


# ---------------------------------------------------------------------------
# 6. CoverageAnalyzer
# ---------------------------------------------------------------------------

class CoverageAnalyzer:
    """For each producer, check which dimensions have data."""

    DIMENSIONS = ["resolution", "calibration", "forensics", "trust"]

    def analyze(self, dimension_scores):
        """Given a dict of dimension->extracted_data, return coverage profile."""
        has = {}
        count = 0
        for dim in self.DIMENSIONS:
            avail = dimension_scores.get(dim, {}).get("available", False)
            has["has_" + dim] = avail
            if avail:
                count += 1
        missing = 4 - count
        penalty = 0.05 * missing
        return {
            "has_resolution": has["has_resolution"],
            "has_calibration": has["has_calibration"],
            "has_forensics": has["has_forensics"],
            "has_trust": has["has_trust"],
            "dimensions_available": count,
            "coverage_pct": round(count / 4.0 * 100, 1),
            "coverage_penalty": round(penalty, 4)
        }


# ---------------------------------------------------------------------------
# 7. DimensionScorer
# ---------------------------------------------------------------------------

class DimensionScorer:
    """Wrapper that calls all 4 normalizers."""

    def __init__(self):
        self.resolution_norm = ResolutionNormalizer()
        self.calibration_norm = CalibrationNormalizer()
        self.forensics_norm = ForensicsNormalizer()
        self.trust_norm = TrustNormalizer()
        self.coverage_analyzer = CoverageAnalyzer()

    def score(self, manifest):
        dims = {
            "resolution": self.resolution_norm.extract(manifest),
            "calibration": self.calibration_norm.extract(manifest),
            "forensics": self.forensics_norm.extract(manifest),
            "trust": self.trust_norm.extract(manifest),
        }
        coverage = self.coverage_analyzer.analyze(dims)
        return dims, coverage


# ---------------------------------------------------------------------------
# 8. ComparisonMatrixBuilder
# ---------------------------------------------------------------------------

class ComparisonMatrixBuilder:
    """Build NxD matrix with score/grade/rank_in_dimension for each cell."""

    DIMENSIONS = ["resolution", "calibration", "forensics", "trust"]

    def build(self, producer_scores):
        """
        producer_scores: list of (producer_id, dims_dict) tuples
        Returns matrix dict.
        """
        dim_list = list(self.DIMENSIONS)
        prod_ids = [ps[0] for ps in producer_scores]

        cells = {}
        for dim in dim_list:
            # Collect scores for ranking within dimension
            scored = []
            for pid, dims in producer_scores:
                s = dims[dim].get("score")
                scored.append((pid, s))

            # Rank: highest score = rank 1, nulls get null rank
            valid = [(pid, s) for pid, s in scored if s is not None]
            valid.sort(key=lambda x: -x[1])
            rank_map = {}
            for i, (pid, s) in enumerate(valid):
                rank_map[pid] = i + 1

            dim_cells = {}
            for pid, dims in producer_scores:
                s = dims[dim].get("score")
                dim_cells[pid] = {
                    "score": round(s, 6) if s is not None else None,
                    "grade": score_to_grade(s),
                    "rank_in_dimension": rank_map.get(pid),
                    "detail": self._detail(dim, dims[dim])
                }
            cells[dim] = dim_cells

        return {
            "dimensions": dim_list,
            "producers": prod_ids,
            "cells": cells
        }

    @staticmethod
    def _detail(dim, data):
        if not data.get("available"):
            return "Dimension data not available"
        if dim == "resolution":
            return "accuracy={}, resolution_rate={}, karma={}".format(
                data.get("accuracy", "?"), data.get("resolution_rate", "?"), data.get("karma", "?"))
        if dim == "calibration":
            return "ECE={}, Brier={}, reliability={}".format(
                data.get("ece", "?"), data.get("brier_score", "?"), data.get("reliability", "?"))
        if dim == "forensics":
            return "pass_rate={}, fate_change_rate={}, chi2_p={}".format(
                data.get("overall_pass_rate", "?"), data.get("fate_change_rate", "?"),
                data.get("chi_squared_p_value", "?"))
        if dim == "trust":
            return "composite={}, verdict={}, risk_factors={}".format(
                data.get("score", "?"), data.get("verdict", "?"), data.get("risk_factors", "?"))
        return ""


# ---------------------------------------------------------------------------
# 9. RankingEngine
# ---------------------------------------------------------------------------

class RankingEngine:
    """Weighted composite score with explicit tie-break rules."""

    DIMENSIONS = ["resolution", "calibration", "forensics", "trust"]
    DEFAULT_WEIGHTS = {
        "resolution": 0.30,
        "calibration": 0.25,
        "forensics": 0.25,
        "trust": 0.20
    }

    TIE_BREAK_RULES = [
        {"priority": 1, "rule": "higher_composite", "description": "Higher composite score wins"},
        {"priority": 2, "rule": "higher_resolution", "description": "If tied within 0.001, higher resolution score wins"},
        {"priority": 3, "rule": "higher_calibration", "description": "If still tied, higher calibration score wins"},
        {"priority": 4, "rule": "fewer_coverage_gaps", "description": "If still tied, fewer coverage gaps wins"},
        {"priority": 5, "rule": "alphabetical", "description": "If still tied, alphabetical producer_id"}
    ]

    def __init__(self, weights=None):
        self.weights = weights or dict(self.DEFAULT_WEIGHTS)

    def compute_composite(self, dims, coverage):
        """Compute weighted composite score for a single producer."""
        available_weight = 0.0
        weighted_sum = 0.0
        dim_scores = {}

        for dim in self.DIMENSIONS:
            score = dims[dim].get("score")
            if score is not None:
                dim_scores[dim] = score
                available_weight += self.weights[dim]
            else:
                dim_scores[dim] = None

        if available_weight == 0:
            return 0.0, dim_scores

        # Redistribute weights proportionally
        for dim in self.DIMENSIONS:
            score = dims[dim].get("score")
            if score is not None:
                redistributed_weight = self.weights[dim] / available_weight
                weighted_sum += redistributed_weight * score

        penalty = coverage.get("coverage_penalty", 0.0)
        composite = weighted_sum * (1.0 - penalty)
        return round(composite, 6), dim_scores

    def rank(self, producer_data):
        """
        producer_data: list of (producer_id, dims, coverage) tuples
        Returns list of ranking_entry dicts sorted by rank.
        """
        entries = []
        for pid, dims, coverage in producer_data:
            composite, dim_scores = self.compute_composite(dims, coverage)
            missing = 4 - coverage.get("dimensions_available", 4)
            entries.append({
                "producer_id": pid,
                "composite_score": composite,
                "dimension_scores": {k: round(v, 6) if v is not None else None for k, v in dim_scores.items()},
                "coverage_penalty_applied": coverage.get("coverage_penalty", 0.0),
                "_missing": missing,
                "_dims": dims,
            })

        # Sort with tie-break rules
        def sort_key(e):
            res_score = e["_dims"]["resolution"].get("score") or 0.0
            cal_score = e["_dims"]["calibration"].get("score") or 0.0
            return (
                -e["composite_score"],
                -res_score,
                -cal_score,
                e["_missing"],
                e["producer_id"]
            )

        entries.sort(key=sort_key)

        results = []
        for i, e in enumerate(entries):
            tie_broken_by = self._determine_tie_break(i, entries)
            results.append({
                "rank": i + 1,
                "producer_id": e["producer_id"],
                "composite_score": e["composite_score"],
                "dimension_scores": e["dimension_scores"],
                "coverage_penalty_applied": e["coverage_penalty_applied"],
                "tie_broken_by": tie_broken_by
            })

        return results

    def _determine_tie_break(self, idx, entries):
        """Determine which tie-break rule (if any) was used."""
        if idx == 0:
            return None
        prev = entries[idx - 1]
        curr = entries[idx]
        if abs(prev["composite_score"] - curr["composite_score"]) > 0.001:
            return None  # No tie
        # They are tied — figure out which rule broke it
        prev_res = prev["_dims"]["resolution"].get("score") or 0.0
        curr_res = curr["_dims"]["resolution"].get("score") or 0.0
        if abs(prev_res - curr_res) > 0.0001:
            return "higher_resolution"
        prev_cal = prev["_dims"]["calibration"].get("score") or 0.0
        curr_cal = curr["_dims"]["calibration"].get("score") or 0.0
        if abs(prev_cal - curr_cal) > 0.0001:
            return "higher_calibration"
        if prev["_missing"] != curr["_missing"]:
            return "fewer_coverage_gaps"
        return "alphabetical"


# ---------------------------------------------------------------------------
# 10. RankStabilityAnalyzer
# ---------------------------------------------------------------------------

class RankStabilityAnalyzer:
    """Perturb weights by +/-5%, check if rankings change."""

    DIMENSIONS = ["resolution", "calibration", "forensics", "trust"]

    def analyze(self, producer_data, base_weights, base_rankings):
        """Run perturbation analysis."""
        base_order = [r["producer_id"] for r in base_rankings]
        swap_count = 0
        perturbation_count = 0

        # For each dimension, perturb by +5%, -5%, +10%, -10%
        for dim in self.DIMENSIONS:
            for delta in [0.05, -0.05, 0.10, -0.10]:
                perturbed = dict(base_weights)
                perturbed[dim] = max(0.0, perturbed[dim] + delta)
                # Renormalize to sum to 1.0
                total = sum(perturbed.values())
                if total > 0:
                    perturbed = {k: v / total for k, v in perturbed.items()}

                engine = RankingEngine(perturbed)
                perturbed_rankings = engine.rank(producer_data)
                perturbed_order = [r["producer_id"] for r in perturbed_rankings]
                perturbation_count += 1

                if perturbed_order != base_order:
                    swap_count += 1

        stable = swap_count == 0
        return {
            "method": "weight_perturbation_plus_minus_5_and_10pct",
            "perturbations": perturbation_count,
            "stable": stable,
            "swap_count": swap_count,
            "detail": "Rankings {} across {} perturbations ({} swaps)".format(
                "stable" if stable else "unstable", perturbation_count, swap_count)
        }


# ---------------------------------------------------------------------------
# 11. StrengthWeaknessIdentifier
# ---------------------------------------------------------------------------

class StrengthWeaknessIdentifier:
    """Identify top strengths and weaknesses per producer."""

    METRICS = {
        "resolution": [
            ("accuracy", "resolution", "accuracy", True),
            ("resolution_rate", "resolution", "resolution_rate", True),
            ("karma", "resolution", "karma", True),
            ("total_signals", "resolution", "total_signals", True),
        ],
        "calibration": [
            ("ece", "calibration", "ece", False),
            ("brier_score", "calibration", "brier_score", False),
            ("reliability", "calibration", "reliability", False),
            ("populated_bins", "calibration", "populated_bins", True),
        ],
        "forensics": [
            ("overall_pass_rate", "forensics", "overall_pass_rate", True),
            ("fate_change_rate", "forensics", "fate_change_rate", False),
            ("chi_squared_p_value", "forensics", "chi_squared_p_value", True),
        ],
        "trust": [
            ("composite_trust_score", "trust", "score", True),
            ("risk_factors", "trust", "risk_factors", False),
        ],
    }

    def identify(self, all_producer_dims):
        """
        all_producer_dims: list of (producer_id, dims_dict) tuples
        Returns dict of producer_id -> (strengths, weaknesses)
        """
        n = len(all_producer_dims)
        results = {}

        # Collect all metric values across producers
        metric_values = {}  # (dim, metric) -> [(pid, value)]
        for pid, dims in all_producer_dims:
            for dim_name, metrics in self.METRICS.items():
                for metric_label, dim_key, field, higher_is_better in metrics:
                    dim_data = dims.get(dim_key, {})
                    if not dim_data.get("available", False):
                        continue
                    val = dim_data.get(field)
                    if val is not None:
                        key = (dim_name, metric_label)
                        if key not in metric_values:
                            metric_values[key] = []
                        metric_values[key].append((pid, val))

        for pid, dims in all_producer_dims:
            all_metrics = []  # (deviation_from_best, dim, metric, value, higher_is_better, relative_rank)

            for dim_name, metrics in self.METRICS.items():
                for metric_label, dim_key, field, higher_is_better in metrics:
                    dim_data = dims.get(dim_key, {})
                    if not dim_data.get("available", False):
                        continue
                    val = dim_data.get(field)
                    if val is None:
                        continue

                    key = (dim_name, metric_label)
                    values_list = metric_values.get(key, [])
                    all_vals = [v for _, v in values_list]

                    if len(all_vals) <= 1:
                        relative_rank = "ONLY"
                    else:
                        if higher_is_better:
                            best = max(all_vals)
                            worst = min(all_vals)
                        else:
                            best = min(all_vals)
                            worst = max(all_vals)

                        if val == best and val == worst:
                            relative_rank = "TIED"
                        elif val == best:
                            relative_rank = "BEST"
                        elif val == worst:
                            relative_rank = "WORST"
                        else:
                            relative_rank = "TIED"

                    # Compute how good this metric is (normalized 0-1)
                    if len(all_vals) > 1:
                        range_val = max(all_vals) - min(all_vals)
                        if range_val > 0:
                            if higher_is_better:
                                goodness = (val - min(all_vals)) / range_val
                            else:
                                goodness = (max(all_vals) - val) / range_val
                        else:
                            goodness = 0.5
                    else:
                        goodness = 0.5

                    all_metrics.append((goodness, dim_name, metric_label, val, higher_is_better, relative_rank))

            # Sort by goodness descending for strengths
            all_metrics.sort(key=lambda x: -x[0])
            strengths = []
            for goodness, dim, metric, val, hib, rr in all_metrics[:3]:
                interp = self._interpret(dim, metric, val, hib, rr)
                strengths.append({
                    "dimension": dim,
                    "metric": metric,
                    "value": val,
                    "interpretation": interp,
                    "relative_rank": rr
                })

            # Sort by goodness ascending for weaknesses
            all_metrics.sort(key=lambda x: x[0])
            weaknesses = []
            for goodness, dim, metric, val, hib, rr in all_metrics[:3]:
                interp = self._interpret_weakness(dim, metric, val, hib, rr)
                weaknesses.append({
                    "dimension": dim,
                    "metric": metric,
                    "value": val,
                    "interpretation": interp,
                    "relative_rank": rr
                })

            results[pid] = (strengths, weaknesses)

        return results

    @staticmethod
    def _interpret(dim, metric, val, higher_is_better, relative_rank):
        direction = "higher is better" if higher_is_better else "lower is better"
        return "{} {} = {} ({}, rank: {})".format(dim, metric, val, direction, relative_rank)

    @staticmethod
    def _interpret_weakness(dim, metric, val, higher_is_better, relative_rank):
        direction = "higher is better" if higher_is_better else "lower is better"
        return "{} {} = {} ({}, rank: {})".format(dim, metric, val, direction, relative_rank)


# ---------------------------------------------------------------------------
# 12. CoverageGapDetector
# ---------------------------------------------------------------------------

class CoverageGapDetector:
    """Identify coverage gaps across producers."""

    DIMENSIONS = ["resolution", "calibration", "forensics", "trust"]

    def detect(self, all_producer_data, all_manifests):
        """
        all_producer_data: list of (producer_id, dims, coverage, manifest)
        Returns (symbol_union, symbol_intersection, coverage_gaps, dimension_availability)
        """
        all_symbols = []
        symbol_sets = []
        gaps = []

        for pid, dims, coverage, manifest in all_producer_data:
            # Check missing dimensions
            for dim in self.DIMENSIONS:
                if not dims[dim].get("available", False):
                    gaps.append({
                        "producer_id": pid,
                        "gap_type": "MISSING_DIMENSION",
                        "detail": "Producer {} is missing {} dimension data".format(pid, dim),
                        "severity": "HIGH"
                    })

            # Check symbol coverage
            res = manifest.get("resolution", {})
            symbols = res.get("symbol_coverage", [])
            symbol_sets.append(set(symbols))
            all_symbols.extend(symbols)

            # Check low volume
            total = res.get("total_signals", 0)
            if 0 < total < 500:
                gaps.append({
                    "producer_id": pid,
                    "gap_type": "LOW_VOLUME",
                    "detail": "Producer {} has only {} signals (threshold: 500)".format(pid, total),
                    "severity": "MEDIUM"
                })

            # Check stale data
            meta = manifest.get("metadata", {})
            last_signal = meta.get("last_signal")
            if last_signal:
                try:
                    last_dt = datetime.fromisoformat(last_signal.replace("Z", "+00:00"))
                    now = datetime.now(timezone.utc)
                    days_since = (now - last_dt).days
                    if days_since > 30:
                        gaps.append({
                            "producer_id": pid,
                            "gap_type": "STALE_DATA",
                            "detail": "Producer {} last signal was {} days ago (threshold: 30)".format(pid, days_since),
                            "severity": "HIGH"
                        })
                except (ValueError, TypeError):
                    pass

        # Compute symbol union/intersection
        if symbol_sets:
            union = sorted(set.union(*symbol_sets))
            intersection = sorted(set.intersection(*symbol_sets))
        else:
            union = []
            intersection = []

        # Check missing symbols per producer
        for pid, dims, coverage, manifest in all_producer_data:
            res = manifest.get("resolution", {})
            producer_symbols = set(res.get("symbol_coverage", []))
            missing_symbols = set(union) - producer_symbols
            for sym in sorted(missing_symbols):
                gaps.append({
                    "producer_id": pid,
                    "gap_type": "MISSING_SYMBOL",
                    "detail": "Producer {} does not cover symbol {}".format(pid, sym),
                    "severity": "LOW"
                })

        # Dimension availability matrix
        dim_avail = {}
        for dim in self.DIMENSIONS:
            dim_avail[dim] = {}
            for pid, dims, coverage, manifest in all_producer_data:
                dim_avail[dim][pid] = dims[dim].get("available", False)

        return union, intersection, gaps, dim_avail


# ---------------------------------------------------------------------------
# 13. AuditTrailBuilder
# ---------------------------------------------------------------------------

class AuditTrailBuilder:
    """Log each step of the comparison process."""

    def __init__(self):
        self.entries = []
        self._step = 0

    def log(self, producer_id, action, source_hash, source_url=None, detail=""):
        self._step += 1
        self.entries.append({
            "step": self._step,
            "producer_id": producer_id,
            "action": action,
            "source_hash": source_hash,
            "source_url": source_url,
            "timestamp": _now_iso(),
            "detail": detail
        })

    def get_entries(self):
        return list(self.entries)


# ---------------------------------------------------------------------------
# 14. HashChainBuilder
# ---------------------------------------------------------------------------

class HashChainBuilder:
    """SHA-256 content hash with zero-then-fill pattern."""

    @staticmethod
    def compute_content_hash(report):
        """Zero report_id, content_hash, report_hash, serialize, SHA-256, fill back."""
        report_copy = copy.deepcopy(report)

        # Zero the fields (standard zero-then-fill pattern)
        report_copy["meta"]["report_id"] = "CPC-000000000000"
        report_copy["meta"]["content_hash"] = "0" * 64
        report_copy["hash_chain"]["report_hash"] = "0" * 64

        raw = json.dumps(report_copy, indent=2, sort_keys=True).encode("utf-8")
        content_hash = hashlib.sha256(raw).hexdigest()
        return content_hash

    @staticmethod
    def build_chain(producer_manifests, previous_report_hash=None):
        """Build hash chain metadata."""
        producer_hashes = []
        for manifest in producer_manifests:
            pid = manifest.get("producer_id", "unknown")
            mhash = ProducerLoader.manifest_hash(manifest)
            producer_hashes.append({
                "producer_id": pid,
                "manifest_hash": mhash
            })

        chain_length = 1
        if previous_report_hash:
            # Attempt to extract chain length from previous report; default +1
            chain_length = 2  # Simplified: we just increment

        return {
            "algorithm": "SHA-256",
            "report_hash": "0" * 64,  # Filled after content hash
            "previous_report_hash": previous_report_hash,
            "chain_length": chain_length,
            "producer_hashes": producer_hashes
        }


# ---------------------------------------------------------------------------
# 15. LimitationGenerator
# ---------------------------------------------------------------------------

class LimitationGenerator:
    """Generate limitations with bias direction and magnitude."""

    LIMITATIONS = [
        {
            "id": "L01",
            "description": "Volume component in resolution scoring rewards producers with more signals, creating an advantage for long-running producers over newer entrants with potentially better accuracy.",
            "bias_direction": "FAVORS_HIGH_VOLUME",
            "bias_magnitude": "MODERATE"
        },
        {
            "id": "L02",
            "description": "Karma normalization (0.5 + min(karma*100, 0.5)) saturates quickly, compressing differences between producers with meaningfully different karma trajectories.",
            "bias_direction": "INDETERMINATE",
            "bias_magnitude": "LOW"
        },
        {
            "id": "L03",
            "description": "ECE scaling factor (1 - ECE*10) is aggressive: an ECE of 0.10 (typical for many calibrated models) scores zero, potentially undervaluing decent calibration.",
            "bias_direction": "FAVORS_LOW_VOLUME",
            "bias_magnitude": "MODERATE"
        },
        {
            "id": "L04",
            "description": "Trust dimension uses the raw composite_trust_score without decomposition, making it opaque which trust sub-dimensions drive cross-producer differences.",
            "bias_direction": "INDETERMINATE",
            "bias_magnitude": "LOW"
        },
        {
            "id": "L05",
            "description": "Coverage penalty of 0.05 per missing dimension is linear and may be too lenient; a producer missing 2 of 4 dimensions loses only 10% but has half the evaluation surface.",
            "bias_direction": "FAVORS_COVERAGE",
            "bias_magnitude": "MODERATE"
        },
        {
            "id": "L06",
            "description": "Chi-squared p-value threshold at 0.05 creates a cliff: p=0.049 gets 98% credit while p=0.051 gets 100%, despite negligible practical difference.",
            "bias_direction": "INDETERMINATE",
            "bias_magnitude": "LOW"
        },
        {
            "id": "L07",
            "description": "Rank stability analysis only perturbs weights by plus/minus 5 percent and does not test robustness to metric measurement noise or bootstrap resampling of underlying signals.",
            "bias_direction": "INDETERMINATE",
            "bias_magnitude": "MODERATE"
        },
        {
            "id": "L08",
            "description": "Strength/weakness identification uses relative ranking among the comparison set, which shifts depending on which producers are included, making results non-portable across runs.",
            "bias_direction": "INDETERMINATE",
            "bias_magnitude": "LOW"
        },
        {
            "id": "L09",
            "description": "Producers with fewer symbols but higher accuracy on those symbols can score higher than broad-coverage producers, since symbol_coverage only enters via the resolution dimension indirectly.",
            "bias_direction": "FAVORS_LOW_VOLUME",
            "bias_magnitude": "MODERATE"
        },
        {
            "id": "L10",
            "description": "Weight redistribution for missing dimensions can amplify a producers strong dimension if it is the only one available, creating artificial score inflation from partial data.",
            "bias_direction": "FAVORS_COVERAGE",
            "bias_magnitude": "HIGH"
        }
    ]

    def generate(self):
        return list(self.LIMITATIONS)


# ---------------------------------------------------------------------------
# 16. ComparisonReportBuilder (Orchestrator)
# ---------------------------------------------------------------------------

class ComparisonReportBuilder:
    """Chain all components, assemble the full report, compute content hash."""

    GENERATOR_VERSION = "1.0.0"
    SCHEMA_VERSION = "1.0.0"

    def __init__(self, weights=None, previous_report_path=None):
        self.weights = weights
        self.previous_report_path = previous_report_path
        self.loader = ProducerLoader()
        self.scorer = DimensionScorer()
        self.matrix_builder = ComparisonMatrixBuilder()
        self.ranking_engine = RankingEngine(weights)
        self.stability_analyzer = RankStabilityAnalyzer()
        self.sw_identifier = StrengthWeaknessIdentifier()
        self.gap_detector = CoverageGapDetector()
        self.audit = AuditTrailBuilder()
        self.hash_builder = HashChainBuilder()
        self.limitation_gen = LimitationGenerator()

    def build_from_registry(self, registry_path):
        self.loader.load_from_registry(registry_path)
        return self._build()

    def build_from_files(self, file_paths):
        self.loader.load_from_files(file_paths)
        return self._build()

    def _build(self):
        manifests = self.loader.manifests

        # Step 1: Score each producer
        producer_scores = []  # (pid, dims, coverage, manifest)
        for manifest in manifests:
            pid = manifest["producer_id"]
            mhash = ProducerLoader.manifest_hash(manifest)

            self.audit.log(pid, "manifest_ingested", mhash,
                           source_url=manifest.get("_registry_url"),
                           detail="Loaded manifest from {}".format(manifest.get("_manifest_path", "unknown")))

            dims, coverage = self.scorer.score(manifest)

            self.audit.log(pid, "dimensions_extracted", mhash,
                           detail="Extracted {} dimensions (available: {})".format(
                               4, coverage["dimensions_available"]))

            self.audit.log(pid, "scoring_completed", mhash,
                           detail="Resolution={}, Calibration={}, Forensics={}, Trust={}".format(
                               dims["resolution"].get("score"),
                               dims["calibration"].get("score"),
                               dims["forensics"].get("score"),
                               dims["trust"].get("score")))

            producer_scores.append((pid, dims, coverage, manifest))

        # Step 2: Identify strengths and weaknesses
        all_dims = [(pid, dims) for pid, dims, _, _ in producer_scores]
        sw_results = self.sw_identifier.identify(all_dims)

        # Step 3: Compute rankings
        rank_data = [(pid, dims, cov) for pid, dims, cov, _ in producer_scores]
        rankings = self.ranking_engine.rank(rank_data)

        for r in rankings:
            self.audit.log(r["producer_id"], "ranking_assigned",
                           ProducerLoader.manifest_hash(
                               next(m for m in manifests if m["producer_id"] == r["producer_id"])),
                           detail="Rank {} with composite score {}".format(r["rank"], r["composite_score"]))

        # Step 4: Build comparison matrix
        matrix_data = [(pid, dims) for pid, dims, _, _ in producer_scores]
        matrix = self.matrix_builder.build(matrix_data)

        # Step 5: Stability analysis
        stability = self.stability_analyzer.analyze(
            rank_data, self.ranking_engine.weights, rankings)

        # Step 6: Coverage gap detection
        sym_union, sym_inter, gaps, dim_avail = self.gap_detector.detect(producer_scores, manifests)

        # Step 7: Build producer profiles
        producers_list = []
        for pid, dims, coverage, manifest in producer_scores:
            mhash = ProducerLoader.manifest_hash(manifest)
            rank_entry = next(r for r in rankings if r["producer_id"] == pid)
            strengths, weaknesses = sw_results.get(pid, ([], []))

            profile = {
                "producer_id": pid,
                "display_name": manifest.get("display_name", pid),
                "source": {
                    "manifest_path": manifest.get("_manifest_path", ""),
                    "registry_url": manifest.get("_registry_url"),
                    "proof_surface_url": manifest.get("_proof_surface_url"),
                    "proof_surface_hash": manifest.get("proof_surface_hash", ""),
                    "ingested_at": _now_iso()
                },
                "dimensions": dims,
                "coverage": coverage,
                "composite_score": rank_entry["composite_score"],
                "rank": rank_entry["rank"],
                "strengths": strengths,
                "weaknesses": weaknesses
            }
            producers_list.append(profile)

        # Sort producers by rank for output
        producers_list.sort(key=lambda p: p["rank"])

        # Step 8: Determine comparison mode and dimensions evaluated
        all_dims_available = set()
        for _, dims, _, _ in producer_scores:
            for d in ["resolution", "calibration", "forensics", "trust"]:
                if dims[d].get("available"):
                    all_dims_available.add(d)
        dims_evaluated = sorted(all_dims_available)
        mode = "FULL" if len(dims_evaluated) == 4 else "PARTIAL"

        # Step 9: Hash chain
        prev_hash = None
        prev_chain_length = 0
        if self.previous_report_path:
            try:
                with open(self.previous_report_path, "r") as f:
                    prev_report = json.load(f)
                prev_hash = prev_report.get("hash_chain", {}).get("report_hash")
                prev_chain_length = prev_report.get("hash_chain", {}).get("chain_length", 0)
            except (FileNotFoundError, json.JSONDecodeError, KeyError):
                pass

        hash_chain = self.hash_builder.build_chain(manifests, prev_hash)
        if prev_chain_length > 0:
            hash_chain["chain_length"] = prev_chain_length + 1

        # Step 10: Assemble report (with placeholder hashes)
        report = {
            "schema_version": self.SCHEMA_VERSION,
            "meta": {
                "report_id": "CPC-000000000000",
                "generated_at": _now_iso(),
                "generator_version": self.GENERATOR_VERSION,
                "content_hash": "0" * 64,
                "total_producers": len(manifests),
                "discovery_registry_used": self.loader.registry_used,
                "comparison_mode": mode,
                "dimensions_evaluated": dims_evaluated
            },
            "producers": producers_list,
            "comparison_matrix": matrix,
            "ranking": {
                "method": "weighted_composite_with_coverage_penalty",
                "weights": dict(self.ranking_engine.weights),
                "tie_break_rules": RankingEngine.TIE_BREAK_RULES,
                "rankings": rankings,
                "rank_stability": stability
            },
            "coverage_analysis": {
                "symbol_union": sym_union,
                "symbol_intersection": sym_inter,
                "coverage_gaps": gaps,
                "dimension_availability": dim_avail
            },
            "audit_trail": self.audit.get_entries(),
            "hash_chain": hash_chain,
            "limitations": self.limitation_gen.generate()
        }

        # Step 11: Compute content hash (zero-then-fill)
        content_hash = self.hash_builder.compute_content_hash(report)
        report["meta"]["content_hash"] = content_hash
        report["meta"]["report_id"] = "CPC-" + content_hash[:12].upper()
        report["hash_chain"]["report_hash"] = content_hash

        return report


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def format_summary(report):
    """Format one-line summary."""
    meta = report["meta"]
    rankings = report["ranking"]["rankings"]
    gaps = report["coverage_analysis"]["coverage_gaps"]

    parts = ["[{}]".format(meta["report_id"])]
    parts.append("{} producers".format(meta["total_producers"]))
    for r in rankings:
        parts.append("rank {}: {} ({})".format(r["rank"], r["producer_id"],
                                                 round(r["composite_score"], 4)))
    parts.append("mode: {}".format(meta["comparison_mode"]))
    parts.append("{} coverage gaps".format(len(gaps)))
    return " | ".join(parts)


def main():
    parser = argparse.ArgumentParser(
        description="Cross-Producer Comparison Framework")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--registry", type=str,
                       help="Path to discovery registry JSON")
    group.add_argument("--producers", nargs="+", type=str,
                       help="Paths to individual producer manifest files")
    parser.add_argument("-o", "--output", type=str, required=True,
                        help="Output report JSON path")
    parser.add_argument("--previous-report", type=str, default=None,
                        help="Previous report for hash chain linking")
    parser.add_argument("--weights", type=str, default=None,
                        help="JSON string of dimension weights")
    parser.add_argument("--summary", action="store_true",
                        help="Print one-line summary")

    args = parser.parse_args()

    # Parse weights if provided
    weights = None
    if args.weights:
        try:
            weights = json.loads(args.weights)
        except json.JSONDecodeError:
            print("ERROR: Invalid JSON for --weights", file=sys.stderr)
            sys.exit(1)

    builder = ComparisonReportBuilder(
        weights=weights,
        previous_report_path=args.previous_report
    )

    if args.registry:
        report = builder.build_from_registry(args.registry)
    else:
        report = builder.build_from_files(args.producers)

    # Write output
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2, sort_keys=False)

    if args.summary:
        print(format_summary(report))
    else:
        print(format_summary(report))

    return 0


if __name__ == "__main__":
    sys.exit(main())
