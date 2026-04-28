#!/usr/bin/env python3
"""
Zero-trust verifier for cross-producer comparison reports.

Validates structure, types, enums, cross-references, hash chains,
ranking logic, and coverage analysis against comparison_schema.json.

Usage:
    python3 verify_comparison.py comparison_report.json [--verbose]

Exit code 0 for Grade A-C (pass_rate >= 75%), exit code 1 for D-F.
"""

import copy
import hashlib
import json
import re
import sys
from datetime import datetime
from pathlib import Path

DIMENSIONS = ["resolution", "calibration", "forensics", "trust"]
VALID_GAP_TYPES = {"MISSING_DIMENSION", "MISSING_SYMBOL", "LOW_VOLUME", "STALE_DATA"}
VALID_BIAS_DIRECTIONS = {
    "FAVORS_HIGH_VOLUME", "FAVORS_LOW_VOLUME", "FAVORS_COVERAGE", "INDETERMINATE"
}
VALID_BIAS_MAGNITUDES = {"LOW", "MODERATE", "HIGH"}
VALID_GRADES = {"A", "B", "C", "D", "F", "N/A"}
VALID_RELATIVE_RANKS = {"BEST", "WORST", "TIED", "ONLY"}
VALID_COMPARISON_MODES = {"FULL", "PARTIAL"}
VALID_VERDICTS_TRUST = {
    "ADOPT", "ADOPT_WITH_CAVEATS", "WAIT", "AVOID"
}
VALID_GAP_SEVERITIES = {"HIGH", "MEDIUM", "LOW"}

REQUIRED_TOP_LEVEL = [
    "schema_version", "meta", "producers", "comparison_matrix",
    "ranking", "coverage_analysis", "audit_trail", "hash_chain", "limitations"
]

REQUIRED_META = [
    "report_id", "generated_at", "generator_version", "content_hash",
    "total_producers", "discovery_registry_used", "comparison_mode",
    "dimensions_evaluated"
]

REQUIRED_PRODUCER = [
    "producer_id", "display_name", "source", "dimensions",
    "coverage", "composite_score", "rank", "strengths", "weaknesses"
]

REQUIRED_SOURCE = ["manifest_path", "ingested_at", "proof_surface_hash"]

REQUIRED_COVERAGE = [
    "has_resolution", "has_calibration", "has_forensics", "has_trust",
    "dimensions_available", "coverage_pct", "coverage_penalty"
]

REQUIRED_STRENGTH_WEAKNESS = ["dimension", "metric", "value", "interpretation"]

REQUIRED_RANKING = [
    "method", "weights", "tie_break_rules", "rankings", "rank_stability"
]

REQUIRED_RANKING_ENTRY = [
    "rank", "producer_id", "composite_score", "dimension_scores",
    "coverage_penalty_applied", "tie_broken_by"
]

REQUIRED_AUDIT_ENTRY = [
    "step", "producer_id", "action", "source_hash", "timestamp"
]

REQUIRED_HASH_CHAIN = [
    "algorithm", "report_hash", "previous_report_hash",
    "chain_length", "producer_hashes"
]

REQUIRED_LIMITATION = ["id", "description", "bias_direction", "bias_magnitude"]

REQUIRED_COVERAGE_ANALYSIS = [
    "symbol_union", "symbol_intersection", "coverage_gaps",
    "dimension_availability"
]


class ComparisonVerifier:
    """Zero-trust verifier for cross-producer comparison reports."""

    def __init__(self, report, verbose=False):
        self.report = report
        self.verbose = verbose
        self.results = []
        self.category_counts = {}

    def _record(self, category, check_id, passed, detail=""):
        """Record a single verification check."""
        self.results.append({
            "category": category,
            "check_id": check_id,
            "passed": passed,
            "detail": detail
        })
        if category not in self.category_counts:
            self.category_counts[category] = {"passed": 0, "failed": 0, "total": 0}
        self.category_counts[category]["total"] += 1
        if passed:
            self.category_counts[category]["passed"] += 1
        else:
            self.category_counts[category]["failed"] += 1

    # ─── helpers ──────────────────────────────────────────────────────

    def _is_semver(self, s):
        return bool(re.match(r'^\d+\.\d+\.\d+$', s))

    def _is_hex64(self, s):
        return bool(re.match(r'^[a-f0-9]{64}$', s))

    def _is_iso_datetime(self, s):
        """Check if string is a valid ISO 8601 datetime."""
        try:
            # Handle Z suffix and timezone offsets
            if s.endswith('Z'):
                s = s[:-1] + '+00:00'
            datetime.fromisoformat(s)
            return True
        except (ValueError, TypeError):
            return False

    def _is_cpc_id(self, s):
        return bool(re.match(r'^CPC-[A-F0-9]{12}$', s))

    def _is_limitation_id(self, s):
        return bool(re.match(r'^L\d{2}$', s))

    def _is_hex_hash(self, s):
        """Check if string is hex64 or short hex hash."""
        return bool(re.match(r'^[a-f0-9]+$', s)) and len(s) >= 7

    def _safe_get(self, obj, *keys, default=None):
        """Safely traverse nested dict keys."""
        current = obj
        for k in keys:
            if isinstance(current, dict) and k in current:
                current = current[k]
            else:
                return default
        return current

    def _get_producer_ids(self):
        """Extract producer IDs from producers array."""
        producers = self.report.get("producers", [])
        if not isinstance(producers, list):
            return []
        return [p.get("producer_id", "") for p in producers if isinstance(p, dict)]

    # ─── 1. structure ─────────────────────────────────────────────────

    def verify_structure(self):
        cat = "structure"
        r = self.report

        # Check all 9 required top-level fields present
        for field in REQUIRED_TOP_LEVEL:
            present = field in r
            self._record(cat, f"top_level_{field}_present", present,
                         f"'{field}' {'found' if present else 'MISSING'}")

        # Check types
        type_checks = {
            "schema_version": str,
            "meta": dict,
            "producers": list,
            "comparison_matrix": dict,
            "ranking": dict,
            "coverage_analysis": dict,
            "audit_trail": list,
            "hash_chain": dict,
            "limitations": list,
        }
        for field, expected_type in type_checks.items():
            if field in r:
                ok = isinstance(r[field], expected_type)
                self._record(cat, f"top_level_{field}_type", ok,
                             f"'{field}' is {type(r[field]).__name__}, expected {expected_type.__name__}")

        # No additional properties
        extra = set(r.keys()) - set(REQUIRED_TOP_LEVEL)
        self._record(cat, "no_additional_properties", len(extra) == 0,
                     f"Extra keys: {sorted(extra)}" if extra else "No extra keys")

    # ─── 2. version ───────────────────────────────────────────────────

    def verify_version(self):
        cat = "version"
        r = self.report

        sv = r.get("schema_version", "")
        ok = isinstance(sv, str) and self._is_semver(sv)
        self._record(cat, "schema_version_semver", ok,
                     f"schema_version='{sv}'")

        gv = self._safe_get(r, "meta", "generator_version", default="")
        ok = isinstance(gv, str) and self._is_semver(gv)
        self._record(cat, "generator_version_semver", ok,
                     f"generator_version='{gv}'")

    # ─── 3. meta ──────────────────────────────────────────────────────

    def verify_meta(self):
        cat = "meta"
        meta = self.report.get("meta", {})
        if not isinstance(meta, dict):
            self._record(cat, "meta_is_dict", False, "meta is not a dict")
            return

        # Required fields
        for field in REQUIRED_META:
            present = field in meta
            self._record(cat, f"meta_{field}_present", present,
                         f"'{field}' {'found' if present else 'MISSING'}")

        # report_id pattern
        rid = meta.get("report_id", "")
        self._record(cat, "report_id_pattern", self._is_cpc_id(rid),
                     f"report_id='{rid}'")

        # generated_at ISO
        ga = meta.get("generated_at", "")
        self._record(cat, "generated_at_iso", self._is_iso_datetime(ga),
                     f"generated_at='{ga}'")

        # content_hash hex64
        ch = meta.get("content_hash", "")
        self._record(cat, "content_hash_hex64", self._is_hex64(ch),
                     f"content_hash length={len(ch) if isinstance(ch, str) else 'N/A'}")

        # total_producers matches array
        tp = meta.get("total_producers", 0)
        producers = self.report.get("producers", [])
        producers_len = len(producers) if isinstance(producers, list) else 0
        self._record(cat, "total_producers_matches", tp == producers_len,
                     f"total_producers={tp}, actual={producers_len}")

        # discovery_registry_used boolean
        dru = meta.get("discovery_registry_used")
        self._record(cat, "discovery_registry_used_bool", isinstance(dru, bool),
                     f"discovery_registry_used={dru} (type={type(dru).__name__})")

        # comparison_mode enum
        cm = meta.get("comparison_mode", "")
        self._record(cat, "comparison_mode_valid", cm in VALID_COMPARISON_MODES,
                     f"comparison_mode='{cm}'")

        # dimensions_evaluated valid
        de = meta.get("dimensions_evaluated", [])
        if isinstance(de, list):
            all_valid = all(d in DIMENSIONS for d in de)
            self._record(cat, "dimensions_evaluated_valid", all_valid,
                         f"dimensions_evaluated={de}")
        else:
            self._record(cat, "dimensions_evaluated_valid", False,
                         "dimensions_evaluated is not a list")

        # No additional properties in meta
        allowed_meta = set(REQUIRED_META)
        extra = set(meta.keys()) - allowed_meta
        self._record(cat, "meta_no_extra_keys", len(extra) == 0,
                     f"Extra meta keys: {sorted(extra)}" if extra else "No extra meta keys")

    # ─── 4. producer_structure ────────────────────────────────────────

    def verify_producer_structure(self):
        cat = "producer_structure"
        producers = self.report.get("producers", [])
        if not isinstance(producers, list):
            self._record(cat, "producers_is_list", False, "producers is not a list")
            return

        self._record(cat, "producers_non_empty", len(producers) > 0,
                     f"producers count={len(producers)}")

        for i, p in enumerate(producers):
            pid = p.get("producer_id", f"producer_{i}")
            prefix = f"p{i}_{pid}"

            if not isinstance(p, dict):
                self._record(cat, f"{prefix}_is_dict", False, "not a dict")
                continue

            # 9 required fields
            for field in REQUIRED_PRODUCER:
                present = field in p
                self._record(cat, f"{prefix}_{field}_present", present,
                             f"'{field}' {'found' if present else 'MISSING'}")

            # producer_id non-empty
            pid_val = p.get("producer_id", "")
            self._record(cat, f"{prefix}_producer_id_nonempty",
                         isinstance(pid_val, str) and len(pid_val) > 0,
                         f"producer_id='{pid_val}'")

            # display_name non-empty
            dn = p.get("display_name", "")
            self._record(cat, f"{prefix}_display_name_nonempty",
                         isinstance(dn, str) and len(dn) > 0,
                         f"display_name='{dn}'")

            # source required fields
            src = p.get("source", {})
            if isinstance(src, dict):
                for sf in REQUIRED_SOURCE:
                    present = sf in src
                    self._record(cat, f"{prefix}_source_{sf}_present", present,
                                 f"source.{sf} {'found' if present else 'MISSING'}")
            else:
                self._record(cat, f"{prefix}_source_is_dict", False,
                             "source is not a dict")

            # dimensions has all 4 keys
            dims = p.get("dimensions", {})
            if isinstance(dims, dict):
                for d in DIMENSIONS:
                    present = d in dims
                    self._record(cat, f"{prefix}_dim_{d}_present", present,
                                 f"dimensions.{d} {'found' if present else 'MISSING'}")
            else:
                self._record(cat, f"{prefix}_dimensions_is_dict", False,
                             "dimensions is not a dict")

            # coverage required fields
            cov = p.get("coverage", {})
            if isinstance(cov, dict):
                for cf in REQUIRED_COVERAGE:
                    present = cf in cov
                    self._record(cat, f"{prefix}_coverage_{cf}_present", present,
                                 f"coverage.{cf} {'found' if present else 'MISSING'}")
            else:
                self._record(cat, f"{prefix}_coverage_is_dict", False,
                             "coverage is not a dict")

            # composite_score type
            cs = p.get("composite_score")
            self._record(cat, f"{prefix}_composite_score_type",
                         isinstance(cs, (int, float)),
                         f"composite_score={cs}")

            # rank type
            rk = p.get("rank")
            self._record(cat, f"{prefix}_rank_type",
                         isinstance(rk, int),
                         f"rank={rk}")

    # ─── 5. producer_dimensions ───────────────────────────────────────

    def verify_producer_dimensions(self):
        cat = "producer_dimensions"
        producers = self.report.get("producers", [])
        if not isinstance(producers, list):
            return

        for i, p in enumerate(producers):
            if not isinstance(p, dict):
                continue
            pid = p.get("producer_id", f"producer_{i}")
            prefix = f"p{i}_{pid}"
            dims = p.get("dimensions", {})
            if not isinstance(dims, dict):
                continue

            for d in DIMENSIONS:
                dim = dims.get(d, {})
                if not isinstance(dim, dict):
                    self._record(cat, f"{prefix}_{d}_is_dict", False,
                                 f"dimensions.{d} is not a dict")
                    continue

                # available boolean
                avail = dim.get("available")
                self._record(cat, f"{prefix}_{d}_available_bool",
                             isinstance(avail, bool),
                             f"{d}.available={avail}")

                # score 0-1 or null
                score = dim.get("score")
                score_valid = (
                    score is None or
                    (isinstance(score, (int, float)) and 0 <= score <= 1)
                )
                self._record(cat, f"{prefix}_{d}_score_range", score_valid,
                             f"{d}.score={score}")

                # If available=true then score not null
                if avail is True:
                    self._record(cat, f"{prefix}_{d}_avail_score_notnull",
                                 score is not None,
                                 f"{d}: available=True, score={'not null' if score is not None else 'NULL'}")

                # If available=false then score=null
                if avail is False:
                    self._record(cat, f"{prefix}_{d}_unavail_score_null",
                                 score is None,
                                 f"{d}: available=False, score={'null' if score is None else score}")

                # Dimension-specific extras
                if d == "resolution":
                    for extra_key in ["total_signals", "accuracy", "karma", "symbol_coverage"]:
                        if avail and extra_key in dim:
                            val = dim[extra_key]
                            if extra_key == "total_signals":
                                self._record(cat, f"{prefix}_{d}_{extra_key}_int",
                                             isinstance(val, int),
                                             f"{d}.{extra_key}={val}")
                            elif extra_key == "accuracy":
                                self._record(cat, f"{prefix}_{d}_{extra_key}_numeric",
                                             isinstance(val, (int, float)),
                                             f"{d}.{extra_key}={val}")
                            elif extra_key == "karma":
                                self._record(cat, f"{prefix}_{d}_{extra_key}_numeric",
                                             isinstance(val, (int, float)),
                                             f"{d}.{extra_key}={val}")
                            elif extra_key == "symbol_coverage":
                                self._record(cat, f"{prefix}_{d}_{extra_key}_list",
                                             isinstance(val, list),
                                             f"{d}.{extra_key}={val}")

                elif d == "calibration":
                    for extra_key in ["ece", "brier"]:
                        if avail and extra_key in dim:
                            val = dim[extra_key]
                            self._record(cat, f"{prefix}_{d}_{extra_key}_numeric",
                                         isinstance(val, (int, float)),
                                         f"{d}.{extra_key}={val}")

                elif d == "forensics":
                    if avail and "fate_change_rate" in dim:
                        val = dim["fate_change_rate"]
                        self._record(cat, f"{prefix}_{d}_fate_change_rate_numeric",
                                     isinstance(val, (int, float)),
                                     f"{d}.fate_change_rate={val}")

                elif d == "trust":
                    if avail and "verdict" in dim:
                        val = dim["verdict"]
                        self._record(cat, f"{prefix}_{d}_verdict_str",
                                     isinstance(val, str),
                                     f"{d}.verdict='{val}'")
                    if avail and "grade" in dim:
                        val = dim["grade"]
                        self._record(cat, f"{prefix}_{d}_grade_valid",
                                     val in VALID_GRADES,
                                     f"{d}.grade='{val}'")

    # ─── 6. producer_coverage ─────────────────────────────────────────

    def verify_producer_coverage(self):
        cat = "producer_coverage"
        producers = self.report.get("producers", [])
        if not isinstance(producers, list):
            return

        for i, p in enumerate(producers):
            if not isinstance(p, dict):
                continue
            pid = p.get("producer_id", f"producer_{i}")
            prefix = f"p{i}_{pid}"
            dims = p.get("dimensions", {})
            cov = p.get("coverage", {})
            if not isinstance(dims, dict) or not isinstance(cov, dict):
                continue

            # has_X matches dimension available
            for d in DIMENSIONS:
                has_key = f"has_{d}"
                has_val = cov.get(has_key)
                dim_avail = self._safe_get(dims, d, "available", default=None)
                self._record(cat, f"{prefix}_{has_key}_matches_avail",
                             has_val == dim_avail,
                             f"coverage.{has_key}={has_val}, dimensions.{d}.available={dim_avail}")

            # dimensions_available count correct
            expected_avail = sum(
                1 for d in DIMENSIONS
                if self._safe_get(dims, d, "available", default=False)
            )
            actual_avail = cov.get("dimensions_available", -1)
            self._record(cat, f"{prefix}_dimensions_available_count",
                         actual_avail == expected_avail,
                         f"dimensions_available={actual_avail}, expected={expected_avail}")

            # coverage_pct = dimensions_available / 4 * 100
            expected_pct = expected_avail / 4.0 * 100.0
            actual_pct = cov.get("coverage_pct", -1)
            self._record(cat, f"{prefix}_coverage_pct",
                         abs(actual_pct - expected_pct) < 0.01,
                         f"coverage_pct={actual_pct}, expected={expected_pct}")

            # coverage_penalty = 0.05 * missing
            missing = 4 - expected_avail
            expected_penalty = 0.05 * missing
            actual_penalty = cov.get("coverage_penalty", -1)
            self._record(cat, f"{prefix}_coverage_penalty",
                         abs(actual_penalty - expected_penalty) < 0.001,
                         f"coverage_penalty={actual_penalty}, expected={expected_penalty}")

    # ─── 7. producer_strengths_weaknesses ─────────────────────────────

    def verify_producer_strengths_weaknesses(self):
        cat = "producer_strengths_weaknesses"
        producers = self.report.get("producers", [])
        if not isinstance(producers, list):
            return

        for i, p in enumerate(producers):
            if not isinstance(p, dict):
                continue
            pid = p.get("producer_id", f"producer_{i}")
            prefix = f"p{i}_{pid}"

            strengths = p.get("strengths", [])
            weaknesses = p.get("weaknesses", [])

            s_count = len(strengths) if isinstance(strengths, list) else 0
            w_count = len(weaknesses) if isinstance(weaknesses, list) else 0

            # At least 1 strength OR weakness
            self._record(cat, f"{prefix}_has_sw",
                         s_count + w_count >= 1,
                         f"strengths={s_count}, weaknesses={w_count}")

            # Validate each strength
            for j, sw in enumerate(strengths if isinstance(strengths, list) else []):
                sw_prefix = f"{prefix}_str{j}"
                if not isinstance(sw, dict):
                    self._record(cat, f"{sw_prefix}_is_dict", False, "not a dict")
                    continue
                for rf in REQUIRED_STRENGTH_WEAKNESS:
                    present = rf in sw
                    self._record(cat, f"{sw_prefix}_{rf}_present", present,
                                 f"strength[{j}].{rf} {'found' if present else 'MISSING'}")
                # relative_rank valid enum (if present)
                if "relative_rank" in sw:
                    rr = sw["relative_rank"]
                    self._record(cat, f"{sw_prefix}_relative_rank_valid",
                                 rr in VALID_RELATIVE_RANKS,
                                 f"relative_rank='{rr}'")

            # Validate each weakness
            for j, sw in enumerate(weaknesses if isinstance(weaknesses, list) else []):
                sw_prefix = f"{prefix}_wk{j}"
                if not isinstance(sw, dict):
                    self._record(cat, f"{sw_prefix}_is_dict", False, "not a dict")
                    continue
                for rf in REQUIRED_STRENGTH_WEAKNESS:
                    present = rf in sw
                    self._record(cat, f"{sw_prefix}_{rf}_present", present,
                                 f"weakness[{j}].{rf} {'found' if present else 'MISSING'}")
                if "relative_rank" in sw:
                    rr = sw["relative_rank"]
                    self._record(cat, f"{sw_prefix}_relative_rank_valid",
                                 rr in VALID_RELATIVE_RANKS,
                                 f"relative_rank='{rr}'")

    # ─── 8. comparison_matrix_structure ───────────────────────────────

    def verify_comparison_matrix_structure(self):
        cat = "comparison_matrix_structure"
        matrix = self.report.get("comparison_matrix", {})
        if not isinstance(matrix, dict):
            self._record(cat, "matrix_is_dict", False, "comparison_matrix is not a dict")
            return

        # dimensions array non-empty
        mat_dims = matrix.get("dimensions", [])
        self._record(cat, "dimensions_non_empty",
                     isinstance(mat_dims, list) and len(mat_dims) > 0,
                     f"dimensions count={len(mat_dims) if isinstance(mat_dims, list) else 'N/A'}")

        # producers array matches producer_ids
        mat_prods = matrix.get("producers", [])
        known_ids = self._get_producer_ids()
        self._record(cat, "producers_match",
                     sorted(mat_prods) == sorted(known_ids) if isinstance(mat_prods, list) else False,
                     f"matrix producers={sorted(mat_prods) if isinstance(mat_prods, list) else 'N/A'}, "
                     f"known={sorted(known_ids)}")

        # cells keys match dimensions
        cells = matrix.get("cells", {})
        if isinstance(cells, dict) and isinstance(mat_dims, list):
            cells_keys = set(cells.keys())
            dims_set = set(mat_dims)
            self._record(cat, "cells_keys_match_dims",
                         cells_keys == dims_set,
                         f"cells keys={sorted(cells_keys)}, dims={sorted(dims_set)}")

            # sub-keys match producers
            for dim_key in cells:
                dim_cells = cells[dim_key]
                if isinstance(dim_cells, dict):
                    sub_keys = set(dim_cells.keys())
                    prods_set = set(mat_prods) if isinstance(mat_prods, list) else set()
                    self._record(cat, f"cells_{dim_key}_subkeys_match_prods",
                                 sub_keys == prods_set,
                                 f"cells.{dim_key} keys={sorted(sub_keys)}, prods={sorted(prods_set)}")
        else:
            self._record(cat, "cells_is_dict", False, "cells is not a dict")

    # ─── 9. comparison_matrix_logic ───────────────────────────────────

    def verify_comparison_matrix_logic(self):
        cat = "comparison_matrix_logic"
        matrix = self.report.get("comparison_matrix", {})
        producers = self.report.get("producers", [])
        if not isinstance(matrix, dict) or not isinstance(producers, list):
            return

        cells = matrix.get("cells", {})
        if not isinstance(cells, dict):
            return

        # Build lookup: producer_id -> dimensions
        prod_dims = {}
        for p in producers:
            if isinstance(p, dict):
                pid = p.get("producer_id", "")
                prod_dims[pid] = p.get("dimensions", {})

        for dim_key, dim_cells in cells.items():
            if not isinstance(dim_cells, dict):
                continue

            # Collect scores for ranking verification
            scores_for_dim = []

            for prod_id, cell in dim_cells.items():
                if not isinstance(cell, dict):
                    continue

                prefix = f"{dim_key}_{prod_id}"

                # score matches producer dimension score
                producer_dim = self._safe_get(prod_dims, prod_id, dim_key, default={})
                if isinstance(producer_dim, dict):
                    expected_score = producer_dim.get("score")
                    actual_score = cell.get("score")
                    scores_match = (
                        (expected_score is None and actual_score is None) or
                        (isinstance(expected_score, (int, float)) and
                         isinstance(actual_score, (int, float)) and
                         abs(expected_score - actual_score) < 0.0001)
                    )
                    self._record(cat, f"{prefix}_score_matches",
                                 scores_match,
                                 f"cell score={actual_score}, producer dim score={expected_score}")

                # grade consistent with score
                grade = cell.get("grade")
                score = cell.get("score")
                self._record(cat, f"{prefix}_grade_valid",
                             grade in VALID_GRADES,
                             f"grade='{grade}'")

                if score is None:
                    self._record(cat, f"{prefix}_grade_na_for_null",
                                 grade == "N/A",
                                 f"score=null, grade='{grade}' (expected 'N/A')")
                elif isinstance(score, (int, float)):
                    # Grade-score consistency
                    expected_grade = self._score_to_grade(score)
                    self._record(cat, f"{prefix}_grade_consistent",
                                 grade == expected_grade,
                                 f"score={score}, grade='{grade}', expected='{expected_grade}'")

                scores_for_dim.append((prod_id, cell.get("score"), cell.get("rank_in_dimension")))

            # rank_in_dimension correct (1=best in that dimension)
            scoreable = [(pid, s, r) for pid, s, r in scores_for_dim
                         if s is not None and isinstance(s, (int, float))]
            scoreable.sort(key=lambda x: -x[1])  # descending by score

            for rank_pos, (pid, score, actual_rank) in enumerate(scoreable, 1):
                self._record(cat, f"{dim_key}_{pid}_rank_correct",
                             actual_rank == rank_pos,
                             f"rank_in_dimension={actual_rank}, expected={rank_pos} (score={score})")

            # N/A score producers should have null rank
            for pid, s, r in scores_for_dim:
                if s is None:
                    self._record(cat, f"{dim_key}_{pid}_null_score_null_rank",
                                 r is None,
                                 f"score=null, rank={r}")

    def _score_to_grade(self, score):
        """Convert 0-1 score to letter grade.

        Grade boundaries are not defined by the schema, so we use
        commonly-used thresholds: A >= 0.90, B >= 0.70, C >= 0.50,
        D >= 0.30, F < 0.30.
        """
        if score >= 0.9:
            return "A"
        elif score >= 0.7:
            return "B"
        elif score >= 0.5:
            return "C"
        elif score >= 0.3:
            return "D"
        else:
            return "F"

    # ─── 10. ranking_structure ────────────────────────────────────────

    def verify_ranking_structure(self):
        cat = "ranking_structure"
        ranking = self.report.get("ranking", {})
        if not isinstance(ranking, dict):
            self._record(cat, "ranking_is_dict", False, "ranking is not a dict")
            return

        # method non-empty
        method = ranking.get("method", "")
        self._record(cat, "method_nonempty",
                     isinstance(method, str) and len(method) > 0,
                     f"method='{method}'")

        # weights has 4 keys
        weights = ranking.get("weights", {})
        if isinstance(weights, dict):
            for d in DIMENSIONS:
                self._record(cat, f"weight_{d}_present", d in weights,
                             f"weights.{d} {'present' if d in weights else 'MISSING'}")

            # weights sum to ~1.0
            total = sum(v for v in weights.values() if isinstance(v, (int, float)))
            self._record(cat, "weights_sum_to_one",
                         abs(total - 1.0) < 0.01,
                         f"weights sum={total:.4f}")
        else:
            self._record(cat, "weights_is_dict", False, "weights is not a dict")

        # tie_break_rules non-empty with sequential priorities
        tbr = ranking.get("tie_break_rules", [])
        self._record(cat, "tie_break_rules_nonempty",
                     isinstance(tbr, list) and len(tbr) > 0,
                     f"tie_break_rules count={len(tbr) if isinstance(tbr, list) else 'N/A'}")

        if isinstance(tbr, list) and len(tbr) > 0:
            priorities = [t.get("priority") for t in tbr if isinstance(t, dict)]
            expected = list(range(1, len(priorities) + 1))
            self._record(cat, "tie_break_sequential",
                         priorities == expected,
                         f"priorities={priorities}, expected={expected}")

        # rankings array length matches producers
        rankings = ranking.get("rankings", [])
        known_ids = self._get_producer_ids()
        self._record(cat, "rankings_count_matches",
                     isinstance(rankings, list) and len(rankings) == len(known_ids),
                     f"rankings count={len(rankings) if isinstance(rankings, list) else 'N/A'}, "
                     f"producers={len(known_ids)}")

    # ─── 11. ranking_logic ────────────────────────────────────────────

    def verify_ranking_logic(self):
        cat = "ranking_logic"
        ranking = self.report.get("ranking", {})
        if not isinstance(ranking, dict):
            return

        rankings = ranking.get("rankings", [])
        if not isinstance(rankings, list) or len(rankings) == 0:
            return

        producers = self.report.get("producers", [])
        prod_lookup = {}
        for p in producers:
            if isinstance(p, dict):
                prod_lookup[p.get("producer_id", "")] = p

        # Rankings sorted by rank ascending
        ranks = [r.get("rank") for r in rankings if isinstance(r, dict)]
        self._record(cat, "ranks_ascending",
                     ranks == sorted(ranks),
                     f"ranks={ranks}")

        # composite_score descending matches rank order
        scores = [(r.get("rank"), r.get("composite_score"))
                  for r in rankings if isinstance(r, dict)]
        scores_desc = all(
            s1[1] >= s2[1]
            for s1, s2 in zip(scores, scores[1:])
            if isinstance(s1[1], (int, float)) and isinstance(s2[1], (int, float))
        )
        self._record(cat, "scores_descending_with_rank",
                     scores_desc,
                     f"rank-score pairs={scores}")

        # Per-ranking entry checks
        for entry in rankings:
            if not isinstance(entry, dict):
                continue
            pid = entry.get("producer_id", "")
            prefix = f"rank_{pid}"

            # coverage_penalty_applied consistent with producer coverage
            penalty_applied = entry.get("coverage_penalty_applied", 0)
            producer = prod_lookup.get(pid, {})
            expected_penalty = self._safe_get(producer, "coverage", "coverage_penalty", default=0)
            self._record(cat, f"{prefix}_penalty_consistent",
                         isinstance(penalty_applied, (int, float)) and
                         isinstance(expected_penalty, (int, float)) and
                         abs(penalty_applied - expected_penalty) < 0.001,
                         f"penalty_applied={penalty_applied}, expected={expected_penalty}")

            # dimension_scores in ranking match producer dimension scores
            rank_dim_scores = entry.get("dimension_scores", {})
            prod_dims = self._safe_get(producer, "dimensions", default={})
            if isinstance(rank_dim_scores, dict) and isinstance(prod_dims, dict):
                for d in DIMENSIONS:
                    rank_s = rank_dim_scores.get(d)
                    prod_s = self._safe_get(prod_dims, d, "score", default=None)
                    match = (
                        (rank_s is None and prod_s is None) or
                        (isinstance(rank_s, (int, float)) and
                         isinstance(prod_s, (int, float)) and
                         abs(rank_s - prod_s) < 0.0001)
                    )
                    self._record(cat, f"{prefix}_dim_{d}_score_match",
                                 match,
                                 f"ranking.{d}={rank_s}, producer.{d}.score={prod_s}")

    # ─── 12. ranking_stability ────────────────────────────────────────

    def verify_ranking_stability(self):
        cat = "ranking_stability"
        ranking = self.report.get("ranking", {})
        if not isinstance(ranking, dict):
            return

        rs = ranking.get("rank_stability", {})
        if not isinstance(rs, dict):
            self._record(cat, "rank_stability_is_dict", False,
                         "rank_stability is not a dict")
            return

        # method present
        method = rs.get("method", "")
        self._record(cat, "method_present",
                     isinstance(method, str) and len(method) > 0,
                     f"method='{method}'")

        # perturbations >= 10
        perturb = rs.get("perturbations", 0)
        self._record(cat, "perturbations_gte_10",
                     isinstance(perturb, int) and perturb >= 10,
                     f"perturbations={perturb}")

        # stable boolean
        stable = rs.get("stable")
        self._record(cat, "stable_bool",
                     isinstance(stable, bool),
                     f"stable={stable}")

        # swap_count integer (if present)
        if "swap_count" in rs:
            sc = rs["swap_count"]
            self._record(cat, "swap_count_int",
                         isinstance(sc, int),
                         f"swap_count={sc}")

    # ─── 13. coverage_analysis ────────────────────────────────────────

    def verify_coverage_analysis(self):
        cat = "coverage_analysis"
        ca = self.report.get("coverage_analysis", {})
        if not isinstance(ca, dict):
            self._record(cat, "coverage_analysis_is_dict", False,
                         "coverage_analysis is not a dict")
            return

        # Required fields
        for field in REQUIRED_COVERAGE_ANALYSIS:
            present = field in ca
            self._record(cat, f"{field}_present", present,
                         f"'{field}' {'found' if present else 'MISSING'}")

        # symbol_union is superset of intersection
        union = ca.get("symbol_union", [])
        intersection = ca.get("symbol_intersection", [])
        if isinstance(union, list) and isinstance(intersection, list):
            union_set = set(union)
            inter_set = set(intersection)
            self._record(cat, "union_superset_of_intersection",
                         inter_set.issubset(union_set),
                         f"union={sorted(union_set)}, intersection={sorted(inter_set)}")
        else:
            self._record(cat, "union_superset_of_intersection", False,
                         "union or intersection not a list")

        # gaps have valid types
        gaps = ca.get("coverage_gaps", [])
        if isinstance(gaps, list):
            for j, gap in enumerate(gaps):
                if not isinstance(gap, dict):
                    self._record(cat, f"gap_{j}_is_dict", False, "not a dict")
                    continue

                gt = gap.get("gap_type", "")
                self._record(cat, f"gap_{j}_type_valid",
                             gt in VALID_GAP_TYPES,
                             f"gap_type='{gt}'")

                # Validate required fields
                for rf in ["producer_id", "gap_type", "detail"]:
                    self._record(cat, f"gap_{j}_{rf}_present",
                                 rf in gap,
                                 f"gap[{j}].{rf} {'found' if rf in gap else 'MISSING'}")

                # severity valid (if present)
                if "severity" in gap:
                    sev = gap["severity"]
                    self._record(cat, f"gap_{j}_severity_valid",
                                 sev in VALID_GAP_SEVERITIES,
                                 f"severity='{sev}'")

        # dimension_availability maps producers to dimension lists
        da = ca.get("dimension_availability", {})
        if isinstance(da, dict):
            known_ids = self._get_producer_ids()
            for pid in known_ids:
                if pid in da:
                    val = da[pid]
                    self._record(cat, f"dimavail_{pid}_is_list",
                                 isinstance(val, list),
                                 f"dimension_availability['{pid}'] type={type(val).__name__}")
                    if isinstance(val, list):
                        all_valid = all(d in DIMENSIONS for d in val)
                        self._record(cat, f"dimavail_{pid}_valid_dims",
                                     all_valid,
                                     f"dimensions={val}")

    # ─── 14. audit_trail ──────────────────────────────────────────────

    def verify_audit_trail(self):
        cat = "audit_trail"
        trail = self.report.get("audit_trail", [])
        if not isinstance(trail, list):
            self._record(cat, "audit_trail_is_list", False, "not a list")
            return

        # Non-empty
        self._record(cat, "audit_trail_nonempty", len(trail) > 0,
                     f"audit_trail count={len(trail)}")

        # Sequential steps
        steps = []
        for j, entry in enumerate(trail):
            if not isinstance(entry, dict):
                self._record(cat, f"entry_{j}_is_dict", False, "not a dict")
                continue

            # Required fields
            for rf in REQUIRED_AUDIT_ENTRY:
                present = rf in entry
                self._record(cat, f"entry_{j}_{rf}_present", present,
                             f"audit[{j}].{rf} {'found' if present else 'MISSING'}")

            step = entry.get("step")
            if isinstance(step, int):
                steps.append(step)

            # source_hash is hex64 or short hash
            sh = entry.get("source_hash", "")
            self._record(cat, f"entry_{j}_source_hash_valid",
                         isinstance(sh, str) and self._is_hex_hash(sh),
                         f"source_hash='{sh}'")

            # timestamp ISO
            ts = entry.get("timestamp", "")
            self._record(cat, f"entry_{j}_timestamp_iso",
                         self._is_iso_datetime(ts),
                         f"timestamp='{ts}'")

        # Sequential check
        if len(steps) > 0:
            expected_steps = list(range(1, len(steps) + 1))
            self._record(cat, "steps_sequential",
                         steps == expected_steps,
                         f"steps={steps}, expected={expected_steps}")

    # ─── 15. hash_chain_structure ─────────────────────────────────────

    def verify_hash_chain_structure(self):
        cat = "hash_chain_structure"
        hc = self.report.get("hash_chain", {})
        if not isinstance(hc, dict):
            self._record(cat, "hash_chain_is_dict", False, "not a dict")
            return

        # Required fields
        for rf in REQUIRED_HASH_CHAIN:
            present = rf in hc
            self._record(cat, f"{rf}_present", present,
                         f"'{rf}' {'found' if present else 'MISSING'}")

        # algorithm SHA-256
        algo = hc.get("algorithm", "")
        self._record(cat, "algorithm_sha256", algo == "SHA-256",
                     f"algorithm='{algo}'")

        # report_hash hex64
        rh = hc.get("report_hash", "")
        self._record(cat, "report_hash_hex64", self._is_hex64(rh),
                     f"report_hash length={len(rh) if isinstance(rh, str) else 'N/A'}")

        # chain_length >= 1
        cl = hc.get("chain_length", 0)
        self._record(cat, "chain_length_gte_1",
                     isinstance(cl, int) and cl >= 1,
                     f"chain_length={cl}")

        # producer_hashes array matches producer count
        ph = hc.get("producer_hashes", [])
        known_count = len(self._get_producer_ids())
        self._record(cat, "producer_hashes_count",
                     isinstance(ph, list) and len(ph) == known_count,
                     f"producer_hashes count={len(ph) if isinstance(ph, list) else 'N/A'}, "
                     f"expected={known_count}")

        # Each producer hash entry valid
        if isinstance(ph, list):
            for j, entry in enumerate(ph):
                if not isinstance(entry, dict):
                    self._record(cat, f"producer_hash_{j}_is_dict", False, "not a dict")
                    continue
                pid = entry.get("producer_id", "")
                self._record(cat, f"producer_hash_{j}_pid_present",
                             isinstance(pid, str) and len(pid) > 0,
                             f"producer_id='{pid}'")
                mh = entry.get("manifest_hash", "")
                self._record(cat, f"producer_hash_{j}_manifest_hex64",
                             self._is_hex64(mh),
                             f"manifest_hash length={len(mh) if isinstance(mh, str) else 'N/A'}")

    # ─── 16. hash_chain_logic ─────────────────────────────────────────

    def verify_hash_chain_logic(self):
        cat = "hash_chain_logic"
        hc = self.report.get("hash_chain", {})
        meta = self.report.get("meta", {})

        if not isinstance(hc, dict) or not isinstance(meta, dict):
            self._record(cat, "prerequisites_met", False,
                         "hash_chain or meta missing/invalid")
            return

        # Content hash recomputation
        try:
            report_copy = copy.deepcopy(self.report)

            # Zero out the fields
            report_copy["meta"]["report_id"] = "CPC-000000000000"
            report_copy["meta"]["content_hash"] = "0" * 64
            report_copy["hash_chain"]["report_hash"] = "0" * 64

            serialized = json.dumps(report_copy, indent=2, sort_keys=True)
            computed_hash = hashlib.sha256(serialized.encode("utf-8")).hexdigest()

            actual_content_hash = meta.get("content_hash", "")
            self._record(cat, "content_hash_recomputed",
                         computed_hash == actual_content_hash,
                         f"computed={computed_hash[:16]}..., "
                         f"actual={actual_content_hash[:16]}...")

            # report_hash matches content_hash
            report_hash = hc.get("report_hash", "")
            self._record(cat, "report_hash_matches_content",
                         report_hash == actual_content_hash,
                         f"report_hash={report_hash[:16]}..., "
                         f"content_hash={actual_content_hash[:16]}...")
        except Exception as e:
            self._record(cat, "content_hash_recomputed", False,
                         f"Exception during hash recomputation: {e}")
            self._record(cat, "report_hash_matches_content", False,
                         f"Skipped due to recomputation error")

        # Per-producer manifest hash verification
        ph = hc.get("producer_hashes", [])
        if isinstance(ph, list):
            known_ids = set(self._get_producer_ids())
            for entry in ph:
                if not isinstance(entry, dict):
                    continue
                pid = entry.get("producer_id", "")
                mh = entry.get("manifest_hash", "")
                # Verify manifest hash is present and well-formed
                self._record(cat, f"producer_{pid}_manifest_hash_valid",
                             self._is_hex64(mh),
                             f"manifest_hash for '{pid}' = {mh[:16]}..." if len(mh) >= 16 else f"manifest_hash='{mh}'")
                # Verify producer_id is known
                self._record(cat, f"producer_{pid}_known",
                             pid in known_ids,
                             f"producer_id='{pid}' {'in' if pid in known_ids else 'NOT in'} known producers")

    # ─── 17. limitations ──────────────────────────────────────────────

    def verify_limitations(self):
        cat = "limitations"
        lims = self.report.get("limitations", [])
        if not isinstance(lims, list):
            self._record(cat, "limitations_is_list", False, "not a list")
            return

        # >= 4 items
        self._record(cat, "min_4_items", len(lims) >= 4,
                     f"limitations count={len(lims)}")

        ids_seen = set()
        for j, lim in enumerate(lims):
            if not isinstance(lim, dict):
                self._record(cat, f"lim_{j}_is_dict", False, "not a dict")
                continue

            # Required fields
            for rf in REQUIRED_LIMITATION:
                present = rf in lim
                self._record(cat, f"lim_{j}_{rf}_present", present,
                             f"limitation[{j}].{rf} {'found' if present else 'MISSING'}")

            # L## pattern
            lid = lim.get("id", "")
            self._record(cat, f"lim_{j}_id_pattern",
                         self._is_limitation_id(lid),
                         f"id='{lid}'")

            # unique IDs
            if lid in ids_seen:
                self._record(cat, f"lim_{j}_id_unique", False,
                             f"duplicate id='{lid}'")
            else:
                self._record(cat, f"lim_{j}_id_unique", True,
                             f"id='{lid}' unique")
                ids_seen.add(lid)

            # description >= 10 chars
            desc = lim.get("description", "")
            self._record(cat, f"lim_{j}_desc_length",
                         isinstance(desc, str) and len(desc) >= 10,
                         f"description length={len(desc) if isinstance(desc, str) else 'N/A'}")

            # bias_direction valid
            bd = lim.get("bias_direction", "")
            self._record(cat, f"lim_{j}_bias_direction_valid",
                         bd in VALID_BIAS_DIRECTIONS,
                         f"bias_direction='{bd}'")

            # bias_magnitude valid
            bm = lim.get("bias_magnitude", "")
            self._record(cat, f"lim_{j}_bias_magnitude_valid",
                         bm in VALID_BIAS_MAGNITUDES,
                         f"bias_magnitude='{bm}'")

    # ─── 18. cross_references ─────────────────────────────────────────

    def verify_cross_references(self):
        cat = "cross_references"
        known_ids = set(self._get_producer_ids())

        # Producer IDs unique
        all_ids = self._get_producer_ids()
        self._record(cat, "producer_ids_unique",
                     len(all_ids) == len(set(all_ids)),
                     f"producer_ids={all_ids}")

        # Ranking producer_ids match producer array
        ranking = self.report.get("ranking", {})
        if isinstance(ranking, dict):
            rankings = ranking.get("rankings", [])
            if isinstance(rankings, list):
                rank_ids = set()
                for r in rankings:
                    if isinstance(r, dict):
                        rank_ids.add(r.get("producer_id", ""))
                self._record(cat, "ranking_pids_match",
                             rank_ids == known_ids,
                             f"ranking pids={sorted(rank_ids)}, known={sorted(known_ids)}")

        # Matrix producers match
        matrix = self.report.get("comparison_matrix", {})
        if isinstance(matrix, dict):
            mat_prods = matrix.get("producers", [])
            self._record(cat, "matrix_pids_match",
                         set(mat_prods) == known_ids if isinstance(mat_prods, list) else False,
                         f"matrix pids={sorted(mat_prods) if isinstance(mat_prods, list) else 'N/A'}")

        # Audit trail producer_ids subset of known
        trail = self.report.get("audit_trail", [])
        if isinstance(trail, list):
            trail_pids = set()
            for entry in trail:
                if isinstance(entry, dict):
                    trail_pids.add(entry.get("producer_id", ""))
            self._record(cat, "audit_trail_pids_subset",
                         trail_pids.issubset(known_ids),
                         f"audit pids={sorted(trail_pids)}, known={sorted(known_ids)}")

        # Coverage gap producer_ids valid
        ca = self.report.get("coverage_analysis", {})
        if isinstance(ca, dict):
            gaps = ca.get("coverage_gaps", [])
            if isinstance(gaps, list):
                gap_pids = set()
                for gap in gaps:
                    if isinstance(gap, dict):
                        gap_pids.add(gap.get("producer_id", ""))
                self._record(cat, "coverage_gap_pids_valid",
                             gap_pids.issubset(known_ids),
                             f"gap pids={sorted(gap_pids)}, known={sorted(known_ids)}")

        # Hash chain producer_ids match
        hc = self.report.get("hash_chain", {})
        if isinstance(hc, dict):
            ph = hc.get("producer_hashes", [])
            if isinstance(ph, list):
                hc_pids = set()
                for entry in ph:
                    if isinstance(entry, dict):
                        hc_pids.add(entry.get("producer_id", ""))
                self._record(cat, "hash_chain_pids_match",
                             hc_pids == known_ids,
                             f"hash chain pids={sorted(hc_pids)}, known={sorted(known_ids)}")

    # ─── run all ──────────────────────────────────────────────────────

    def verify_all(self):
        """Run all 18 verification categories."""
        self.verify_structure()
        self.verify_version()
        self.verify_meta()
        self.verify_producer_structure()
        self.verify_producer_dimensions()
        self.verify_producer_coverage()
        self.verify_producer_strengths_weaknesses()
        self.verify_comparison_matrix_structure()
        self.verify_comparison_matrix_logic()
        self.verify_ranking_structure()
        self.verify_ranking_logic()
        self.verify_ranking_stability()
        self.verify_coverage_analysis()
        self.verify_audit_trail()
        self.verify_hash_chain_structure()
        self.verify_hash_chain_logic()
        self.verify_limitations()
        self.verify_cross_references()

    def compute_grade(self):
        """Compute overall grade from pass rate."""
        total = len(self.results)
        if total == 0:
            return "F", 0.0
        passed = sum(1 for r in self.results if r["passed"])
        rate = passed / total * 100
        if rate >= 99:
            grade = "A"
        elif rate >= 90:
            grade = "B"
        elif rate >= 75:
            grade = "C"
        elif rate >= 50:
            grade = "D"
        else:
            grade = "F"
        return grade, rate

    def format_report(self, report_path=None):
        """Format the verification report as a string."""
        lines = []
        lines.append("=== Cross-Producer Comparison Verifier ===")

        meta = self.report.get("meta", {})
        report_id = meta.get("report_id", "UNKNOWN") if isinstance(meta, dict) else "UNKNOWN"
        generated_at = meta.get("generated_at", "UNKNOWN") if isinstance(meta, dict) else "UNKNOWN"
        lines.append(f"Report: {report_id}")
        lines.append(f"Generated: {generated_at}")
        if report_path:
            lines.append(f"Source: {report_path}")
        lines.append("")

        # Category table
        header = f"{'Category':<36} {'Passed':>6}  {'Failed':>6}  {'Total':>6}"
        separator = "\u2500" * len(header)
        lines.append(header)
        lines.append(separator)

        category_order = [
            "structure", "version", "meta", "producer_structure",
            "producer_dimensions", "producer_coverage",
            "producer_strengths_weaknesses",
            "comparison_matrix_structure", "comparison_matrix_logic",
            "ranking_structure", "ranking_logic", "ranking_stability",
            "coverage_analysis", "audit_trail",
            "hash_chain_structure", "hash_chain_logic",
            "limitations", "cross_references"
        ]

        total_passed = 0
        total_failed = 0
        total_total = 0

        for cat_name in category_order:
            counts = self.category_counts.get(cat_name, {"passed": 0, "failed": 0, "total": 0})
            p = counts["passed"]
            f = counts["failed"]
            t = counts["total"]
            total_passed += p
            total_failed += f
            total_total += t
            lines.append(f"{cat_name:<36} {p:>6}  {f:>6}  {t:>6}")

        lines.append(separator)
        lines.append(f"{'TOTAL':<36} {total_passed:>6}  {total_failed:>6}  {total_total:>6}")
        lines.append("")

        grade, rate = self.compute_grade()
        lines.append(f"Grade: {grade} ({rate:.1f}%)")

        # Producer summary
        producers = self.report.get("producers", [])
        if isinstance(producers, list) and len(producers) > 0:
            ranked = sorted(
                [p for p in producers if isinstance(p, dict)],
                key=lambda x: x.get("rank", 999)
            )
            ranking_str = ", ".join(
                f"{p.get('producer_id', '?')} (#{p.get('rank', '?')})"
                for p in ranked
            )
            lines.append(f"Producers: {len(producers)} | Ranking: {ranking_str}")

        # Verbose: show failures
        if self.verbose:
            failures = [r for r in self.results if not r["passed"]]
            if failures:
                lines.append("")
                lines.append("=== FAILURES ===")
                for f in failures:
                    lines.append(f"  [{f['category']}] {f['check_id']}: {f['detail']}")

        return "\n".join(lines)

    def to_json(self):
        """Return structured verification result as dict."""
        grade, rate = self.compute_grade()
        total = len(self.results)
        passed = sum(1 for r in self.results if r["passed"])
        return {
            "grade": grade,
            "pass_rate": round(rate, 2),
            "total_checks": total,
            "passed": passed,
            "failed": total - passed,
            "categories": self.category_counts,
            "checks": self.results
        }


def main():
    import argparse
    parser = argparse.ArgumentParser(
        description="Zero-trust verifier for cross-producer comparison reports."
    )
    parser.add_argument("report", help="Path to comparison report JSON file")
    parser.add_argument("--verbose", action="store_true",
                        help="Show individual failure details")
    parser.add_argument("--json", action="store_true",
                        help="Output results as JSON")
    args = parser.parse_args()

    report_path = Path(args.report)
    if not report_path.exists():
        print(f"ERROR: File not found: {report_path}", file=sys.stderr)
        sys.exit(1)

    try:
        with open(report_path) as f:
            report = json.load(f)
    except json.JSONDecodeError as e:
        print(f"ERROR: Invalid JSON: {e}", file=sys.stderr)
        sys.exit(1)

    verifier = ComparisonVerifier(report, verbose=args.verbose)
    verifier.verify_all()

    if args.json:
        result = verifier.to_json()
        print(json.dumps(result, indent=2))
    else:
        print(verifier.format_report(str(report_path)))

    grade, rate = verifier.compute_grade()
    # Exit 0 for A-C (>= 75%), exit 1 for D-F
    sys.exit(0 if rate >= 75.0 else 1)


if __name__ == "__main__":
    main()
