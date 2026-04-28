# pf-cross-producer-comparison

Zero-dependency cross-producer comparison framework. Evaluates N producer proof surfaces side-by-side across resolution, calibration, forensics, and trust dimensions. Produces a ranked comparison matrix with strengths, weaknesses, coverage gaps, and audit traces.

Turns single-producer consumer tooling into reusable network infrastructure for future producer competition and composability.

## Quick Start

```bash
# Compare producers via discovery registry
python3 compare_producers.py \
  --registry producer_fixtures/discovery_registry.json \
  -o comparison_report.json --summary

# Compare individual producer manifests
python3 compare_producers.py \
  --producers producer_fixtures/sendoeth/producer_manifest.json \
             producer_fixtures/alpha_signals/producer_manifest.json \
  -o comparison_report.json --summary

# Verify the report (461+ checks, 18 categories)
python3 verify_comparison.py comparison_report.json

# Chain from previous run
python3 compare_producers.py \
  --registry producer_fixtures/discovery_registry.json \
  -o comparison_report.json \
  --previous-report examples/comparison_report.json

# Custom dimension weights
python3 compare_producers.py \
  --registry producer_fixtures/discovery_registry.json \
  -o comparison_report.json \
  --weights '{"resolution":0.40,"calibration":0.20,"forensics":0.20,"trust":0.20}'

# Run tests
python3 -m pytest tests/ -v
```

## 4 Comparison Dimensions

| Dimension | Weight | What It Measures | Scoring Formula |
|-----------|--------|------------------|-----------------|
| Resolution | 0.30 | Signal accuracy, volume, karma | 40% accuracy + 25% resolution_rate + 20% karma + 15% volume |
| Calibration | 0.25 | Confidence quality, ECE, Brier | 35% ECE (inverted) + 25% Brier (inverted) + 25% reliability + 15% bin coverage |
| Forensics | 0.25 | Routing correctness, fate changes | 40% pass_rate + 40% fate_change (inverted) + 20% chi-squared |
| Trust | 0.20 | Composite trust evaluation | Direct pass-through of composite_trust_score |

## Live Comparison Results

```
[CPC-9FE7E5195AE6] 2 producers | rank 1: alpha_signals (0.6099) | rank 2: sendoeth (0.5543) | mode: FULL | 2 coverage gaps
```

### Ranking

| Rank | Producer | Composite | Resolution | Calibration | Forensics | Trust |
|------|----------|-----------|------------|-------------|-----------|-------|
| 1 | alpha_signals | 0.6099 | 0.6671 (C) | 0.4649 (D) | 0.6060 (C) | 0.7102 (B) |
| 2 | sendoeth | 0.5543 | 0.6651 (C) | 0.7235 (B) | 0.1960 (F) | 0.6246 (C) |

### Key Findings
- **alpha_signals** ranks #1 despite lower volume (840 vs 2492 signals) due to much stronger forensics (0.606 vs 0.196)
- **sendoeth** leads in calibration (0.723 vs 0.465) with near-perfect reliability (ECE 0.008)
- sendoeth's forensics score (0.196, Grade F) is the primary drag — 51% fate change rate
- Rankings are **stable** across all 16 weight perturbations (0 swaps)
- 2 coverage gaps: alpha_signals missing SOL and LINK symbols

### Per-Producer Strengths and Weaknesses

**alpha_signals**
- Strengths: forensics pass rate (BEST), trust score (BEST), lower fate change rate (BEST)
- Weaknesses: fewer signals (WORST), fewer symbols (WORST), lower calibration (WORST)

**sendoeth**
- Strengths: calibration ECE (BEST), signal volume (BEST), symbol coverage (BEST)
- Weaknesses: forensics fate change rate (WORST), trust score (WORST), forensics pass rate (WORST)

## Discovery Registry Ingestion

The comparator accepts a discovery registry JSON that references producer manifests:

```json
{
  "producers": [
    {
      "producer_id": "sendoeth",
      "manifest_path": "sendoeth/producer_manifest.json",
      "status": "ACTIVE",
      "symbols": ["BTC", "ETH", "SOL", "LINK"]
    }
  ]
}
```

Manifest paths are resolved relative to the registry file directory.

## Producer Manifest Format

Each producer provides a manifest with 4 dimension sections:

```json
{
  "producer_id": "sendoeth",
  "display_name": "sendoeth (regime signals)",
  "resolution": {
    "total_signals": 2492,
    "accuracy": { "overall": 0.5146 },
    "karma": { "net": 0.003552 },
    "symbol_coverage": ["BTC", "ETH", "SOL", "LINK"]
  },
  "calibration": { "ece": 0.008156, "brier_score": 0.24898 },
  "forensics": { "fate_change_rate": 0.51, "overall_pass_rate": 0.49 },
  "trust": { "verdict": "ADOPT_WITH_CAVEATS", "composite_trust_score": 0.624588 }
}
```

## Ranking Logic

1. Weighted composite score across available dimensions
2. Missing dimensions: weight redistributed proportionally to available ones
3. Coverage penalty: 5% per missing dimension

### Tie-Break Rules (priority order)
1. Higher composite score wins
2. Higher resolution score wins
3. Higher calibration score wins
4. Fewer coverage gaps wins
5. Alphabetical producer_id

### Rank Stability
- 16 perturbations (±5% and ±10% on each of 4 weights)
- Renormalize after each perturbation
- Report stable/unstable with swap count

## Coverage Analysis

| Gap Type | Severity | Meaning |
|----------|----------|---------|
| MISSING_DIMENSION | HIGH | Producer lacks an entire evaluation dimension |
| MISSING_SYMBOL | MEDIUM | Producer doesn't cover a symbol others do |
| LOW_VOLUME | LOW | Fewer than 500 total signals |
| STALE_DATA | MEDIUM | More than 30 days since last signal |

## Verifier

461+ checks across 18 categories:

| Category | Checks | What It Validates |
|----------|--------|-------------------|
| structure | 19 | Top-level fields, types, no extra properties |
| version | 2 | Semver format |
| meta | 16 | Report ID pattern, timestamps, producer count |
| producer_structure | 55 | Required fields per producer, source/dimensions/coverage |
| producer_dimensions | 40 | Available/score consistency, dimension-specific extras |
| producer_coverage | 14 | Coverage math, penalty calculation |
| producer_strengths_weaknesses | 62 | Required fields, relative_rank enums |
| comparison_matrix_structure | 7 | Dimensions, producers, cells alignment |
| comparison_matrix_logic | 32 | Score/grade/rank consistency |
| ranking_structure | 9 | Weights, tie-break rules, ranking count |
| ranking_logic | 12 | Rank ordering, composite score consistency |
| ranking_stability | 4 | Perturbation count, stability flag |
| coverage_analysis | 15 | Symbol sets, gap types, dimension availability |
| audit_trail | 58 | Sequential steps, source hashes |
| hash_chain_structure | 13 | SHA-256, hash formats |
| hash_chain_logic | 6 | Content hash recomputation, chain linking |
| limitations | 91 | Minimum 4, bias enums, unique IDs |
| cross_references | 6 | Producer ID consistency across all sections |

Grade: A >= 99%, B >= 90%, C >= 75%, D >= 50%, F < 50%

## Limitations

| ID | Description | Bias | Magnitude |
|----|-------------|------|-----------|
| L01 | Composite score uses fixed weights not adapted to consumer risk tolerance | INDETERMINATE | MODERATE |
| L02 | Coverage penalty is linear (5% per missing dimension), may under-penalize | FAVORS_LOW_VOLUME | LOW |
| L03 | Dimension scores normalize different metrics to 0-1 with different formulas | INDETERMINATE | MODERATE |
| L04 | Tie-break rules are deterministic but arbitrary in priority ordering | INDETERMINATE | LOW |
| L05 | Rank stability only perturbs weights, not underlying metric noise | INDETERMINATE | MODERATE |
| L06 | Resolution score rewards volume (15% component), favoring high-volume producers | FAVORS_HIGH_VOLUME | LOW |
| L07 | Calibration scoring inverts ECE/Brier with linear transforms that may clip | INDETERMINATE | LOW |
| L08 | Forensics chi-squared independence test uses cliff at p=0.05 | INDETERMINATE | LOW |
| L09 | Trust dimension is a single pass-through score, not decomposed for comparison | INDETERMINATE | LOW |
| L10 | Symbol coverage gap detection only checks presence, not per-symbol signal quality | FAVORS_COVERAGE | LOW |

## Files

| File | Lines | Purpose |
|------|-------|---------|
| compare_producers.py | 1,178 | Zero-dep comparator (16 classes) |
| verify_comparison.py | 1,407 | Zero-trust verifier (18 categories, 461+ checks) |
| comparison_schema.json | 389 | JSON Schema draft 2020-12 |
| tests/test_comparison.py | 175 tests | 19 classes, comparator coverage |
| tests/test_verify_comparison.py | 42 tests | 5 classes, verifier coverage |
| producer_fixtures/ | 3 files | Discovery registry + 2 producer manifests |
| examples/comparison_report.json | - | Dated report from real artifacts |
