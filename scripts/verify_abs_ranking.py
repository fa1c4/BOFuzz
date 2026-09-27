#!/usr/bin/env python3
"""Verify that every <target>_statistics.json on the benchs targets follows
the abs(FACFG-RDS) ranking contract from ``plans/features_sort_abs_plan.md``
and the selection-view ablation contract from
``plans/bofuzz_features_selection_ablation_plan.md``.

Checks per target:
  * top-level fields: ranking_metric, ranking_semantics,
    negative_scores_allowed_in_topk
  * every feature row exposes facfg_rds, abs_facfg_rds, sign,
    rank_by_abs_facfg_rds, gini_strength, rank_by_gini
  * abs_facfg_rds == |facfg_rds| (within 1e-12)
  * sign matches the sign of facfg_rds (positive / negative / zero)
  * rank_by_abs_facfg_rds and rank_by_gini are 1..N permutations
  * abs-ranking is non-increasing in abs_facfg_rds with schema tie-break
  * gini-ranking is non-increasing in gini_strength with schema tie-break
  * the legacy top4 block still mirrors the first 4 of the abs ranking
  * no generic top-level top6 field is emitted
  * top6_abs_facfg_rds == first 6 of abs ranking
  * top6_gini == first 6 of gini ranking
  * random6 has 6 unique schema IDs, deterministic seed metadata and
    matching vec_mask
  * vec_mask for every selection view recomputes from schema order
  * selection_views metadata lists the three ablation views with
    runtime_default == null
  * selection_view_overlap is a non-negative int trio in [0, 6]
  * no rank_by_signed_facfg_rds field anywhere
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

SCHEMA_ORDER = [
    "I00", "I01", "I02", "I03", "I04", "I05", "I06", "I07",
    "S00", "S01", "S02", "S03", "S04", "S05", "S06", "S07",
]
SCHEMA_INDEX = {fid: i for i, fid in enumerate(SCHEMA_ORDER)}

EXPECTED_SELECTION_VIEWS = ["top6_abs_facfg_rds", "top6_gini", "random6"]

TARGETS = [
    ("bloaty",      "fuzz_target"),
    ("curl",        "curl_fuzzer_http"),
    ("freetype2",   "ftfuzzer"),
    ("harfbuzz",    "hb-shape-fuzzer"),
    ("lcms",        "cms_transform_fuzzer"),
    ("libpng",      "libpng_read_fuzzer"),
    ("libxml2",     "xml"),
    ("mbedtls",     "fuzz_dtlsclient"),
    ("openssl",     "x509"),
    ("openthread",  "ot-ip6-send-fuzzer"),
    ("proj4",       "proj_crs_to_crs_fuzzer"),
    ("re2",         "fuzzer"),
    ("sqlite3",     "ossfuzz"),
    ("vorbis",      "decode_fuzzer"),
    ("zlib",        "zlib_uncompress_fuzzer"),
]


def _vec_mask(selected_ids):
    sel = set(selected_ids)
    return "".join("1" if fid in sel else "0" for fid in SCHEMA_ORDER)


def _abs_lt(a, b):
    """Strict ordering used by rank_facfg_stats_by_abs."""
    key_a = (-a["abs_facfg_rds"], SCHEMA_INDEX.get(a["feature_id"], 10 ** 9))
    key_b = (-b["abs_facfg_rds"], SCHEMA_INDEX.get(b["feature_id"], 10 ** 9))
    return key_a < key_b


def _gini_lt(a, b):
    """Strict ordering used by rank_facfg_stats_by_gini."""
    key_a = (-a["gini_strength"], SCHEMA_INDEX.get(a["feature_id"], 10 ** 9))
    key_b = (-b["gini_strength"], SCHEMA_INDEX.get(b["feature_id"], 10 ** 9))
    return key_a < key_b


def _stable_target_seed(target_name: str, base_seed: int) -> int:
    """Mirror ``stable_target_seed`` from the extractor for verification."""
    payload = "{}:{}".format(target_name, int(base_seed)).encode("utf-8")
    digest = hashlib.sha256(payload).digest()
    return int.from_bytes(digest[:8], "big", signed=False)


def _expect(errors, cond, msg):
    if not cond:
        errors.append(msg)


def _check_feature_rows(data, errors):
    features = data.get("features") or []
    if not features:
        errors.append("empty features list")
        return features

    required = [
        "facfg_rds", "abs_facfg_rds", "sign", "rank_by_abs_facfg_rds",
        "rank_by_gini", "gini_strength", "feature_id", "feature_name",
    ]
    for row in features:
        for fld in required:
            if fld not in row:
                errors.append(f"feature {row.get('feature_id')!r} missing {fld}")
        if "rank_by_signed_facfg_rds" in row:
            errors.append(
                f"feature {row.get('feature_id')!r} carries forbidden "
                "rank_by_signed_facfg_rds"
            )
        rds = row.get("facfg_rds")
        abs_rds = row.get("abs_facfg_rds")
        if rds is not None and abs_rds is not None:
            if abs(abs(rds) - abs_rds) > 1e-12:
                errors.append(
                    f"feature {row['feature_id']}: abs_facfg_rds={abs_rds} "
                    f"!= |facfg_rds|={abs(rds)}"
                )
        sign = row.get("sign")
        if rds is not None and sign is not None:
            expected = "positive" if rds > 0 else "negative" if rds < 0 else "zero"
            if sign != expected:
                errors.append(
                    f"feature {row['feature_id']}: sign={sign!r} expected {expected!r}"
                )

    abs_ranks = [r.get("rank_by_abs_facfg_rds") for r in features]
    if sorted(abs_ranks) != list(range(1, len(features) + 1)):
        errors.append(
            f"rank_by_abs_facfg_rds is not a 1..N permutation: {sorted(abs_ranks)}"
        )
    gini_ranks = [r.get("rank_by_gini") for r in features]
    if sorted(gini_ranks) != list(range(1, len(features) + 1)):
        errors.append(
            f"rank_by_gini is not a 1..N permutation: {sorted(gini_ranks)}"
        )

    ranked_abs = sorted(features, key=lambda r: r["rank_by_abs_facfg_rds"])
    for i in range(1, len(ranked_abs)):
        prev, curr = ranked_abs[i - 1], ranked_abs[i]
        if _abs_lt(curr, prev):
            errors.append(
                "abs ranking violates abs / schema-tie-break order at "
                f"rank {curr['rank_by_abs_facfg_rds']}: {prev['feature_id']} "
                f"(abs={prev['abs_facfg_rds']:.6f}) before {curr['feature_id']} "
                f"(abs={curr['abs_facfg_rds']:.6f})"
            )

    ranked_gini = sorted(features, key=lambda r: r["rank_by_gini"])
    for i in range(1, len(ranked_gini)):
        prev, curr = ranked_gini[i - 1], ranked_gini[i]
        if _gini_lt(curr, prev):
            errors.append(
                "gini ranking violates gini / schema-tie-break order at "
                f"rank {curr['rank_by_gini']}: {prev['feature_id']} "
                f"(gini={prev['gini_strength']:.6f}) before {curr['feature_id']} "
                f"(gini={curr['gini_strength']:.6f})"
            )

    return features


def _check_legacy_top4(data, features, errors):
    block = data.get("top4")
    if not isinstance(block, dict):
        errors.append("top4 missing or not an object")
        return
    ranked = sorted(features, key=lambda r: r["rank_by_abs_facfg_rds"])
    sel_ids = block.get("features") or []
    expect_ids = [r["feature_id"] for r in ranked[:4]]
    if sel_ids != expect_ids:
        errors.append(
            f"top4.features != first 4 of abs ranking: got {sel_ids} "
            f"expected {expect_ids}"
        )
    mask = block.get("vec_mask")
    expected_mask = _vec_mask(sel_ids)
    if mask != expected_mask:
        errors.append(f"top4.vec_mask {mask!r} != recomputed {expected_mask!r}")
    details = block.get("feature_details")
    if not isinstance(details, list) or len(details) != 4:
        errors.append("top4.feature_details must have exactly 4 entries")
        return
    for fd, row in zip(details, ranked[:4]):
        for fld in ("feature_id", "feature_name", "facfg_rds",
                    "abs_facfg_rds", "sign", "rank_by_abs_facfg_rds"):
            if fd.get(fld) != row.get(fld):
                errors.append(
                    f"top4.feature_details[{fd.get('feature_id')}] "
                    f"{fld}={fd.get(fld)!r} != row {row.get(fld)!r}"
                )


def _check_selection_view_payload(view_name, block, expected_ids,
                                  features_by_id, errors,
                                  extra_required=None):
    if not isinstance(block, dict):
        errors.append(f"{view_name} missing or not an object")
        return
    sel_ids = block.get("features") or []
    if sel_ids != expected_ids:
        errors.append(
            f"{view_name}.features != expected: got {sel_ids} "
            f"expected {expected_ids}"
        )
    mask = block.get("vec_mask")
    expected_mask = _vec_mask(sel_ids)
    if mask != expected_mask:
        errors.append(
            f"{view_name}.vec_mask {mask!r} != recomputed {expected_mask!r}"
        )
    details = block.get("feature_details")
    if not isinstance(details, list) or len(details) != len(expected_ids):
        errors.append(
            f"{view_name}.feature_details must have exactly "
            f"{len(expected_ids)} entries"
        )
        return
    required = [
        "feature_id", "feature_name", "facfg_rds", "abs_facfg_rds", "sign",
        "rank_by_abs_facfg_rds", "gini_strength", "rank_by_gini",
        "moran_i_rank_strength",
    ]
    if extra_required:
        required.extend(extra_required)
    for fd in details:
        row = features_by_id.get(fd.get("feature_id"))
        if row is None:
            errors.append(
                f"{view_name}.feature_details has id {fd.get('feature_id')!r} "
                "that is missing from the features list"
            )
            continue
        for fld in required:
            if fld not in fd:
                errors.append(
                    f"{view_name}.feature_details[{fd.get('feature_id')}] "
                    f"missing required field {fld}"
                )
                continue
            if fld in row and fd[fld] != row.get(fld):
                errors.append(
                    f"{view_name}.feature_details[{fd.get('feature_id')}] "
                    f"{fld}={fd[fld]!r} != row {row.get(fld)!r}"
                )


def _check_selection_views_meta(data, errors):
    if "top6" in data:
        errors.append(
            "generic 'top6' field must NOT be emitted (use top6_abs_facfg_rds)"
        )
    sv = data.get("selection_views")
    if not isinstance(sv, dict):
        errors.append("selection_views missing or not an object")
        return
    if sv.get("available") != EXPECTED_SELECTION_VIEWS:
        errors.append(
            f"selection_views.available != {EXPECTED_SELECTION_VIEWS}: "
            f"got {sv.get('available')}"
        )
    if sv.get("runtime_default") is not None:
        errors.append(
            f"selection_views.runtime_default must be null, "
            f"got {sv.get('runtime_default')!r}"
        )
    for fld in ("runtime_semantics", "analysis_note"):
        if not isinstance(sv.get(fld), str) or not sv[fld]:
            errors.append(f"selection_views.{fld} must be a non-empty string")


def _check_selection_view_overlap(data, errors):
    ov = data.get("selection_view_overlap")
    if not isinstance(ov, dict):
        errors.append("selection_view_overlap missing or not an object")
        return
    for key in ("top6_abs_vs_gini", "top6_abs_vs_random6",
                "top6_gini_vs_random6"):
        val = ov.get(key)
        if not (isinstance(val, int) and 0 <= val <= 6):
            errors.append(
                f"selection_view_overlap.{key} must be int in [0, 6], "
                f"got {val!r}"
            )


def _check_random6(data, features_by_id, errors):
    rnd = data.get("random6")
    if not isinstance(rnd, dict):
        errors.append("random6 missing or not an object")
        return
    feats = rnd.get("features") or []
    if len(feats) != 6 or len(set(feats)) != 6:
        errors.append(
            f"random6.features must have 6 unique IDs, got {feats}"
        )
    for fid in feats:
        if fid not in features_by_id:
            errors.append(
                f"random6.features references unknown feature id {fid!r}"
            )

    seed_str = rnd.get("random_feature_seed")
    seed_int = rnd.get("random_feature_seed_int")
    derived = rnd.get("derived_seed")
    if not isinstance(seed_str, str) or not seed_str.startswith("0x"):
        errors.append(
            f"random6.random_feature_seed must be a 0x-prefixed hex string, "
            f"got {seed_str!r}"
        )
    elif not isinstance(seed_int, int) or int(seed_str, 16) != seed_int:
        errors.append(
            f"random6.random_feature_seed_int={seed_int!r} does not match "
            f"int({seed_str!r}, 16)={int(seed_str, 16)}"
        )

    target_name = data.get("target")
    if (
        isinstance(seed_int, int)
        and isinstance(derived, int)
        and isinstance(target_name, str)
    ):
        expected_derived = _stable_target_seed(target_name, seed_int)
        if derived != expected_derived:
            errors.append(
                f"random6.derived_seed={derived!r} != "
                f"stable_target_seed({target_name!r}, {seed_int}) "
                f"= {expected_derived}"
            )

    mask = rnd.get("vec_mask")
    expected_mask = _vec_mask(feats)
    if mask != expected_mask:
        errors.append(
            f"random6.vec_mask {mask!r} != recomputed {expected_mask!r}"
        )

    details = rnd.get("feature_details")
    if not isinstance(details, list) or len(details) != len(feats):
        errors.append(
            "random6.feature_details must have exactly len(features) entries"
        )


def _check_standalone_masks(stats_path: Path, data, errors):
    base = stats_path.name[:-len("_statistics.json")]
    parent = stats_path.parent
    for view, suffix in (
        ("top6_abs_facfg_rds", "_top6_abs_facfg_rds_vec_mask.txt"),
        ("top6_gini",         "_top6_gini_vec_mask.txt"),
        ("random6",           "_random6_vec_mask.txt"),
    ):
        mask_path = parent / f"{base}{suffix}"
        if not mask_path.exists():
            errors.append(f"missing standalone mask file: {mask_path.name}")
            continue
        disk_mask = mask_path.read_text().strip()
        json_mask = data.get(view, {}).get("vec_mask")
        if disk_mask != json_mask:
            errors.append(
                f"{mask_path.name} ({disk_mask!r}) does not match "
                f"{view}.vec_mask ({json_mask!r})"
            )


def verify_one(stats_path: Path) -> list[str]:
    errors: list[str] = []
    with stats_path.open() as f:
        data = json.load(f)

    _expect(
        errors,
        data.get("kind") == "bofuzz-facfg-statistics",
        f"unsupported FACFG statistics kind: {data.get('kind')!r}",
    )
    _expect(
        errors,
        type(data.get("schema_version")) is int and data["schema_version"] == 4,
        f"expected schema_version=4 (got {data.get('schema_version')!r})",
    )
    _expect(
        errors,
        data.get("ranking_metric") == "abs_facfg_rds",
        f"ranking_metric != 'abs_facfg_rds' (got {data.get('ranking_metric')!r})",
    )
    _expect(
        errors,
        data.get("negative_scores_allowed_in_topk") is True,
        "negative_scores_allowed_in_topk must be True",
    )
    _expect(errors, "ranking_semantics" in data, "missing top-level ranking_semantics")

    features = _check_feature_rows(data, errors)
    if not features:
        return errors

    features_by_id = {row["feature_id"]: row for row in features}
    ranked_abs = sorted(features, key=lambda r: r["rank_by_abs_facfg_rds"])
    ranked_gini = sorted(features, key=lambda r: r["rank_by_gini"])

    _check_legacy_top4(data, features, errors)

    _check_selection_view_payload(
        "top6_abs_facfg_rds",
        data.get("top6_abs_facfg_rds"),
        [r["feature_id"] for r in ranked_abs[:6]],
        features_by_id,
        errors,
    )
    _check_selection_view_payload(
        "top6_gini",
        data.get("top6_gini"),
        [r["feature_id"] for r in ranked_gini[:6]],
        features_by_id,
        errors,
    )

    _check_selection_views_meta(data, errors)
    _check_selection_view_overlap(data, errors)
    _check_random6(data, features_by_id, errors)
    _check_standalone_masks(stats_path, data, errors)

    return errors


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=Path(__file__).resolve().parents[1] / "benchs")
    args = ap.parse_args()

    root = Path(args.root)
    total_negative_topk = 0
    overall_ok = True

    print(f"{'target':<12} {'fuzzer':<32} {'n_blocks':>10} "
          f"{'top4_signs':<24} {'top1_id':<6} {'top1_abs':>10} status")
    print("-" * 110)

    for target, fuzzer in TARGETS:
        stats = root / target / f"{fuzzer}_statistics.json"
        if not stats.exists():
            print(f"{target:<12} {fuzzer:<32} {'-':>10} {'-':<24} {'-':<6} {'-':>10} MISSING")
            overall_ok = False
            continue

        errs = verify_one(stats)
        with stats.open() as f:
            data = json.load(f)
        ranked = sorted(data["features"], key=lambda r: r["rank_by_abs_facfg_rds"])
        top4_signs = ",".join(r["sign"][:3] for r in ranked[:4])
        top1 = ranked[0]
        neg_in_topk = sum(1 for r in ranked[:6] if r["sign"] == "negative")
        total_negative_topk += neg_in_topk

        status = "OK" if not errs else f"FAIL({len(errs)})"
        print(f"{target:<12} {fuzzer:<32} {data['n_blocks']:>10} "
              f"{top4_signs:<24} {top1['feature_id']:<6} "
              f"{top1['abs_facfg_rds']:>10.4f} {status}")
        for e in errs:
            print(f"    - {e}")
        if errs:
            overall_ok = False

    print()
    print(f"Negative features appearing in top6 across all targets: {total_negative_topk}")
    print("RESULT:", "PASS" if overall_ok else "FAIL")
    return 0 if overall_ok else 1


if __name__ == "__main__":
    sys.exit(main())
