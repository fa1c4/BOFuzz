#!/usr/bin/env python3
"""Validate a full-schema BOFuzz artifact and write a hash manifest."""

import argparse
import hashlib
import json
import math
from pathlib import Path


CANONICAL_NAMES = (
    "bb_instruction_count", "numeric_immediate_count", "string_literal_ref_count",
    "const_data_ref_count", "cmp_inst_count", "arith_bitwise_count", "mem_inst_count",
    "call_count", "cfg_in_degree", "cfg_out_degree", "static_descendant_count",
    "static_ancestor_count", "entry_depth", "loop_nesting_depth", "loop_boundary_flag",
    "centrality",
)


def read_json(path):
    def reject_constant(value):
        raise ValueError(f"non-finite JSON constant {value}")
    return json.loads(path.read_text(encoding="utf-8"), parse_constant=reject_constant)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_document_header(document, path, name_field, name, schema_version):
    require(isinstance(document, dict), f"{path}: expected JSON object")
    require(document.get(name_field) == name,
            f"{path}: expected {name_field}={name!r}, got {document.get(name_field)!r}")
    actual_version = document.get("schema_version")
    require(type(actual_version) is int and actual_version == schema_version,
            f"{path}: expected schema_version={schema_version}, got {actual_version!r}")


def validate_schema(path):
    schema = read_json(path)
    require(type(schema.get("schema_version")) is int and schema["schema_version"] == 4,
            f"{path}: expected schema_version=4")
    features = schema.get("features")
    require(isinstance(features, list) and len(features) == 16,
            f"{path}: expected 16 schema features")
    for index, (feature, name) in enumerate(zip(features, CANONICAL_NAMES)):
        feature_id = f"I{index:02d}" if index < 8 else f"S{index - 8:02d}"
        require(isinstance(feature, dict) and
                feature.get("id") == feature_id and feature.get("name") == name,
                f"{path}: feature {index} must be {feature_id}:{name}")
    return [feature["name"] for feature in features]


def validate_target(map_path, names, artifact_dir):
    stem = map_path.name.removesuffix("_features_map.json")
    binary = map_path.with_name(stem)
    facfg_path = map_path.with_name(stem + "_sancov_facfg.json")
    candidate_path = map_path.with_name(stem + "_v_candidates.json")
    require(binary.is_file(), f"{map_path}: missing target binary {binary}")
    require(facfg_path.is_file(), f"{map_path}: missing sancov FACFG {facfg_path}")
    facfg = read_json(facfg_path)
    validate_document_header(facfg, facfg_path, "kind", "bofuzz-sancov-facfg", 4)
    sites = facfg.get("n_sancov_sites")
    require(type(sites) is int and sites > 0, f"{facfg_path}: invalid sancov site count")
    for direction in ("successors", "predecessors"):
        rows = facfg.get(direction)
        require(isinstance(rows, list) and len(rows) == sites,
                f"{facfg_path}: {direction} length differs from sancov sites")
        require(all(isinstance(row, list) and all(type(node) is int and 0 <= node < sites
                                                  for node in row) for row in rows),
                f"{facfg_path}: invalid {direction} index")
    feature_map = read_json(map_path)
    require(isinstance(feature_map, dict) and set(feature_map) == set(names),
            f"{map_path}: feature keys differ from canonical schema")
    for name in names:
        values = feature_map[name]
        require(isinstance(values, list) and len(values) == sites,
                f"{map_path}: {name} length differs from sancov sites {sites}")
        require(all(type(value) in (int, float) and math.isfinite(value)
                    and 0 <= value <= 1.000001 for value in values),
                f"{map_path}: {name} contains an invalid value")
    files = {"binary": binary, "feature_map": map_path, "sancov_facfg": facfg_path}
    candidates = 0
    if candidate_path.exists():
        vectors = read_json(candidate_path)
        require(isinstance(vectors, list) and len(vectors) > 0,
                f"{candidate_path}: candidate list is empty")
        for index, vector in enumerate(vectors):
            require(isinstance(vector, list) and len(vector) == 16 and
                    all(type(value) in (int, float) and math.isfinite(value) and value >= 0
                        for value in vector) and sum(vector) > 0,
                    f"{candidate_path}: candidate {index} is not a 16-coordinate simplex")
        candidates = len(vectors)
        files["candidates"] = candidate_path
    return {
        "target": stem,
        "schema_dim": 16,
        "active_mask": "1" * 16,
        "map_dim": len(feature_map),
        "sancov_sites": sites,
        "candidate_dim": 16 if candidates else None,
        "candidate_count": candidates,
        "files": {kind: {"path": str(path.relative_to(artifact_dir)), "sha256": sha256(path)}
                  for kind, path in files.items()},
    }


def main():
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-dir", type=Path, default=root / "benchs")
    parser.add_argument("--schema", type=Path, default=root / "static_analysis/features_schema.json")
    manifest_option = parser.add_mutually_exclusive_group(required=True)
    manifest_option.add_argument("--manifest-out", type=Path)
    manifest_option.add_argument("--verify-manifest", type=Path)
    args = parser.parse_args()
    names = validate_schema(args.schema)
    artifact_dir = args.artifact_dir.resolve()
    maps = sorted(artifact_dir.glob("*/*_features_map.json"))
    require(maps, f"{args.artifact_dir}: no target feature maps found")
    targets = []
    for path in maps:
        local_schema = path.parent / "features_schema.json"
        if local_schema.exists():
            require(validate_schema(local_schema) == names,
                    f"{local_schema}: differs from canonical schema")
        target = validate_target(path, names, artifact_dir)
        print(f"{path.parent.name}/{target['target']}: schema=16 mask={target['active_mask']} "
              f"map=16 candidates={target['candidate_count']} sites={target['sancov_sites']}")
        targets.append(target)
    try:
        schema_label = str(args.schema.resolve().relative_to(root))
    except ValueError:
        schema_label = args.schema.name
    manifest = {
        "format": "bofuzz-full16-artifact",
        "schema_version": 4,
        "artifact_dir": artifact_dir.name,
        "schema": {"path": schema_label, "sha256": sha256(args.schema)},
        "feature_names": names,
        "default_mask": "1" * 16,
        "targets": targets,
    }
    if args.verify_manifest:
        saved_manifest = read_json(args.verify_manifest)
        validate_document_header(saved_manifest, args.verify_manifest, "format",
                                 "bofuzz-full16-artifact", 4)
        require(saved_manifest == manifest,
                f"{args.verify_manifest}: artifact content differs from manifest")
        print(f"verified {len(targets)} targets against {args.verify_manifest}")
    else:
        args.manifest_out.parent.mkdir(parents=True, exist_ok=True)
        args.manifest_out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print(f"validated {len(targets)} targets; manifest: {args.manifest_out}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise SystemExit(f"artifact validation failed: {error}")
