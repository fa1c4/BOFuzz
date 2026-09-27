use std::{
    fs,
    path::{Path, PathBuf},
};

use bofuzz::feature_sched::features_map::{
    compute_active_features, load_and_validate_feature_map, load_and_validate_schema,
    parse_vec_mask,
};
use tempfile::TempDir;

fn canonical_schema_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../static_analysis/features_schema.json")
}

fn write_map(path: &Path, names: &[String], sites: usize) {
    let map: serde_json::Map<String, serde_json::Value> = names
        .iter()
        .map(|name| (name.clone(), serde_json::json!(vec![0.25; sites])))
        .collect();
    fs::write(path, serde_json::to_vec(&map).unwrap()).unwrap();
}

#[test]
fn canonical_schema_and_full_mask_have_16_ordered_coordinates() {
    let schema = load_and_validate_schema(&canonical_schema_path()).unwrap();
    assert_eq!(schema.schema_version, 4);
    let active = compute_active_features(&schema, &vec![true; schema.features.len()]);
    assert_eq!(active.len(), 16);
    assert_eq!(active.first().unwrap().id, "I00");
    assert_eq!(active.last().unwrap().id, "S07");
    assert_eq!(parse_vec_mask("1111111111111111", 16).unwrap().len(), 16);
}

#[test]
fn explicit_seven_feature_ablation_keeps_seven_coordinates() {
    let schema = load_and_validate_schema(&canonical_schema_path()).unwrap();
    let mask = parse_vec_mask("1111111000000000", schema.features.len()).unwrap();
    let active = compute_active_features(&schema, &mask);
    assert_eq!(active.len(), 7);
    assert_eq!(active.last().unwrap().id, "I06");
}

#[test]
fn short_or_reordered_schema_is_rejected() {
    let temp = TempDir::new().unwrap();
    let mut value: serde_json::Value =
        serde_json::from_slice(&fs::read(canonical_schema_path()).unwrap()).unwrap();
    value["features"].as_array_mut().unwrap().truncate(7);
    let path = temp.path().join("schema.json");
    fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(load_and_validate_schema(&path)
        .unwrap_err()
        .contains("expected 16"));

    let canonical: serde_json::Value =
        serde_json::from_slice(&fs::read(canonical_schema_path()).unwrap()).unwrap();
    value = canonical;
    value["features"].as_array_mut().unwrap().swap(0, 1);
    fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(load_and_validate_schema(&path)
        .unwrap_err()
        .contains("feature 0"));
}

#[test]
fn map_must_match_all_schema_keys_and_sancov_sites() {
    let schema = load_and_validate_schema(&canonical_schema_path()).unwrap();
    let names: Vec<String> = schema.features.iter().map(|f| f.name.clone()).collect();
    let temp = TempDir::new().unwrap();
    let path = temp.path().join("target_features_map.json");

    write_map(&path, &names, 3);
    assert_eq!(
        load_and_validate_feature_map(&path, &schema, 3)
            .unwrap()
            .len(),
        16
    );
    assert!(load_and_validate_feature_map(&path, &schema, 4)
        .unwrap_err()
        .contains("sancov_sites"));

    write_map(&path, &names[..7], 3);
    assert!(load_and_validate_feature_map(&path, &schema, 3)
        .unwrap_err()
        .contains("missing feature"));
}

#[test]
fn missing_schema_and_invalid_masks_fail() {
    assert!(load_and_validate_schema(Path::new("/nonexistent/bofuzz/schema.json")).is_err());
    assert!(parse_vec_mask("1111111", 16).is_err());
    assert!(parse_vec_mask("0000000000000000", 16).is_err());
}
