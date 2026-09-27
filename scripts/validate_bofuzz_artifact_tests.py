import json
import tempfile
import unittest
from pathlib import Path

from validate_bofuzz_artifact import (
    CANONICAL_NAMES, validate_document_header, validate_target,
)


class ArtifactValidatorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        target_dir = self.root / "sample"
        target_dir.mkdir()
        self.map_path = target_dir / "target_features_map.json"
        (target_dir / "target").write_bytes(b"synthetic target")
        (target_dir / "target_sancov_facfg.json").write_text(json.dumps({
            "schema_version": 4,
            "kind": "bofuzz-sancov-facfg",
            "n_sancov_sites": 2,
            "successors": [[1], []],
            "predecessors": [[], [0]],
        }))

    def write_map(self, names):
        self.map_path.write_text(json.dumps({name: [0.25, 0.5] for name in names}))

    def test_valid_full_artifact(self):
        self.write_map(CANONICAL_NAMES)
        result = validate_target(self.map_path, CANONICAL_NAMES, self.root)
        self.assertEqual(result["map_dim"], 16)
        self.assertEqual(result["active_mask"], "1" * 16)
        self.assertEqual(result["files"]["feature_map"]["path"],
                         "sample/target_features_map.json")
        self.assertEqual(result["files"]["sancov_facfg"]["path"],
                         "sample/target_sancov_facfg.json")

    def test_rejects_wrong_facfg_kind_and_site_count(self):
        self.write_map(CANONICAL_NAMES)
        path = self.map_path.with_name("target_sancov_facfg.json")
        graph = json.loads(path.read_text())
        graph["kind"] = "wrong-graph"
        path.write_text(json.dumps(graph))
        with self.assertRaisesRegex(ValueError, "expected kind='bofuzz-sancov-facfg'"):
            validate_target(self.map_path, CANONICAL_NAMES, self.root)

        graph["kind"] = "bofuzz-sancov-facfg"
        graph["n_sancov_sites"] = 3
        path.write_text(json.dumps(graph))
        with self.assertRaisesRegex(ValueError, "length differs from sancov sites"):
            validate_target(self.map_path, CANONICAL_NAMES, self.root)

    def test_rejects_missing_or_invalid_facfg_version(self):
        self.write_map(CANONICAL_NAMES)
        path = self.map_path.with_name("target_sancov_facfg.json")
        graph = json.loads(path.read_text())
        for invalid in (None, True, 4.0, "4", 2):
            with self.subTest(schema_version=invalid):
                candidate = dict(graph)
                if invalid is None:
                    candidate.pop("schema_version")
                else:
                    candidate["schema_version"] = invalid
                path.write_text(json.dumps(candidate))
                with self.assertRaisesRegex(ValueError, "expected schema_version=4"):
                    validate_target(self.map_path, CANONICAL_NAMES, self.root)

    def test_manifest_header_checks_format_and_numeric_version(self):
        manifest = {"format": "bofuzz-full16-artifact", "schema_version": 4}
        validate_document_header(manifest, self.root, "format", "bofuzz-full16-artifact", 4)
        with self.assertRaisesRegex(ValueError, "expected format="):
            validate_document_header({**manifest, "format": "wrong-format"}, self.root,
                                     "format", "bofuzz-full16-artifact", 4)
        with self.assertRaisesRegex(ValueError, "expected schema_version=4"):
            validate_document_header({"format": manifest["format"]}, self.root,
                                     "format", "bofuzz-full16-artifact", 4)

    def test_rejects_seven_key_map_and_seven_coordinate_candidates(self):
        self.write_map(CANONICAL_NAMES[:7])
        with self.assertRaisesRegex(ValueError, "feature keys"):
            validate_target(self.map_path, CANONICAL_NAMES, self.root)
        self.write_map(CANONICAL_NAMES)
        candidate_path = self.map_path.with_name("target_v_candidates.json")
        candidate_path.write_text(json.dumps([[1 / 7] * 7]))
        with self.assertRaisesRegex(ValueError, "16-coordinate"):
            validate_target(self.map_path, CANONICAL_NAMES, self.root)


if __name__ == "__main__":
    unittest.main()
