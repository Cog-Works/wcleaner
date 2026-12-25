"""Offline tests for version allocation and deterministic package provenance."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import release_version as v

SHA = "a" * 40
OTHER = "b" * 40


class ReleaseVersionTests(unittest.TestCase):
    def test_picks_numeric_next_patch_with_floor(self):
        self.assertEqual(v.next_tag((1, 2, 3), SHA, {}), ("v1.2.3", True))
        self.assertEqual(v.next_tag((1, 2, 3), SHA, {"refs/tags/v1.2.9": OTHER,
                                                  "refs/tags/v1.2.10": OTHER}), ("v1.2.11", True))

    def test_idempotent_and_conflicting_source_identity(self):
        refs = {"refs/tags/v1.2.3": SHA, "refs/tags/v1.2.4": OTHER}
        self.assertEqual(v.next_tag((1, 2, 3), SHA, refs), ("v1.2.3", False))
        for wrong in ({"refs/tags/v1.2.5": SHA}, {"refs/tags/v1.2.3^{}": SHA}):
            with self.assertRaises(ValueError):
                v.next_tag((1, 2, 3), SHA, refs | wrong)

    def test_msi_bounds(self):
        with self.assertRaises(ValueError):
            v.next_tag((1, 2, 3), SHA, {"refs/tags/v1.3.0": OTHER})
        self.assertEqual(v.parse("v255.255.65535"), (255, 255, 65535))
        for tag in ("v256.0.0", "v1.256.0", "v1.2.65536", "v1.02.3", "v0.2.3", "v1.2.3.0"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                v.parse(tag)
        with self.assertRaises(ValueError):
            v.next_tag((1, 2, 3), SHA, {"refs/tags/v1.2.65535": OTHER})

    def test_immutable_input_transform(self):
        supplied = {"Cargo.toml": '[workspace.package]\nversion = "1.2.3"\n',
                    "Cargo.lock": 'version = 4\n[[package]]\nname = "wcleaner-core"\nversion = "1.2.3"\n'
                                  '[[package]]\nname = "dependency"\nversion = "1.2.3"\n'}
        with patch.object(v, "original", lambda path, source: supplied[path]):
            view = v.view("v1.2.4")
            self.assertIn(b'version = "1.2.4"', view["Cargo.toml"])
            self.assertIn(b'name = "wcleaner-core"\nversion = "1.2.4"', view["Cargo.lock"])
            self.assertIn(b'name = "dependency"\nversion = "1.2.3"', view["Cargo.lock"])
            with self.assertRaises(ValueError):
                v.view("v1.3.4")

    def test_allocation_post_only_on_current_protected_tip_and_no_second_dispatch(self):
        for existing, current, writes, reported in ((False, True, 1, True), (True, True, 0, False),
                                                    (False, False, 0, False)):
            with tempfile.TemporaryDirectory() as temp:
                out = Path(temp) / "out"
                env = {"GITHUB_SHA": SHA, "GITHUB_REPOSITORY": v.REPO, "GITHUB_EVENT_NAME": "workflow_dispatch",
                       "GITHUB_REF": "refs/heads/main", "GITHUB_REF_PROTECTED": "true", "GITHUB_OUTPUT": str(out)}
                remote = {"refs/heads/main": SHA, "refs/tags/v1.2.3": SHA}
                initial = remote if existing else {"refs/heads/main": SHA}
                with patch.dict(os.environ, env, clear=True), patch.object(v, "branch_is_current", return_value=current), \
                        patch.object(v, "ci_passed", return_value=True), \
                        patch.object(v, "run", return_value=SHA) as cli, \
                        patch.object(v, "original", return_value='[workspace.package]\nversion = "1.2.3"'), \
                        patch.object(v, "refs", side_effect=[initial, remote]):
                    v.allocate()
                self.assertEqual(sum(call.args[:2] == ("gh", "api") for call in cli.call_args_list), writes)
                self.assertEqual(out.is_file(), reported)


    def test_allocation_refuses_untested_commits_and_merges(self):
        env = {"GITHUB_SHA": SHA, "GITHUB_REPOSITORY": v.REPO, "GITHUB_EVENT_NAME": "workflow_dispatch",
               "GITHUB_REF": "refs/heads/main", "GITHUB_REF_PROTECTED": "true"}
        for event, passed, message in (("push", True, "started on protected main"),
                                       ("workflow_dispatch", False, "has not passed")):
            with self.subTest(event=event), patch.dict(os.environ, env | {"GITHUB_EVENT_NAME": event}, clear=True), \
                    patch.object(v, "branch_is_current", return_value=True), \
                    patch.object(v, "ci_passed", return_value=passed), \
                    patch.object(v, "run", return_value=SHA) as cli:
                with self.assertRaisesRegex(ValueError, message):
                    v.allocate()
                self.assertFalse(any(call.args[:1] == ("gh",) for call in cli.call_args_list))

    def test_only_the_newest_main_run_of_this_commit_counts_as_passed(self):
        good = {"id": 2, "head_sha": SHA, "head_branch": "main", "event": "push",
                "status": "completed", "conclusion": "success"}
        for runs, expected in (([good], True), ([], False),
                               ([good | {"head_sha": OTHER}], False), ([good | {"event": "pull_request"}], False),
                               ([good | {"status": "in_progress", "conclusion": None}], False),
                               ([good, good | {"id": 3, "conclusion": "failure"}], False),
                               ([good, good | {"id": 1, "conclusion": "failure"}], True)):
            with self.subTest(runs=runs), patch.object(v, "run", return_value=json.dumps({"workflow_runs": runs})):
                self.assertEqual(v.ci_passed(SHA), expected)


if __name__ == "__main__":
    unittest.main()
