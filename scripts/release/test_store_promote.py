import copy
import unittest
from unittest.mock import Mock

from store_promote import APP, promote, recipe

OLD = {"fileName": "earlier.msix", "version": "1.2.2.0", "architecture": "X64",
       "fileStatus": "Uploaded", "minimumSystemRam": "None", "minimumDirectXVersion": "None"}
LIVE = {"status": "Published", "applicationPackages": [OLD], "listings": {"en-us": {}},
        "applicationCategory": "UtilitiesAndTools", "pricing": {"priceId": "Free"},
        "visibility": "Public"}
APP_STATE = {"pendingApplicationSubmission": None, "lastPublishedApplicationSubmission": {"id": "111"}}
NAME = "WCleaner-1.2.3.0-x64.msix"


class Promotion(unittest.TestCase):
    def test_holds_certification_without_any_publication_endpoint(self):
        payload = recipe(LIVE, NAME, "1.2.3.0")
        draft = LIVE | {"id": "222", "status": "PendingCommit", "fileUploadUrl": "mock"}
        updated = payload | {"id": "222", "status": "PendingCommit"}
        api = Mock(side_effect=[APP_STATE, LIVE, draft, updated, updated, {"status": "CommitStarted"}])
        upload = Mock()
        promote(api, upload, "111", NAME, "1.2.3.0")
        upload.assert_called_once_with("mock")
        self.assertEqual(payload["targetPublishMode"], "Manual")
        self.assertEqual(api.call_args.args, (APP + "/submissions/222/commit", "POST"))
        self.assertEqual([x.args[1] for x in api.call_args_list if len(x.args) > 1],
                         ["POST", "PUT", "POST"])

    def test_human_draft_blocks_all_writes(self):
        api = Mock(return_value=APP_STATE | {"pendingApplicationSubmission": {"id": "123"}})
        upload = Mock()
        with self.assertRaises(RuntimeError):
            promote(api, upload, "111", NAME, "1.2.3.0")
        api.assert_called_once_with(APP)
        upload.assert_not_called()

    def test_protect_original_listing_and_package_configuration(self):
        original = copy.deepcopy(LIVE)
        for version in ("1.2.2.0", "1.2.1.0"):
            with self.assertRaises(RuntimeError):
                recipe(LIVE, NAME, version)
        out = recipe(LIVE, NAME, "1.2.3.0")
        self.assertEqual(LIVE, original)
        self.assertEqual(out["listings"], original["listings"])
        self.assertEqual(out["applicationPackages"][0]["fileStatus"], "PendingDelete")

    def test_hold_mismatch_stops_before_upload_or_commit(self):
        draft = LIVE | {"id": "222", "status": "PendingCommit", "fileUploadUrl": "mock"}
        api = Mock(side_effect=[APP_STATE, LIVE, draft, {"targetPublishMode": "Immediate"}])
        upload = Mock()
        with self.assertRaises(RuntimeError):
            promote(api, upload, "111", NAME, "1.2.3.0")
        self.assertEqual(len(api.call_args_list), 4)
        upload.assert_not_called()


if __name__ == "__main__":
    unittest.main()
