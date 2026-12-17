"""Submit exactly one reviewed MSIX update for certification with a manual publish hold."""
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlencode, urlsplit
import zipfile

STORE = "manage.devcenter.microsoft.com"
APP = "/v1.0/my/applications/9MZCZ1M9D193"
WRITABLE = """applicationCategory pricing visibility listings hardwarePreferences automaticBackupEnabled
canInstallOnRemovableMedia isGameDvrEnabled gamingOptions hasExternalInAppProducts meetAccessibilityGuidelines
notesForCertification packageDeliveryOptions enterpriseLicensing allowMicrosftDecideAppAvailabilityToFutureDeviceFamilies
allowTargetFutureDeviceFamilies trailers""".split()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def request(host, path, method="GET", headers=None, body=None, expect_json=True):
    # HTTPSConnection does not follow redirects. In particular, a SAS upload never receives a bearer.
    connection = http.client.HTTPSConnection(host, timeout=120)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        require(200 <= response.status < 300, f"Service returned HTTP {response.status}")
        data = response.read(8 * 1024 * 1024 + 1)
        require(len(data) <= 8 * 1024 * 1024, "Unexpected response size")
        return json.loads(data) if expect_json else None
    finally:
        connection.close()


def number(value):
    require(isinstance(value, str) and bool(re.fullmatch("[0-9]{1,32}", value)), "Invalid submission ID")
    return value


def quad(value):
    require(isinstance(value, str) and bool(re.fullmatch(r"\d{1,5}(?:\.\d{1,5}){3}", value)), "Invalid package version")
    return tuple(map(int, value.split(".")))


def recipe(source, filename, version):
    require(source.get("status") == "Published", "First submission must already be published")
    packages = source["applicationPackages"]
    require(len(packages) == 1, "Expected one existing x64 package")
    prior = packages[0]
    require(prior["architecture"].lower() == "x64" and prior["fileStatus"] == "Uploaded"
            and quad(prior["version"]) < quad(version) and prior["fileName"] != filename,
            "Expected a newer version of the existing x64 package")
    require(set(("applicationCategory", "pricing", "visibility", "listings")) <= source.keys(),
            "Published metadata is incomplete")
    payload = {key: source[key] for key in WRITABLE if key in source}
    payload["targetPublishMode"] = "Manual"
    payload["targetPublishDate"] = "1601-01-01T00:00:00Z"
    minimums = {key: prior[key] for key in ("minimumDirectXVersion", "minimumSystemRam")}
    payload["applicationPackages"] = [
        dict(minimums, fileName=prior["fileName"], fileStatus="PendingDelete"),
        dict(minimums, fileName=filename, fileStatus="PendingUpload"),
    ]
    return payload


def promote(api, upload, expected, filename, version):
    app = api(APP)
    require("pendingApplicationSubmission" in app and app["pendingApplicationSubmission"] is None,
            "Pending Store submission exists or could not be ruled out")
    require(number(app["lastPublishedApplicationSubmission"]["id"]) == expected,
            "The expected published submission changed")
    collection = APP + "/submissions"
    published = api(collection + "/" + expected)
    payload = recipe(published, filename, version)
    # Do not retry writes, recover an unrelated draft, or delete any submission.
    draft = api(collection, "POST")
    identifier = number(draft["id"])
    print(f"Created Store draft {identifier}; inspect this ID before any recovery.", flush=True)
    draft_path = collection + "/" + identifier
    require(draft.get("status") == "PendingCommit" and identifier != expected,
            "Unexpected draft status")
    for key in payload.keys() & set(WRITABLE):
        require(draft.get(key) == published.get(key), "Cloned listing differs from published listing")
    require(draft.get("applicationPackages") == published.get("applicationPackages"),
            "Cloned packages differ from published packages")
    sas = draft["fileUploadUrl"]
    updated = api(draft_path, "PUT", payload)
    require(updated.get("targetPublishMode") == "Manual", "Store did not retain manual publish mode")
    upload(sas)
    current = api(draft_path)
    require(current.get("id") == identifier and current.get("status") == "PendingCommit"
            and current.get("targetPublishMode") == "Manual", "Manual hold was not verified")
    require({(p["fileName"], p["fileStatus"]) for p in current["applicationPackages"]}
            == {(p["fileName"], p["fileStatus"]) for p in payload["applicationPackages"]},
            "Draft package list changed")
    for key in payload.keys() & set(WRITABLE):
        require(current.get(key) == published.get(key), "Draft listing changed")
    receipt = api(draft_path + "/commit", "POST")
    require(receipt.get("status") == "CommitStarted", "Check Partner Center; commit status is uncertain")
    print(f"Store accepted {identifier} for processing with manual publication. This is not certification or publication.")


def main():
    require(os.getenv("GITHUB_ACTIONS") == "true" and os.getenv("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and os.getenv("GITHUB_REPOSITORY") == "suryavamsi6/wcleaner"
            and os.getenv("GITHUB_REF_PROTECTED") == "true"
            and os.getenv("GITHUB_REF") == "refs/heads/main", "Requires approved protected-main dispatch")
    folder = Path(sys.argv[1])
    metadata = json.loads((folder / "BUILD.json").read_text())
    tag = os.environ["RELEASE_TAG"]
    require(re.fullmatch(r"v[1-9]\d*\.(0|[1-9]\d*)\.(0|[1-9]\d*)", tag)
            and metadata["application_version"] == tag[1:]
            and metadata["package_version"] == tag[1:] + ".0"
            and metadata["source_sha"] == os.environ["GITHUB_SHA"]
            and metadata["workflow_run_id"] == os.environ["GITHUB_RUN_ID"]
            and metadata["workflow_run_attempt"] == os.environ["GITHUB_RUN_ATTEMPT"]
            and metadata["source_lane"] == "protected-main" and metadata["store_channel"] is True
            and metadata["package_kind"] == "store-draft", "MSIX provenance did not match approved release")
    version = metadata["package_version"]
    filename = f"WCleaner-{version}-x64.msix"
    package = (folder / filename).read_bytes()
    require(hashlib.sha256(package).hexdigest() == metadata["sha256"], "MSIX checksum mismatch")
    expected = number(os.environ["STORE_PUBLISHED_SUBMISSION_ID"])
    uuid = r"[0-9a-fA-F-]{36}"
    tenant, client = os.environ["STORE_TENANT_ID"], os.environ["STORE_CLIENT_ID"]
    require(re.fullmatch(uuid, tenant) and re.fullmatch(uuid, client), "Invalid Entra configuration")
    auth = request("login.microsoftonline.com", f"/{tenant}/oauth2/token", "POST",
                   {"Content-Type": "application/x-www-form-urlencoded"},
                   urlencode({"grant_type": "client_credentials", "resource": f"https://{STORE}",
                              "client_id": client, "client_secret": os.environ["STORE_CLIENT_SECRET"]}))
    token = auth["access_token"]

    def api(path, method="GET", body=None):
        return request(STORE, path, method, {"Authorization": f"Bearer {token}",
                                               "Content-Type": "application/json"},
                       None if body is None else json.dumps(body).encode())

    def upload(value):
        sas = urlsplit(value)
        require(sas.scheme == "https" and re.fullmatch(r"productingestionbin[0-9]+\.blob\.core\.windows\.net", sas.netloc)
                and sas.path.startswith("/ingestion/") and sas.query and not sas.fragment, "Unexpected Store upload target")
        memory = io.BytesIO()
        with zipfile.ZipFile(memory, "w", zipfile.ZIP_STORED) as bundle:
            bundle.writestr(filename, package)
        request(sas.netloc, sas.path + "?" + sas.query, "PUT",
                {"x-ms-blob-type": "BlockBlob", "Content-Type": "application/zip"},
                memory.getvalue(), expect_json=False)

    promote(api, upload, expected, filename, version)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Arbitrary response bodies, exceptions or SAS URLs must never appear in job logs.
        print(str(error) if type(error) is RuntimeError else "Store submission could not be verified.",
              file=sys.stderr)
        print("Inspect Partner Center before retrying; never delete or edit an API-created draft blindly.",
              file=sys.stderr)
        sys.exit(1)
