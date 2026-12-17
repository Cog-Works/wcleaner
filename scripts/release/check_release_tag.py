"""Fail closed unless an existing canonical lightweight tag names this protected main tip."""
import argparse
import json
from release_version import view
import os
from pathlib import Path
import re
import subprocess
from urllib.request import Request, urlopen

def main(stamp=False):
    tag = os.environ["RELEASE_TAG"]
    sha = os.environ["GITHUB_SHA"]
    inputs = view(tag)
    event = os.getenv("GITHUB_EVENT_NAME")
    ref = os.getenv("GITHUB_REF")
    valid_source = ((event == "workflow_dispatch" and ref == "refs/heads/main"
                     and os.getenv("GITHUB_REF_PROTECTED") == "true")
                    or (event == "push" and ref == f"refs/tags/{tag}"))
    if not (re.fullmatch(r"[0-9a-f]{40}", sha)
            and subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() == sha
            and os.getenv("GITHUB_REPOSITORY") == "suryavamsi6/wcleaner"
            and valid_source):
        raise ValueError("Expected protected main dispatch or a canonical release tag push")
    if event == "push":
        request = Request("https://api.github.com/repos/suryavamsi6/wcleaner/branches/main",
                          headers={"Accept": "application/vnd.github+json",
                                   "User-Agent": "wcleaner-release-gate"})
        with urlopen(request, timeout=15) as response:
            branch = json.load(response)
        if (branch.get("name") != "main" or branch.get("protected") is not True
                or branch.get("commit", {}).get("sha") != sha):
            raise ValueError("Tag push must name the current protected main tip")
    tagref = "refs/tags/" + tag
    actual = subprocess.check_output(["git", "ls-remote", "https://github.com/suryavamsi6/wcleaner.git",
                                      tagref, tagref + "^{}", "refs/heads/main"], text=True)
    expected = {f"{sha}\t{tagref}", f"{sha}\trefs/heads/main"}
    if set(actual.splitlines()) != expected:
        raise ValueError("The tag must be lightweight and equal the current reviewed main tip")

    if stamp:
        if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"], text=True).strip():
            raise ValueError("Cannot stamp a modified source checkout")
        for path, content in inputs.items():
            Path(path).write_bytes(content)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--stamp", action="store_true")
    main(parser.parse_args().stamp)
