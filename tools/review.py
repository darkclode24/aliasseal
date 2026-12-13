"""Check a trusted review before handing a candidate commit to the signer."""

import json
import os
import re
import subprocess


def approved_head(pr, reviews, reviewers):
    head = pr["head"]["sha"]
    if (
        pr["state"] != "open"
        or pr["draft"]
        or pr["base"]["ref"] != "main"
        or not re.fullmatch("[0-9a-f]{40}", head)
    ):
        raise ValueError("expected an open, non-draft PR against main")

    latest = {}
    for review in reviews:
        user = review.get("user") or {}
        uid = str(user.get("id"))
        if (
            uid not in reviewers
            or user.get("type") != "User"
            or user["id"] == pr["user"]["id"]
            or review["state"] in {"COMMENTED", "PENDING"}
        ):
            continue
        latest[uid] = review
    if any(r["state"] == "CHANGES_REQUESTED" for r in latest.values()):
        raise ValueError("a reviewer requested changes")
    if not any(
        r["state"] == "APPROVED" and r["commit_id"] == head for r in latest.values()
    ):
        raise ValueError("no independent approval for this revision")
    return head


def main():
    number = os.environ["PR_NUMBER"]
    reviewers = set(os.environ["REVIEWER_IDS"].split())
    if (
        not re.fullmatch("[1-9][0-9]*", number)
        or not reviewers
        or not all(re.fullmatch("[1-9][0-9]*", uid) for uid in reviewers)
    ):
        raise ValueError("provide a PR number and trusted numeric reviewer IDs")
    path = f"repos/{os.environ['GITHUB_REPOSITORY']}/pulls/{number}"

    def read(*args):
        return json.loads(subprocess.check_output(["gh", "api", *args]))

    pages = read(path + "/reviews?per_page=100", "--paginate", "--slurp")
    sha = approved_head(read(path), [r for page in pages for r in page], reviewers)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        summary.write(f"PR #{number} passed independent review at `{sha}`.\n")


if __name__ == "__main__":
    main()
