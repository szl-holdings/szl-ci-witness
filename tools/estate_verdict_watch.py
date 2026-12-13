#!/usr/bin/env python3
"""Estate CI verdict watch: head-SHA-bound CI verdicts for every active repo.

Born from the DEC12B CI-enforcement inventory (wave-logs
mesh/2026-12-12/ouroboros/dec12b-ci-inventory/): badge presence is not
enforcement. This tool re-derives, for every non-archived repo in the org,
whether the newest workflow run is BOUND to the current head SHA, and
classifies each repo:

  ENFORCED_GREEN  newest head-bound run succeeded
  RED_ON_HEAD     a head-bound run failed
  STALE_CI        head has moved past every recent run
  NO_CI           the repo has no runs at all
  NEUTRAL         newest head-bound run skipped/cancelled

Output: verdicts.jsonl, hash-chained like ci-witness.jsonl (each line
carries prev_sha256 of the prior line) plus a human summary. Read-only:
the watch witnesses; it never gates and never writes to other repos.
"""
import hashlib, json, os, sys, time, urllib.request

ORG = os.environ.get("VERDICT_ORG", "szl-holdings")
API = "https://api.github.com"
TOKEN = os.environ["GITHUB_TOKEN"]
PER_PAGE = 100

def api(path):
    req = urllib.request.Request(API + path, headers={
        "Authorization": "Bearer " + TOKEN,
        "Accept": "application/vnd.github+json",
        "User-Agent": "estate-verdict-watch",
    })
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())

def list_repos():
    repos = []
    for page in range(1, 10):
        batch = api(f"/orgs/{ORG}/repos?per_page={PER_PAGE}&page={page}&type=public")
        repos.extend(batch)
        if len(batch) < PER_PAGE:
            break
    return [r["name"] for r in repos if not r["archived"]]

def head_sha(repo):
    d = api(f"/repos/{ORG}/{repo}/git/ref/heads/main")
    return d["object"]["sha"]

def latest_runs(repo):
    d = api(f"/repos/{ORG}/{repo}/actions/runs?per_page=5")
    runs = d.get("workflow_runs", [])
    return [
        {
            "conclusion": r["conclusion"],
            "status": r["status"],
            "head_sha": r["head_sha"],
            "created_at": r["created_at"],
            "name": r["name"],
        }
        for r in runs
    ]

def classify(head, runs):
    if not runs:
        return "NO_CI", {}
    bound = [r for r in runs if r["head_sha"] == head]
    if not bound:
        return "STALE_CI", {"last_run": max(r["created_at"] for r in runs)}
    newest = bound[0]
    reds = [r for r in bound if r["conclusion"] == "failure"]
    if reds:
        return "RED_ON_HEAD", {"workflow": reds[0]["name"]}
    if newest["status"] != "completed":
        return "NEUTRAL", {"running": newest["name"]}
    if newest["conclusion"] == "success":
        return "ENFORCED_GREEN", {}
    return "NEUTRAL", {"conclusion": newest["conclusion"]}

def main():
    repos = list_repos()
    counts = {}
    reds = []
    prev = "0" * 64
    lines = []
    for repo in sorted(repos):
        try:
            head = head_sha(repo)
            runs = latest_runs(repo)
            verdict, detail = classify(head, runs)
        except Exception as exc:
            verdict, detail = "PROBE_ERROR", {"error": repr(exc)[:120]}
        counts[verdict] = counts.get(verdict, 0) + 1
        if verdict == "RED_ON_HEAD":
            reds.append({"repo": repo, **detail})
        record = {
            "repo": repo,
            "verdict": verdict,
            "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "prev_sha256": prev,
        }
        if detail:
            record["detail"] = detail
        blob = json.dumps(record, sort_keys=True)
        prev = hashlib.sha256(blob.encode()).hexdigest()
        record["sha256"] = prev
        lines.append(json.dumps(record, sort_keys=True))
        time.sleep(0.15)
    with open("verdicts.jsonl", "w") as fh:
        fh.write("\n".join(lines) + "\n")
    summary = [
        "## Estate CI verdict watch",
        "",
        f"- repos swept: {len(lines)}",
        "- " + " · ".join(f"{k}: {v}" for k, v in sorted(counts.items())),
        f"- RED_ON_HEAD: {json.dumps(reds) if reds else 'none'}",
        f"- chain head: {prev}",
        "",
        "Full hash-chained record in the verdicts.jsonl artifact.",
    ]
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as fh:
        fh.write("\n".join(summary) + "\n")
    print(json.dumps({"repos": len(lines), "counts": counts, "reds": reds, "chain_head": prev}, indent=1))

if __name__ == "__main__":
    main()