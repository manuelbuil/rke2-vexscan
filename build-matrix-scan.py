#!/usr/bin/env python3
"""build-matrix-scan.py -- scan a set of RKE2 releases' fleet lists by
component, each component exactly once per tag it needs, then reconstruct
each release's own batch report and every CVE's fix tag from that single
sweep.

Called by scan-matrix.sh, one directory per release, each already holding:
  <dir>/release.txt            -- the literal RKE2 release tag
  <dir>/fleet.txt               -- that release's own fleet list (preferred), or
  <dir>/fleet.txt.remote-url    -- a URL to a bare image list, when
                                    gen-rke2-vexscan failed for this release

Writes <dir>/scan.json for every release, in the same batch shape scan.sh's
own --release mode would have produced scanning it alone, plus a shared
reports/releases/fix_info.json.

The approach: for every component (image repo) pinned by any release in the
matrix, resolve its full published tag history (./check-latest-tags) and scan
the entire range from the *oldest* tag any release currently pins to that
component's own *latest* published tag, inclusive -- once. Every release's
own current pin falls inside its own component's range by construction, so
this single sweep replaces what used to be three separate passes (scan
current tags, scan latest tags, binary-search for each CVE's fix point):
there's nothing left to search for afterward, every CVE's fix tag is read
straight off the already-scanned range by walking forward until it
disappears. Simpler, and -- for a matrix where current pins are spread across
most of a component's own history, which is the common case here -- not
meaningfully more expensive than the binary search it replaces, since that
search ended up probing nearly the whole range anyway.

Python 3.8+, standard library only, matching the rest of this project.
"""

import json
import os
import re
import subprocess
import sys
import urllib.request

VEXHUB = "https://github.com/rancher/vexhub"
PREFER_VENDOR = "suse"
SEVERITY = "CRITICAL,HIGH"
WORK_DIR = "reports/releases"
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
EXCULPATORY = ("not_affected", "fixed")

# Not independently patchable: these ship at whatever version RKE2 itself
# pins, and moving either to a different tag means running a different
# Kubernetes version, not applying a fix to a sidecar. There is no
# remediation to show for them other than "upgrade RKE2", so they're
# excluded from scanning and from the site entirely rather than publishing
# a CVE list with no actionable answer attached to it.
EXCLUDED_COMPONENTS = {"rke2-runtime", "hardened-kubernetes"}


# Optional: scan images from another registry than the one the fleet lists
# name (they say docker.io/...). SCAN_REGISTRY=registry.rancher.com pulls
# rancher/* from there instead, avoiding Docker Hub's pull limits. Everything
# downstream (reports, fix_info.json, tags/) keeps the docker.io/ names:
# refs are rewritten only for the vexscan batch, and targets are mapped back.
SCAN_REGISTRY = os.environ.get("SCAN_REGISTRY", "").strip().rstrip("/")


def to_scan_ref(ref):
    if SCAN_REGISTRY and ref.startswith("docker.io/"):
        return SCAN_REGISTRY + "/" + ref[len("docker.io/"):]
    return ref


def from_scan_target(target):
    if SCAN_REGISTRY and target.startswith(SCAN_REGISTRY + "/"):
        return "docker.io/" + target[len(SCAN_REGISTRY) + 1:]
    return target


def results_by_target(doc):
    """{canonical target: result}, undoing the SCAN_REGISTRY rewrite."""
    out = {}
    for r in doc.get("results") or []:
        if r and r.get("target"):
            r["target"] = from_scan_target(r["target"])
            out[r["target"]] = r
    return out


# Repos where only the tags releases pin, plus the latest build of each
# version (the tag minus its -buildYYYYMMDD suffix), are scanned. The builds in
# between are skipped: they are rebuilds of the same upstream version, a fix
# always points at a scanned tag, so nobody is ever offered an in-between one.
# Everything downstream (fix tags, tags/ files) treats a skipped tag like a tag
# that failed to scan, so fix_info.json still resolves to the next scanned tag.
# Off for every other repo for now; they are cheap to scan in full.
SKIP_INTERMEDIATE_BUILDS = {"docker.io/rancher/hardened-calico"}


def tags_to_scan_for(repo, tags_range, current_tags):
    """Return (tags to scan, tags skipped) for one component."""
    if not tags_range:
        return sorted(current_tags), []
    if repo not in SKIP_INTERMEDIATE_BUILDS:
        return list(tags_range), []
    latest_of = {}
    for t in tags_range:  # tags_range is in version order, so the last wins
        latest_of[re.sub(r"-build\d+$", "", t)] = t
    keep = set(current_tags) | set(latest_of.values())
    return [t for t in tags_range if t in keep], [t for t in tags_range if t not in keep]


# A repo can carry two tag families that never supersede each other: the
# public builds (v1.14.5-hardened2, v3.33.1-build2026...) and RKE2 Prime builds
# (v1.15.2-prime7). Each family is swept, ranged and fix-resolved as its own
# "stream", so a community cluster is never offered a Prime tag as its fix.
# Internally a stream is keyed by the repo, plus "#prime" for the Prime family.
PRIME_TAG_RE = re.compile(r"-prime\d+$")


def stream_key(repo, tag):
    return repo + "#prime" if PRIME_TAG_RE.search(tag) else repo


def real_repo(key):
    return key.split("#", 1)[0]


def component_name_of(ref):
    return ref.rsplit("/", 1)[-1].rsplit(":", 1)[0]


def read_lines(dir_path):
    """Return this release's fleet-list lines as (ref, rest) pairs, in file
    order, excluding EXCLUDED_COMPONENTS. rest is "" for a bare reference
    with no assertion."""
    fleet_path = os.path.join(dir_path, "fleet.txt")
    remote_url_path = os.path.join(dir_path, "fleet.txt.remote-url")

    if os.path.isfile(fleet_path) and os.path.getsize(fleet_path) > 0:
        with open(fleet_path, encoding="utf-8") as fh:
            raw = fh.read()
    elif os.path.isfile(remote_url_path):
        with open(remote_url_path, encoding="utf-8") as fh:
            url = fh.read().strip()
        print(f"  fetching bare image list for {dir_path}: {url}")
        with urllib.request.urlopen(url) as resp:
            raw = resp.read().decode("utf-8")
    else:
        print(f"WARNING: no fleet.txt or fleet.txt.remote-url in {dir_path}; skipping", file=sys.stderr)
        return []

    pairs = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        ref = parts[0]
        rest = parts[1] if len(parts) > 1 else ""
        if component_name_of(ref) in EXCLUDED_COMPONENTS:
            continue
        pairs.append((ref, rest))
    return pairs


def read_prime_lines(dir_path):
    """(ref, rest) pairs from <dir>/prime-images.txt, the Prime-only tags
    gen-prime-images found for this release. They are swept and published in
    the catalog, but kept out of the release's own scan.json and page."""
    path = os.path.join(dir_path, "prime-images.txt")
    if not os.path.isfile(path):
        return []
    pairs = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            pairs.append((parts[0], parts[1] if len(parts) > 1 else ""))
    return pairs


def has_fix(finding):
    if finding.get("fixed_version"):
        return True
    return bool(finding.get("fixed_versions"))


def is_affected(finding):
    if finding.get("status") not in ("linked", "reachable"):
        return False
    vex = finding.get("vex") or {}
    return vex.get("status") not in EXCULPATORY


def affected_cve_ids(result):
    return {
        f.get("id") or f.get("cve")
        for f in (result.get("findings") or [])
        if is_affected(f) and (f.get("id") or f.get("cve"))
    }


def filter_fixed_only(doc):
    """Mirror scan.sh's own post-scan fixed-only filter exactly, so matrix
    output is identical in shape/content to what scan.sh --release would
    have produced for the same release on its own."""
    for result in doc.get("results") or []:
        if result:
            result["findings"] = [f for f in (result.get("findings") or []) if has_fix(f)]


def run_vexscan(batch_file, out_file, stream=False):
    args = [
        "vexscan",
        "--images-from", batch_file,
        "--all", "--triage",
        "--vexhub", VEXHUB,
        "--prefer-vendor", PREFER_VENDOR,
        "--severity", SEVERITY,
        "--format", "json",
    ]
    print(f"  running: {' '.join(args)} > {out_file}")
    stderr_lines = []
    with open(out_file, "w", encoding="utf-8") as out:
        proc = subprocess.Popen(args, stdout=out, stderr=subprocess.PIPE, text=True)
        # Read stderr line by line. With stream=True (the CI shard jobs) each
        # line is echoed as it arrives, so the job log's own per-line
        # timestamps show how long every image took to pull and scan.
        for line in proc.stderr:
            stderr_lines.append(line)
            if stream:
                print(f"    [vexscan] {line.rstrip()}", flush=True)
        proc.wait()
    stderr_text = "".join(stderr_lines)
    # Batch mode exits 1 whenever any image in the batch could not be pulled
    # or was scanned incompletely -- the JSON is still written, with those
    # images recorded under "failures" rather than "results" (see vexscan's
    # own docs: exit 1 means "look at what's incomplete", not "nothing ran").
    # scan.sh itself only checks the output file is non-empty, not the exit
    # code, for the same reason. A *missing/empty* file is the real failure.
    if not os.path.isfile(out_file) or os.path.getsize(out_file) == 0:
        sys.stderr.write(stderr_text)
        raise SystemExit(f"vexscan produced no output for {batch_file} (exit {proc.returncode})")
    # vexscan's stderr is otherwise swallowed (it is piped, not inherited), so
    # surface its per-image errors here, de-duplicated and truncated: without
    # this the job log only says "some images were not scanned".
    errors = []
    for line in stderr_text.splitlines():
        line = line.strip()
        if line.lower().startswith("error") and line not in errors:
            errors.append(line)
    if errors:
        print(f"  {len(errors)} error(s) reported by vexscan:")
        for line in errors:
            print(f"    {line[:400]}")
    if proc.returncode != 0:
        print(f"  (vexscan exited {proc.returncode}: some image(s) in this batch were not scanned cleanly -- see failures in the output)")


def repo_of(ref):
    return ref.rsplit(":", 1)[0]


def write_and_scan(pairs_by_ref, label):
    """pairs_by_ref: {ref: rest}. One flat batch, one vexscan call -- safe
    because every ref here is constructed from a distinct (repo, tag) pair,
    so no ref ever repeats with a different assertion the way the old
    cross-release dedup had to guard against. Returns {ref: result}."""
    if not pairs_by_ref:
        return {}
    batch_file = os.path.join(WORK_DIR, f"_{label}.txt")
    with open(batch_file, "w", encoding="utf-8") as fh:
        for ref, rest in pairs_by_ref.items():
            ref = to_scan_ref(ref)
            fh.write(f"{ref} {rest}\n" if rest else f"{ref}\n")
    scan_file = os.path.join(WORK_DIR, f"_{label}.scan.json")
    print(f"--- {label}: {len(pairs_by_ref)} image(s) ---")
    run_vexscan(batch_file, scan_file)
    with open(scan_file, encoding="utf-8") as fh:
        doc = json.load(fh)
    return results_by_target(doc)


def registry_stripped(repo):
    """docker.io/rancher/hardened-coredns -> rancher/hardened-coredns. Clusters
    report registry.rancher.com/..., so the published key carries no host."""
    first, _, rest = repo.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        return rest
    return repo


def finding_ids(f):
    """Every alias of a finding, primary id first: vexscan reports Go-DB IDs
    (GO-...) where other scanners report the CVE, so consumers need both."""
    ids = []
    for v in [f.get("id"), f.get("cve"), f.get("go_id"), *(f.get("upstream") or [])]:
        if v and v not in ids:
            ids.append(v)
    return ids


def finding_basis(f):
    if f.get("status") == "not_present":
        return f.get("method") or f.get("justification")
    vex = f.get("vex") or {}
    if vex.get("status") in EXCULPATORY:
        return "vex:" + (vex.get("justification") or vex["status"])
    return None


def tag_findings(result):
    """Compact, de-duplicated per-finding records for one scanned image."""
    out, seen = [], set()
    for f in result.get("findings") or []:
        ids = finding_ids(f)
        if not ids:
            continue
        affected = is_affected(f)
        rec = {
            "ids": ids,
            "severity": f.get("severity"),
            "package": f.get("package"),
            "version": f.get("version"),
            "status": "affected" if affected else "ruled_out",
            "basis": None if affected else finding_basis(f),
            "fixed_in_tag": None,
        }
        key = (ids[0], rec["package"], rec["version"], rec["status"], rec["basis"])
        if key in seen:
            continue
        seen.add(key)
        out.append(rec)
    return out


def write_tag_files(results, repo_range, repo_current_tags, out_dir, repo_skipped=None):
    """One file per component repo, tags/<repo path>.json, holding an entry
    for every tag the sweep scanned -- not just the ones releases pin. A repo
    with a Prime tag family has both families in the one file: Prime tags carry
    "edition": "prime" and their own range under "prime_range"."""
    by_repo = {}
    for skey in repo_current_tags:
        by_repo.setdefault(real_repo(skey), []).append(skey)
    index = []
    for repo, skeys in sorted(by_repo.items()):
        skeys.sort(key=lambda k: k.endswith("#prime"))  # public family first
        entries, streams, all_skipped = {}, [], set()
        for skey in skeys:
            prime = skey.endswith("#prime")
            tags_range = repo_range.get(skey)
            complete = bool(tags_range)
            skipped = set((repo_skipped or {}).get(skey) or [])
            tags = [t for t in (tags_range if complete else sorted(repo_current_tags[skey])) if t not in skipped]
            stream = {}
            for t in tags:
                res = results.get(f"{repo}:{t}")
                stream[t] = {"scan_failed": True, "findings": []} if res is None else {"findings": tag_findings(res)}
                if prime:
                    stream[t]["edition"] = "prime"
            if complete:
                # alias sets still affected at each tag; a failed tag is skipped,
                # as in fix_info.json, so one missing build doesn't hide a fix.
                affected_at = {
                    t: {i for r in e["findings"] if r["status"] == "affected" for i in r["ids"]}
                    for t, e in stream.items() if not e.get("scan_failed")
                }
                for i, t in enumerate(tags):
                    for rec in stream[t]["findings"]:
                        if rec["status"] != "affected":
                            continue
                        for later in tags[i + 1:]:
                            later_aff = affected_at.get(later)
                            if later_aff is None:
                                continue
                            if not any(a in later_aff for a in rec["ids"]):
                                rec["fixed_in_tag"] = later
                                break
            entries.update(stream)
            streams.append((complete, tags))
            all_skipped |= skipped

        def rng(complete, tags):
            return {"complete": complete,
                    "scanned_from": tags[0] if tags else None,
                    "scanned_to": tags[-1] if tags else None}

        path = registry_stripped(repo)
        doc = {"repo": path, "range": rng(*streams[0]), "tags": entries}
        if len(streams) > 1:
            doc["prime_range"] = rng(*streams[1])
        if all_skipped:
            # Absent from "tags" on purpose, not because they don't exist or
            # failed: a consumer must treat these as unknown, not as clean.
            doc["selection"] = "pinned+latest-per-version"
            doc["skipped"] = sorted(all_skipped)
        dest = os.path.join(out_dir, "tags", path + ".json")
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, separators=(",", ":"))
        index.append({"repo": path, "file": f"tags/{path}.json",
                      "complete": all(c for c, _ in streams), "tags": len(entries)})
    with open(os.path.join(out_dir, "tags", "index.json"), "w", encoding="utf-8") as fh:
        json.dump(index, fh, separators=(",", ":"))
    print(f"  wrote {len(index)} per-tag file(s) under {out_dir}/tags/")


def write_batch(pairs_by_ref, path):
    with open(path, "w", encoding="utf-8") as fh:
        for ref, rest in pairs_by_ref.items():
            ref = to_scan_ref(ref)
            fh.write(f"{ref} {rest}\n" if rest else f"{ref}\n")


def load_shard_weights():
    path = os.path.join(SCRIPT_DIR, "shard-weights.json")
    try:
        with open(path, encoding="utf-8") as fh:
            w = json.load(fh)
    except (OSError, ValueError):
        w = {}
    return w, float(w.get("default", 10))


def make_shards(scan_pairs, n):
    """Spread images over n shards by estimated cost (shard-weights.json, seconds
    per image by repo), heaviest first into the currently lightest shard. Plain
    image counts balance badly: one calico image costs about six etcd images."""
    weights, default = load_shard_weights()

    def weight(ref):
        return float(weights.get(repo_of(ref).rsplit("/", 1)[-1], default))

    shards = [{} for _ in range(n)]
    load = [0.0] * n
    for ref in sorted(scan_pairs, key=lambda r: (-weight(r), r)):
        k = min(range(n), key=lambda i: (load[i], i))
        shards[k][ref] = scan_pairs[ref]
        load[k] += weight(ref)
    for k, total in enumerate(load):
        print(f"  shard {k}: estimated {total / 60:.1f} min")
    return shards


USAGE = """Usage:
  build-matrix-scan.py <release-dir>...                  scan + report in one process
  build-matrix-scan.py --plan N <release-dir>...         resolve tags, write N shard batches, stop
  build-matrix-scan.py --scan-shard BATCH OUT            scan one shard batch with vexscan
  build-matrix-scan.py --merge <release-dir>...          build reports from shard results
"""


def main():
    args = sys.argv[1:]
    plan_shards = 0
    merge = False
    if args[:1] == ["--scan-shard"] and len(args) == 3:
        os.makedirs(os.path.dirname(os.path.abspath(args[2])), exist_ok=True)
        run_vexscan(args[1], args[2], stream=True)
        return 0
    if args[:1] == ["--plan"] and len(args) >= 3:
        plan_shards, args = int(args[1]), args[2:]
    elif args[:1] == ["--merge"]:
        merge, args = True, args[1:]
    dirs = args
    if not dirs:
        print(USAGE, file=sys.stderr)
        return 1

    release_lines = {d: read_lines(d) for d in dirs}
    os.makedirs(WORK_DIR, exist_ok=True)

    rest_by_ref = {}
    for pairs in release_lines.values():
        for ref, rest in pairs:
            rest_by_ref.setdefault(ref, rest)
    for d in dirs:  # Prime-only tags: swept, but not part of any release's own report
        for ref, rest in read_prime_lines(d):
            rest_by_ref.setdefault(ref, rest)
    all_current_refs = sorted(rest_by_ref)

    # --- Resolve each component's full tag history ---------------------
    #
    # ./check-latest-tags, unmodified in its own contract, extended to also
    # return the full tag list it already fetches (all_tags) instead of
    # keeping only the latest one. One entry per currently-pinned ref.
    print("=== Resolving component tag histories ===")
    refs_file = os.path.join(WORK_DIR, "_all-images.txt")
    with open(refs_file, "w", encoding="utf-8") as fh:
        fh.write("\n".join(all_current_refs) + "\n")
    tags_file = os.path.join(WORK_DIR, "_tags.json")
    if merge and os.path.isfile(tags_file):
        # Reuse the plan job's tag histories so merge sees the exact range
        # that was scanned, even if a tag was published in between.
        proc = subprocess.CompletedProcess([], 0, stderr="")
    else:
        proc = subprocess.run(
            [os.path.join(SCRIPT_DIR, "check-latest-tags"), refs_file, "-o", tags_file],
            stderr=subprocess.PIPE, text=True,
        )
    tag_entries = []
    if proc.returncode == 0 and os.path.isfile(tags_file):
        with open(tags_file, encoding="utf-8") as fh:
            tag_entries = json.load(fh)
    else:
        print(f"WARNING: check-latest-tags failed; 'fixes in' info will be unavailable this run\n{proc.stderr}", file=sys.stderr)

    # --- Build one exhaustive scan list per component -------------------
    #
    # For each component (image repo), the range from the oldest tag any
    # release currently pins to the component's own latest published tag,
    # inclusive -- scanned once. This single list replaces the old separate
    # "scan current tags" + "scan latest tags" + "binary-search rounds"
    # passes entirely: every release's current pin falls inside its own
    # component's range by construction, and every CVE's fix tag can be read
    # straight off the already-scanned range afterward, with no more
    # scanning needed to find it.
    repo_all_tags = {}
    repo_latest_tag = {}
    repo_current_tags = {}
    for e in tag_entries:
        repo = stream_key(repo_of(e["image"]), e["current_tag"])
        repo_current_tags.setdefault(repo, set()).add(e["current_tag"])
        if e.get("all_tags"):
            repo_all_tags.setdefault(repo, e["all_tags"])
        if e.get("latest_tag"):
            repo_latest_tag.setdefault(repo, e["latest_tag"])

    scan_pairs = {}       # ref -> rest, everything that needs scanning
    repo_range = {}       # repo -> ordered list of tags actually covered, or None
    repo_skipped = {}     # repo -> tags inside the range deliberately not scanned
    for skey, current_tags in repo_current_tags.items():
        repo = real_repo(skey)
        all_tags = repo_all_tags.get(skey)
        latest_tag = repo_latest_tag.get(skey)
        rest = next((rest_by_ref[f"{repo}:{t}"] for t in current_tags if f"{repo}:{t}" in rest_by_ref), "")

        tags_range = None
        if all_tags and latest_tag:
            try:
                idx_oldest = min(all_tags.index(t) for t in current_tags)
                idx_latest = all_tags.index(latest_tag)
                tags_range = all_tags[idx_oldest: idx_latest + 1]
            except ValueError:
                tags_range = None  # a current tag or latest isn't in the published list

        repo_range[skey] = tags_range
        tags_to_scan, skipped = tags_to_scan_for(repo, tags_range, current_tags)
        repo_skipped[skey] = skipped
        for t in tags_to_scan:
            scan_pairs.setdefault(f"{repo}:{t}", rest)

    n_skipped = sum(len(v) for v in repo_skipped.values())
    print(f"  {len(repo_current_tags)} component(s), {len(all_current_refs)} pinned reference(s), "
          f"{len(scan_pairs)} image(s) to scan ({n_skipped} intermediate build(s) skipped)")

    if plan_shards:
        for k, shard in enumerate(make_shards(scan_pairs, plan_shards)):
            write_batch(shard, os.path.join(WORK_DIR, f"_shard-{k}.txt"))
            print(f"  shard {k}: {len(shard)} image(s)")
        return 0
    if merge:
        results = {}
        for name in sorted(os.listdir(WORK_DIR)):
            if name.startswith("_shard-") and name.endswith(".scan.json"):
                with open(os.path.join(WORK_DIR, name), encoding="utf-8") as fh:
                    doc = json.load(fh)
                results.update(results_by_target(doc))
                print(f"  merged {name}")
    else:
        results = write_and_scan(scan_pairs, "sweep")
    affected_by_ref = {ref: affected_cve_ids(r) for ref, r in results.items()}

    # --- Reconstruct each release's own report --------------------------
    print("=== Reconstructing per-release reports ===")
    for d, pairs in release_lines.items():
        res_list, fail_list = [], []
        for ref, _rest in pairs:
            if ref in results:
                res_list.append(results[ref])
            else:
                fail_list.append({"target": ref, "error": "not scanned (image pull/scan failed)"})

        doc = {
            "schema_version": 1,
            "mode": "batch",
            "targets": len(res_list) + len(fail_list),
            "results": res_list,
            "failures": fail_list,
        }
        filter_fixed_only(doc)

        out_path = os.path.join(d, "scan.json")
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        print(f"  {d}: {len(res_list)} scanned, {len(fail_list)} failed -> {out_path}")

    # --- Which tag fixes each CVE, read straight off the sweep ----------
    #
    # For every CVE affecting a current tag, walk forward through that
    # component's already-scanned range and take the first tag where it's
    # gone. A tag that failed to scan is skipped rather than treated as
    # "still affected", so one missing historical build doesn't block
    # finding a later one that did fix it.
    print("=== Computing fix tags from the sweep ===")
    fix_info = {}
    for skey, current_tags in repo_current_tags.items():
        repo = real_repo(skey)
        latest_tag = repo_latest_tag.get(skey)
        tags_range = repo_range.get(skey)
        for current_tag in current_tags:
            ref = f"{repo}:{current_tag}"
            if not latest_tag:
                status = "UNKNOWN"
            elif current_tag == latest_tag:
                status = "UP_TO_DATE"
            else:
                status = "NEEDS_UPDATE"

            entry = {
                "current_tag": current_tag,
                "latest_tag": latest_tag,
                "status": status,
                "fixes": {},
                "latest_checked": False,
            }

            if status == "NEEDS_UPDATE" and tags_range:
                current_ids = affected_by_ref.get(ref, set())
                idx_current = tags_range.index(current_tag)
                for cve in current_ids:
                    for later_tag in tags_range[idx_current + 1:]:
                        later_ids = affected_by_ref.get(f"{repo}:{later_tag}")
                        if later_ids is None:
                            continue  # that tag failed to scan; try the next one
                        if cve not in later_ids:
                            entry["fixes"][cve] = later_tag
                            break
                entry["latest_checked"] = True

            fix_info[ref] = entry

    fix_info_path = os.path.join(WORK_DIR, "fix_info.json")
    with open(fix_info_path, "w", encoding="utf-8") as fh:
        json.dump(fix_info, fh)
    print(f"  wrote {fix_info_path}")

    print("=== Writing per-tag files ===")
    write_tag_files(results, repo_range, repo_current_tags, WORK_DIR, repo_skipped)

    return 0



if __name__ == "__main__":
    sys.exit(main())
