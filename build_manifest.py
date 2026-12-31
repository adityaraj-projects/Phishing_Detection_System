"""
Week 01 - Phishing Detection Project
Build a manifest of labeled URLs + archived webpage text, and quantify matches.

OFFLINE ONLY: this script never opens any URL. It only reads files you
downloaded manually from the dataset pages.

Folder layout (create these next to this script):
    data/                 <- put downloaded dataset CSV files here
    text_archive/         <- archived page text, one file per URL: <match_id>.txt
                             (optional; also auto-filled from text CSVs below)

Install:
    pip install pandas tldextract matplotlib tabulate

Run:
    python build_manifest.py
Outputs (in ./output):
    manifest.csv.gz, manifest_sample.csv, label_conflicts.csv, rejected_rows.csv,
    text_archive_titles.tar.gz, text_archive_title_conflicts.csv,
    text_archive_validation_issues.csv,
    url_validation_tests.csv, stats.json, summary.md, charts
"""

import argparse
import hashlib
import ipaddress
import json
import os
import re
import tarfile
from urllib.parse import urlparse, urlsplit

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import tldextract

# --------------------------------------------------------------------------
# 1) EDIT THIS SECTION: describe every dataset you downloaded
# --------------------------------------------------------------------------
# label_map converts the dataset's own label values into: 1 = phishing, 0 = legitimate
# CHECK each dataset's documentation for its label meaning!
#   - PhiUSIIL (UCI): label 1 = legitimate, 0 = phishing  -> map below flips it
#   - Hannousse/Mendeley web page phishing: status = "phishing" / "legitimate"
SOURCES = [
    {
        "file": "data/PhiUSIIL_Phishing_URL_Dataset.csv",
        "source_name": "PhiUSIIL (UCI)",
        "source_url": "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset",
        "source_date": "2024-03-03",
        "license": "CC BY 4.0",
        "url_col": "URL",
        "label_col": "label",
        "label_map": {1: 0, 0: 1},            # dataset: 1=legit, 0=phish -> ours: 1=phish
        "text_col": "Title",
    },
]

# The Mendeley page describes URL and extracted-page features, but the
# retrieved dataset page does not state a data license. Keep it out of
# redistributed outputs unless permission is confirmed.
LOCAL_ONLY_SOURCES = [
    {
        "file": "data/dataset_phishing.csv",
        "source_name": "Web Page Phishing Detection (Hannousse & Yahiouche)",
        "source_url": "https://data.mendeley.com/datasets/c2gw7fy2j4/3",
        "source_date": "2021-06-25",
        "license": "Not specified; local analysis only pending permission",
        "url_col": "url",
        "label_col": "status",
        "label_map": {"phishing": 1, "legitimate": 0},
        "text_col": None,
    },
    # Add more sources here (PhishTank archive, OpenPhish feed, Tranco list, etc.)
    # Tranco example (benign only, no label column -> use a constant):
    # {
    #     "file": "data/tranco_top.csv", "source_name": "Tranco", "source_url": "https://tranco-list.eu/",
    #     "source_date": "2026-12-01", "license": "CC BY-NC-SA 4.0",
    #     "url_col": "domain", "label_col": None, "constant_label": 0,
    #     "label_map": {}, "text_col": None, "has_header": False, "names": ["rank", "domain"],
    # },
]

TEXT_ARCHIVE_DIR = "text_archive"
OUTPUT_DIR = "output"
LOCAL_OUTPUT_DIR = "output_local"
MAX_URL_LENGTH = 8192

# tldextract in OFFLINE mode (no network call for the public suffix list)
_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


# --------------------------------------------------------------------------
# 2) Helpers
# --------------------------------------------------------------------------
def normalize_url(u: str) -> str:
    """lowercase host, drop scheme, 'www.', fragment, trailing slash."""
    u = str(u).strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", u):
        u = "http://" + u
    p = urlparse(u)
    host = (p.netloc or "").lower()
    if host.startswith("www."):
        host = host[4:]
    path = p.path.rstrip("/")
    query = f"?{p.query}" if p.query else ""
    return f"{host}{path}{query}"


def make_match_id(u: str) -> str:
    return hashlib.sha256(normalize_url(u).encode("utf-8")).hexdigest()[:16]


def split_domain(u: str):
    e = _extract(str(u))
    domain = ".".join(x for x in (e.domain, e.suffix) if x)
    return domain, e.suffix


def validate_url(value: object) -> str:
    """Return an actionable validation error, or an empty string when valid."""
    if value is None or (
        pd.api.types.is_scalar(value) and bool(pd.isna(value))
    ):
        return "missing URL"
    text = str(value).strip()
    if not text:
        return "empty URL"
    if len(text) > MAX_URL_LENGTH:
        return "URL exceeds maximum supported length"
    if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in text):
        return "URL contains whitespace or control characters"

    candidate = text if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", text) else f"http://{text}"
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return "malformed URL"
    try:
        if parsed.scheme.lower() not in {"http", "https"}:
            return "unsupported URL scheme"
        if not parsed.netloc:
            return "missing authority"
        if "\\" in parsed.netloc:
            return "backslash in authority"
        host = parsed.hostname
        if not host:
            return "missing host"
        if parsed.netloc.endswith(":"):
            return "empty port"
        try:
            port = parsed.port
        except ValueError:
            return "invalid port"
        if port is not None and not 1 <= port <= 65535:
            return "port out of range"

        if ":" in host:
            try:
                ipaddress.IPv6Address(host)
            except ValueError:
                return "invalid IPv6 address"
        else:
            try:
                ipaddress.ip_address(host)
            except ValueError:
                if re.fullmatch(r"[0-9.]+", host):
                    return "invalid numeric IP address"
                ascii_host = host.rstrip(".").encode("idna").decode("ascii").lower()
                labels = ascii_host.split(".")
                if len(ascii_host) > 253 or any(
                    not label
                    or len(label) > 63
                    or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
                    for label in labels
                ):
                    return "invalid hostname"
    except UnicodeError:
        return "invalid internationalized hostname"
    return ""


URL_VALIDATION_TEST_CASES = [
    ("missing_none", None, "missing URL"),
    ("missing_nan", float("nan"), "missing URL"),
    ("missing_pandas_na", pd.NA, "missing URL"),
    ("empty", "", "empty URL"),
    ("whitespace", "   ", "empty URL"),
    ("valid_https", "https://example.com/path", ""),
    ("valid_scheme_less", "example.com/path", ""),
    ("unsupported_scheme", "ftp://example.com", "unsupported URL scheme"),
    ("missing_authority", "https:///path", "missing authority"),
    ("whitespace_in_host", "http://exa mple.com", "URL contains whitespace or control characters"),
    ("broken_ipv6", "http://[2001:db8::1/", "malformed URL"),
    ("invalid_port", "http://example.com:99999", "invalid port"),
    ("empty_port", "http://example.com:", "empty port"),
    ("too_long", "http://example.com/" + "a" * MAX_URL_LENGTH, "URL exceeds maximum supported length"),
]


def run_url_validation_tests(output_dir: str) -> None:
    rows = []
    for name, value, expected in URL_VALIDATION_TEST_CASES:
        actual = validate_url(value)
        rows.append(
            {
                "test": name,
                "expected_error": expected,
                "actual_error": actual,
                "passed": actual == expected,
            }
        )
    tests = pd.DataFrame(rows)
    tests.to_csv(os.path.join(output_dir, "url_validation_tests.csv"), index=False)
    failed = tests[~tests["passed"]]
    if not failed.empty:
        raise RuntimeError(
            f"{len(failed)} of {len(tests)} Week 01 URL validation tests failed"
        )


def load_source(cfg: dict) -> pd.DataFrame:
    if not os.path.exists(cfg["file"]):
        print(f"[skip] {cfg['file']} not found")
        return pd.DataFrame()
    kwargs = {}
    if cfg.get("has_header") is False:
        kwargs = {"header": None, "names": cfg["names"]}
    df = pd.read_csv(cfg["file"], low_memory=False, **kwargs)

    out = pd.DataFrame({"url": df[cfg["url_col"]].copy()})
    if cfg.get("label_col"):
        raw = df[cfg["label_col"]]
        if raw.dtype == object:
            raw = raw.astype(str).str.strip().str.lower()
        out["label"] = raw.map(cfg["label_map"])
    else:
        out["label"] = cfg["constant_label"]

    if cfg.get("text_col") and cfg["text_col"] in df.columns:
        out["_text"] = df[cfg["text_col"]].map(
            lambda value: None
            if value is None or (
                pd.api.types.is_scalar(value) and bool(pd.isna(value))
            )
            else str(value)
        )
    else:
        out["_text"] = None

    out["source_row"] = df.index + 2
    out["source_label"] = df[cfg["label_col"]] if cfg.get("label_col") else cfg["constant_label"]
    out["source_name"] = cfg["source_name"]
    out["source_url"] = cfg.get("source_url", "")
    out["source_date"] = cfg["source_date"]
    out["license"] = cfg["license"]
    return out


# --------------------------------------------------------------------------
# 3) Build manifest
# --------------------------------------------------------------------------
def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--include-unlicensed-local",
        action="store_true",
        help=(
            "Include the Mendeley source in local-only outputs under output_local/. "
            "Do not redistribute those outputs until its license is confirmed."
        ),
    )
    args = parser.parse_args(argv)
    sources = SOURCES + (LOCAL_ONLY_SOURCES if args.include_unlicensed_local else [])
    output_dir = LOCAL_OUTPUT_DIR if args.include_unlicensed_local else OUTPUT_DIR

    os.makedirs(output_dir, exist_ok=True)
    os.makedirs(TEXT_ARCHIVE_DIR, exist_ok=True)
    run_url_validation_tests(output_dir)

    frames = [load_source(c) for c in sources]
    frames = [f for f in frames if len(f)]
    if not frames:
        raise SystemExit("No datasets loaded. Put CSVs in ./data and edit SOURCES.")
    df = pd.concat(frames, ignore_index=True)
    total_raw = len(df)

    label_valid = df["label"].isin([0, 1])
    url_errors = df["url"].map(validate_url)
    rejected_mask = ~label_valid | url_errors.ne("")
    rejected = df.loc[rejected_mask].copy()
    rejected["rejection_reason"] = [
        "; ".join(reason for reason in (
            "unmapped or missing label" if not valid_label else "",
            url_error,
        ) if reason)
        for valid_label, url_error in zip(label_valid[rejected_mask], url_errors[rejected_mask])
    ]
    rejected[["source_row", "url", "source_label", "source_name", "source_date",
              "license", "rejection_reason"]].to_csv(
        os.path.join(output_dir, "rejected_rows.csv"), index=False
    )
    rows_dropped_unmapped_label = int((~label_valid).sum())
    rows_rejected_missing_url = int(url_errors.eq("missing URL").sum())
    rows_rejected_malformed_url = int(
        url_errors.ne("").sum() - rows_rejected_missing_url
    )
    df = df.loc[~rejected_mask].copy()
    if df.empty:
        raise SystemExit("No valid labeled URLs remain after input validation.")
    df["label"] = df["label"].astype(int)

    # normalization, domain, match id
    df["url_normalized"] = df["url"].map(normalize_url)
    df["match_id"] = df["url"].map(make_match_id)
    dom = df["url"].map(split_domain)
    df["domain"] = dom.map(lambda x: x[0])
    df["tld"] = dom.map(lambda x: x[1])

    # Write only the first non-empty source title for each URL, in input order.
    # Duplicate URLs can have different Title values; those are reported below.
    text_rows = df[
        df["_text"].map(lambda value: isinstance(value, str) and bool(value.strip()))
    ].copy()
    title_variants = text_rows.groupby("match_id")["_text"].nunique()
    title_conflict_ids = set(title_variants[title_variants > 1].index)
    title_conflicts = text_rows[text_rows["match_id"].isin(title_conflict_ids)][
        ["match_id", "url", "_text", "source_name", "source_row"]
    ].rename(columns={"_text": "source_title"})
    title_conflicts.to_csv(
        os.path.join(output_dir, "text_archive_title_conflicts.csv"), index=False
    )

    written = 0
    expected_titles = text_rows.drop_duplicates("match_id", keep="first")
    for mid, txt in zip(expected_titles["match_id"], expected_titles["_text"]):
        path = os.path.join(TEXT_ARCHIVE_DIR, f"{mid}.txt")
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(txt)
            written += 1

    archive_issues = []
    for mid, url, expected_text in expected_titles[
        ["match_id", "url", "_text"]
    ].itertuples(index=False, name=None):
        path = os.path.join(TEXT_ARCHIVE_DIR, f"{mid}.txt")
        if not os.path.isfile(path):
            archive_issues.append({"match_id": mid, "url": url, "issue": "missing file"})
            continue
        with open(path, encoding="utf-8") as fh:
            archived = fh.read()
        if not archived.strip():
            issue = "empty file"
        elif archived != expected_text:
            issue = "content differs from first non-empty source title"
        else:
            continue
        archive_issues.append({"match_id": mid, "url": url, "issue": issue})
    pd.DataFrame(archive_issues, columns=["match_id", "url", "issue"]).to_csv(
        os.path.join(output_dir, "text_archive_validation_issues.csv"), index=False
    )
    if archive_issues:
        raise RuntimeError(
            f"{len(archive_issues)} archived title files failed exact source-text validation"
        )

    all_source_match_ids = set(df["match_id"])
    # Quarantine every URL whose source rows disagree on the binary label.
    conflicting = df.groupby("match_id")["label"].nunique()
    conflicting_ids = set(conflicting[conflicting > 1].index)
    conflict_rows = df[df["match_id"].isin(conflicting_ids)][
        ["match_id", "url", "label", "source_name", "source_date", "license", "source_url"]
    ]
    conflict_rows.to_csv(os.path.join(output_dir, "label_conflicts.csv"), index=False)
    conflict_row_count = int(len(conflict_rows))
    df = df[~df["match_id"].isin(conflicting_ids)].copy()

    # Remove same-label duplicate URLs after quarantining conflicting IDs.
    dup_count = int(df.duplicated("match_id").sum())
    df = df.drop_duplicates("match_id", keep="first").reset_index(drop=True)
    df = df.drop(columns=["_text", "source_row", "source_label"])

    # matching with archived text
    text_ids = {f[:-4] for f in os.listdir(TEXT_ARCHIVE_DIR) if f.endswith(".txt")}
    df["text_available"] = df["match_id"].isin(text_ids)
    df["text_file"] = df["match_id"].where(df["text_available"]).map(
        lambda m: f"{m}.txt" if isinstance(m, str) else ""
    )
    df.insert(0, "record_id", range(1, len(df) + 1))

    cols = ["record_id", "match_id", "url", "url_normalized", "domain", "tld",
            "label", "source_name", "source_date", "license", "source_url",
            "text_available", "text_file"]
    df = df[cols]
    archive_path = os.path.join(output_dir, "text_archive_titles.tar.gz")
    with tarfile.open(archive_path, "w:gz") as archive:
        for match_id in df.loc[df["text_available"], "match_id"]:
            archive.add(
                os.path.join(TEXT_ARCHIVE_DIR, f"{match_id}.txt"),
                arcname=f"{match_id}.txt",
                recursive=False,
            )
    df.to_csv(os.path.join(output_dir, "manifest.csv"), index=False)
    df.to_csv(
        os.path.join(output_dir, "manifest.csv.gz"),
        index=False,
        compression="gzip",
    )
    df.head(5000).to_csv(os.path.join(output_dir, "manifest_sample.csv"), index=False)

    # ----------------------------------------------------------------------
    # 4) Statistics
    # ----------------------------------------------------------------------
    matched = int(df["text_available"].sum())
    unmatched = int((~df["text_available"]).sum())
    orphan_texts = len(text_ids - all_source_match_ids)

    lab = df["label"].value_counts().to_dict()
    n_phish, n_legit = int(lab.get(1, 0)), int(lab.get(0, 0))

    dom_labels = df.groupby("domain")["label"].nunique()
    domains_both = int((dom_labels > 1).sum())

    per_source = (df.groupby(["source_name", "source_date", "label"])
                    .size().unstack(fill_value=0)
                    .rename(columns={0: "legitimate", 1: "phishing"}))

    stats = {
        "raw_rows_loaded": int(total_raw),
        "rows_dropped_unmapped_label": rows_dropped_unmapped_label,
        "rows_rejected_missing_url": rows_rejected_missing_url,
        "rows_rejected_malformed_url": rows_rejected_malformed_url,
        "duplicate_urls_removed": dup_count,
        "urls_with_conflicting_labels": len(conflicting_ids),
        "conflicting_source_rows_quarantined": conflict_row_count,
        "final_records": int(len(df)),
        "phishing": n_phish,
        "legitimate": n_legit,
        "phishing_pct": round(100 * n_phish / max(len(df), 1), 2),
        "imbalance_ratio_legit_to_phish": round(n_legit / max(n_phish, 1), 3),
        "matched_url_text": matched,
        "unmatched_urls_no_text": unmatched,
        "matched_pct": round(100 * matched / max(len(df), 1), 2),
        "orphan_text_files": orphan_texts,
        "text_files_written_from_csv": written,
        "text_archive_files_expected": int(len(expected_titles)),
        "text_archive_files_exactly_verified": int(len(expected_titles) - len(archive_issues)),
        "text_archive_validation_issues": len(archive_issues),
        "text_archive_bundle_files": int(df["text_available"].sum()),
        "urls_with_multiple_source_titles": len(title_conflict_ids),
        "unique_domains": int(df["domain"].nunique()),
        "domains_in_both_classes": domains_both,
        "mendeley_source_included": bool(args.include_unlicensed_local),
    }
    with open(os.path.join(output_dir, "stats.json"), "w") as fh:
        json.dump(stats, fh, indent=2)

    # ----------------------------------------------------------------------
    # 5) Charts
    # ----------------------------------------------------------------------
    fig, ax = plt.subplots(figsize=(5, 4))
    ax.bar(["Legitimate", "Phishing"], [n_legit, n_phish], color=["#2ecc71", "#e74c3c"])
    ax.set_title("Class balance")
    ax.set_ylabel("Records")
    for i, v in enumerate([n_legit, n_phish]):
        ax.text(i, v, f"{v:,}", ha="center", va="bottom")
    fig.tight_layout()
    fig.savefig(os.path.join(output_dir, "class_balance.png"), dpi=150)
    plt.close(fig)

    if len(per_source):
        ax = per_source.plot(kind="bar", stacked=True, figsize=(7, 4),
                             color={"legitimate": "#2ecc71", "phishing": "#e74c3c"})
        ax.set_title("Records per source")
        ax.set_xlabel("")
        plt.xticks(rotation=20, ha="right")
        plt.tight_layout()
        plt.savefig(os.path.join(output_dir, "source_breakdown.png"), dpi=150)
        plt.close()

    # ----------------------------------------------------------------------
    # 6) Summary for the report
    # ----------------------------------------------------------------------
    src_rows = df.groupby(["source_name", "source_date", "license", "source_url"]).size()
    lines = ["# Week 01 - Dataset Manifest Summary", "",
             "## Permitted offline sources", "",
             "| Source | Source date | License | Records | Link |", "|---|---|---|---|---|"]
    for (name, date, lic, url), n in src_rows.items():
        lines.append(f"| {name} | {date} | {lic} | {n:,} | {url} |")
    lines += ["", "All data was downloaded manually and processed offline. "
                  "No URL in the manifest was visited or fetched.", ""]
    text_sources = [
        f"{cfg['source_name']} text snippets come from the `{cfg['text_col']}` column "
        "(page titles, not full-page text)."
        for cfg in SOURCES if cfg.get("text_col")
    ]
    if text_sources:
        lines += ["## Text snippet scope", "", *text_sources, ""]
    lines += ["## Key numbers", ""]
    for k, v in stats.items():
        lines.append(f"- **{k.replace('_', ' ')}**: {v:,}" if isinstance(v, int)
                     else f"- **{k.replace('_', ' ')}**: {v}")
    lines += ["", "## Records by source and class", "", per_source.to_markdown(), ""]
    with open(os.path.join(output_dir, "summary.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))

    print(json.dumps(stats, indent=2))
    print(f"\nDone. See ./{OUTPUT_DIR}/")


if __name__ == "__main__":
    main()
