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
    manifest.csv, stats.json, summary.md, class_balance.png, source_breakdown.png
"""

import hashlib
import json
import os
import re
from urllib.parse import urlparse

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
    {
        "file": "data/dataset_phishing.csv",
        "source_name": "Web Page Phishing Detection (Hannousse & Yahiouche)",
        "source_url": "https://data.mendeley.com/datasets/c2gw7fy2j4/3",
        "source_date": "2021-06-25",
        "license": "Not specified on Mendeley Data page",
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


def load_source(cfg: dict) -> pd.DataFrame:
    if not os.path.exists(cfg["file"]):
        print(f"[skip] {cfg['file']} not found")
        return pd.DataFrame()
    kwargs = {}
    if cfg.get("has_header") is False:
        kwargs = {"header": None, "names": cfg["names"]}
    df = pd.read_csv(cfg["file"], low_memory=False, **kwargs)

    out = pd.DataFrame({"url": df[cfg["url_col"]].astype(str)})
    if cfg.get("label_col"):
        raw = df[cfg["label_col"]]
        if raw.dtype == object:
            raw = raw.astype(str).str.strip().str.lower()
        out["label"] = raw.map(cfg["label_map"])
    else:
        out["label"] = cfg["constant_label"]

    if cfg.get("text_col") and cfg["text_col"] in df.columns:
        out["_text"] = df[cfg["text_col"]].astype(str)
    else:
        out["_text"] = None

    out["source_name"] = cfg["source_name"]
    out["source_url"] = cfg.get("source_url", "")
    out["source_date"] = cfg["source_date"]
    out["license"] = cfg["license"]
    return out


# --------------------------------------------------------------------------
# 3) Build manifest
# --------------------------------------------------------------------------
def main():
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    os.makedirs(TEXT_ARCHIVE_DIR, exist_ok=True)

    frames = [load_source(c) for c in SOURCES]
    frames = [f for f in frames if len(f)]
    if not frames:
        raise SystemExit("No datasets loaded. Put CSVs in ./data and edit SOURCES.")
    df = pd.concat(frames, ignore_index=True)
    total_raw = len(df)

    # drop rows with unknown label or empty URL
    bad_label = df["label"].isna().sum()
    df = df.dropna(subset=["label"])
    df = df[df["url"].str.strip().ne("")]
    df["label"] = df["label"].astype(int)

    # normalization, domain, match id
    df["url_normalized"] = df["url"].map(normalize_url)
    df["match_id"] = df["url"].map(make_match_id)
    dom = df["url"].map(split_domain)
    df["domain"] = dom.map(lambda x: x[0])
    df["tld"] = dom.map(lambda x: x[1])

    # write any text that came inside the CSVs into the archive
    written = 0
    for mid, txt in zip(df["match_id"], df["_text"]):
        if isinstance(txt, str) and txt.strip() and txt != "nan":
            path = os.path.join(TEXT_ARCHIVE_DIR, f"{mid}.txt")
            if not os.path.exists(path):
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(txt)
                written += 1
    df = df.drop(columns=["_text"])

    # duplicates (same normalized URL)
    dup_count = int(df.duplicated("match_id").sum())
    conflicting = df.groupby("match_id")["label"].nunique()
    conflicting_ids = set(conflicting[conflicting > 1].index)
    df = df.drop_duplicates("match_id", keep="first").reset_index(drop=True)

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
    df.to_csv(os.path.join(OUTPUT_DIR, "manifest.csv"), index=False)

    # ----------------------------------------------------------------------
    # 4) Statistics
    # ----------------------------------------------------------------------
    matched = int(df["text_available"].sum())
    unmatched = int((~df["text_available"]).sum())
    orphan_texts = len(text_ids - set(df["match_id"]))

    lab = df["label"].value_counts().to_dict()
    n_phish, n_legit = int(lab.get(1, 0)), int(lab.get(0, 0))

    dom_labels = df.groupby("domain")["label"].nunique()
    domains_both = int((dom_labels > 1).sum())

    per_source = (df.groupby(["source_name", "source_date", "label"])
                    .size().unstack(fill_value=0)
                    .rename(columns={0: "legitimate", 1: "phishing"}))

    stats = {
        "raw_rows_loaded": int(total_raw),
        "rows_dropped_unmapped_label": int(bad_label),
        "duplicate_urls_removed": dup_count,
        "urls_with_conflicting_labels": len(conflicting_ids),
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
        "unique_domains": int(df["domain"].nunique()),
        "domains_in_both_classes": domains_both,
    }
    with open(os.path.join(OUTPUT_DIR, "stats.json"), "w") as fh:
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
    fig.savefig(os.path.join(OUTPUT_DIR, "class_balance.png"), dpi=150)
    plt.close(fig)

    if len(per_source):
        ax = per_source.plot(kind="bar", stacked=True, figsize=(7, 4),
                             color={"legitimate": "#2ecc71", "phishing": "#e74c3c"})
        ax.set_title("Records per source")
        ax.set_xlabel("")
        plt.xticks(rotation=20, ha="right")
        plt.tight_layout()
        plt.savefig(os.path.join(OUTPUT_DIR, "source_breakdown.png"), dpi=150)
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
    with open(os.path.join(OUTPUT_DIR, "summary.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))

    print(json.dumps(stats, indent=2))
    print(f"\nDone. See ./{OUTPUT_DIR}/")


if __name__ == "__main__":
    main()
