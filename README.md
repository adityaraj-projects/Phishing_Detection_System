# Phishing_Detection_System
# Phishing_Detection_System

Advanced Phishing Detection System Using URL Intelligence, NLP and Deep Learning.

Screening tool that estimates phishing risk from URL structure and webpage text. Predictions are **screening indicators, not safety guarantees**.

## Week 01: Dataset collection and manifest

Goal: collect labeled URL and webpage-text datasets, document source dates, and build a manifest with matching IDs.

**Safety note:** all data was downloaded manually from the dataset pages and processed offline. No URL in the manifest was visited or fetched.

### Result snapshot

| Metric | Value |
|---|---|
| Final records (after de-duplication) | 242,339 |
| Phishing / Legitimate | 101,976 (42.08%) / 140,363 |
| URLs matched to text snippet | 231,546 (95.55%) |
| URLs without text | 10,793 |
| Duplicate URLs removed | 4,886 |
| URLs with conflicting labels | 43 |

Full details: [Week01_Report.md](Week01_Report.md)

### Files

| File | Description |
|---|---|
| `build_manifest.py` | Builds the manifest, statistics, charts and summary (offline only) |
| `output/manifest.csv.gz` | Full manifest (gzip-compressed CSV) |
| `output/manifest_sample.csv` | First 5,000 manifest rows for quick viewing |
| `output/stats.json` | Machine-readable statistics |
| `output/summary.md` | Sources table and key numbers |
| `output/class_balance.png` | Class balance chart |
| `output/source_breakdown.png` | Records per source and class |

### Reproduce

1. Download the source datasets manually (links in the report) into `data/`.
2. `pip install pandas tldextract matplotlib tabulate`
3. `python build_manifest.py`

Raw datasets are not included in this repository; see each source's license.
