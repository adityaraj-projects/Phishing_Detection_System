# Phishing_Detection_System

Advanced phishing screening using URL intelligence, NLP, and deep learning. Predictions are **screening indicators, not safety guarantees**.

## Week 01: Dataset collection and manifest

The Week 01 pipeline combines manually downloaded URL datasets, normalizes URLs, maps labels to `1 = phishing` and `0 = legitimate`, and creates a reproducible manifest. Processing is offline: **the script never visits or fetches URLs**.

### Results

| Metric | Result |
|---|---:|
| Final unique URL records | 242,339 |
| Phishing | 101,976 (42.08%) |
| Legitimate | 140,363 (57.92%) |
| Title snippets matched to URLs | 231,546 (95.55%) |
| URLs without a text snippet | 10,793 |
| Duplicate URLs removed | 4,886 |
| URLs with conflicting labels | 43 |
| Unique domains | 181,291 |
| Domains appearing in both classes | 138 |

**Text limitation:** matched snippets come from PhiUSIIL's `Title` column. They are page titles, not full webpage text. See the [Week 01 report](Week01_Report.md) for methodology, source details, and limitations.

### Repository outputs

| File | Description |
|---|---|
| `build_manifest.py` | Offline manifest builder |
| `output/manifest.csv.gz` | Full compressed manifest |
| `output/manifest_sample.csv` | First 5,000 manifest records |
| `output/stats.json` | Machine-readable statistics |
| `output/summary.md` | Generated source and results summary |
| `output/class_balance.png` | Class balance chart |
| `output/source_breakdown.png` | Records by source and class |

![Class balance](output/class_balance.png)

![Records per source and class](output/source_breakdown.png)

The uncompressed `output/manifest.csv` is generated locally and excluded from Git; use `output/manifest.csv.gz` for the complete committed manifest.

## Week 02: Deduplication and grouped partitions

Run the offline URL parser checks, domain/campaign deduplication, and leakage-safe
grouped train/validation/test partitioning against the Week 01 compressed
manifest:

```sh
python week02_dedupe_partition.py
```

The script uses only local parsing and makes no network or DNS requests. It
writes `output_week02/manifest_week02.csv.gz`, `output_week02/stats_week02.json`,
and the 34-case `output_week02/parser_tests.csv`. Train/validation/test target
ratios are 70/15/15; groups remain intact, so actual ratios may vary.
`--input`, `--output-dir`, and `--seed` can override the defaults.

### Reproduce

1. Download the datasets manually from the source links in the [report](Week01_Report.md) and place the CSV files in `data/` using the filenames configured in `build_manifest.py`.
2. Install dependencies:

   ```sh
   python -m pip install pandas tldextract matplotlib tabulate
   ```

3. Run the pipeline:

   ```sh
   python build_manifest.py
   ```

Raw source datasets are not included in this repository. Check each source's terms before reuse or redistribution.
