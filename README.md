# Phishing_Detection_System

Advanced phishing screening using URL intelligence, NLP, and deep learning. Predictions are **screening indicators, not safety guarantees**.

## Week 01: Dataset collection and manifest

The public pipeline uses the manually downloaded PhiUSIIL dataset from UCI, licensed CC BY 4.0, and maps labels to `1 = phishing` and `0 = legitimate`. URLs are validated and normalized locally; **the script never visits or fetches URLs**. Every URL with conflicting labels is excluded from the modeling manifest and recorded in an audit file.

### Results

| Metric | Result |
|---|---:|
| Final unique, non-conflicting URL records | 231,503 |
| Phishing | 96,696 (41.77%) |
| Legitimate | 134,807 (58.23%) |
| Conflicting URL IDs quarantined | 43 (86 source rows) |
| Malformed or missing URLs in the licensed source | 0 |
| Final manifest URLs with verified title files | 231,503 (100%) |
| Canonical title files checked against source values | 231,546 (all exact) |
| URLs with multiple source-title variants | 1,060 (first non-empty source row retained) |
| Unique registrable domains | 175,467 |
| Domains appearing in both classes | 77 |

**Text limitation:** the available UCI text field is `Title`, not full archived webpage content. The local Mendeley CSV contains extracted features, not page bodies; the dataset page does not state a data license. Mendeley is therefore excluded from public outputs. If needed for local-only analysis, `python build_manifest.py --include-unlicensed-local` writes to the Git-ignored `output_local/`; do not redistribute those files until permission is confirmed. No approved full-page archive was provided, so that reviewer request remains open. See the [Week 01 report](Week01_Report.md) for provenance and audit details.

### Repository outputs

| File | Description |
|---|---|
| `build_manifest.py` | Offline manifest builder |
| `output/manifest.csv.gz` | Full compressed manifest |
| `output/manifest_sample.csv` | First 5,000 manifest records |
| `output/label_conflicts.csv` | Source rows for the 43 quarantined conflicts |
| `output/rejected_rows.csv` | Missing/malformed URL or unmapped-label rows |
| `output/text_archive_titles.tar.gz` | Verified title files referenced by the public manifest |
| `output/text_archive_title_conflicts.csv` | Duplicate URLs with differing source-title values |
| `output/text_archive_validation_issues.csv` | Exact-match audit; empty when all files verify |
| `output/url_validation_tests.csv` | Missing, malformed, and valid URL test cases |
| `output/stats.json` | Machine-readable statistics |
| `output/summary.md` | Generated source and results summary |
| `output/class_balance.png` | Class balance chart |
| `output/source_breakdown.png` | Records by source and class |

![Class balance](output/class_balance.png)

![Records per source and class](output/source_breakdown.png)

The uncompressed `output/manifest.csv` is generated locally and excluded from Git; use `output/manifest.csv.gz` for the complete committed manifest. The compressed text bundle contains the licensed title snippets only, not full webpage text.

## Week 02: Deduplication and grouped partitions

Run the offline URL parser checks, domain/campaign deduplication, and leakage-safe
grouped train/validation/test partitioning against the Week 01 compressed
manifest:

```sh
python week02_dedupe_partition.py
```

The script uses only local parsing and makes no network or DNS requests. It
derives each grouping key from the parsed, normalized registrable domain (or
canonical IP), never from a source-provided domain string. Invalid URLs are
retained with `url_parse_valid = 0`, a blank normalized domain, and unique
record keys so they cannot be merged or domain-capped together.

The current licensed input has 231,503 records. Structural deduplication
removes 45,496, then the five-record-per-domain cap removes 6,266, leaving
179,741. The 5-record cap is a documented compromise: the sensitivity output
shows 3 records/domain leaves 178,817, while 10 leaves 180,712. Campaign
templates must occur on at least 2 domains; templates on more than 50 are
treated as generic. At the selected threshold, 693 templates are grouped and
12 generic templates are excluded. The sensitivity table compares nearby
thresholds. After deduplication/capping, the phishing share is 26.52%, down
from 41.77% in Week 01; the grouped split balances record counts, not labels.

The run writes `output_week02/manifest_week02.csv.gz`,
`output_week02/stats_week02.json`, the 41-case parser suite,
`output_week02/domain_key_tests.csv`, and
`output_week02/threshold_sensitivity.csv`. Five domain-key tests cover
registrable domains and canonical IPs. Train/validation/test target ratios are
70/15/15; groups remain intact, so actual ratios may vary.
`--input`, `--output-dir`, and `--seed` can override the defaults.

## Week 03: Lexical URL features

The Week 03 pipeline extracts numeric lexical features from each URL string in
the Week 02 manifest. It covers URL length and tokens, character counts and
distributions, delimiters, host structure, entropy, simple lexical flags, and
keyword heuristics. It does not visit or fetch URLs; standard socket and DNS
entry points are blocked, and the public-suffix data is used offline.

Run it from the repository root after Week 02:

```sh
python week03_lexical_features.py
```

The script writes its results to `output_week03/`:

| File | Description |
|---|---|
| `lexical_features.csv.gz` | 179,741 records with IDs, label, split, and 69 numeric features |
| `lexical_features_sample.csv` | First 5,000 feature rows for inspection |
| `feature_dictionary.csv` | Feature groups and descriptions |
| `feature_schema.json`, `feature_schema.csv` | Ordered feature names, dtypes, observed min/max/mean, and descriptions |
| `hand_calculated_validation.csv` | Expected and actual values plus written working for six hand-counted URLs |
| `feature_summary.csv`, `stats_week03.json`, `summary_week03.md` | Train-split feature separation and run statistics |
| `feature_tests.txt` | Focused feature-test result |
| `feature_separation.png`, `url_length_by_class.png` | Summary charts |

### Week 03 verification

| Check | Result |
|---|---:|
| Features | 69 |
| Hand-calculated examples | 130 / 130 checks passed across 6 URLs |
| Saved feature columns match schema | Yes |
| Missing feature values | 0 |
| Run time | 31.4 seconds (measured local run) |
| Compressed feature file | About 6.0 MB |

The strongest single feature by train-split separation was `is_https` (0.7478).
In this dataset it is higher for legitimate URLs (mean 1.0) than phishing URLs
(mean 0.2522); this likely reflects dataset collection bias, not a general
rule. `ext_is_executable` and `url_parse_valid` are constant in this dataset.
The report discusses these limitations and recommends comparing models with
and without `is_https`. See the [Week 03 report](Week03_Report.md).

### Reproduce

1. Download the PhiUSIIL CSV from the UCI source linked in the [Week 01 report](Week01_Report.md) and place it at `data/PhiUSIIL_Phishing_URL_Dataset.csv`. Mendeley is not needed for the public pipeline.
2. Install dependencies:

   ```sh
   python -m pip install pandas tldextract matplotlib tabulate
   ```

3. Run the pipeline:

   ```sh
   python build_manifest.py
   ```

4. Create the Week 02 grouped manifest:

   ```sh
   python week02_dedupe_partition.py
   ```

5. Extract and validate Week 03 lexical features:

   ```sh
   python week03_lexical_features.py
   ```

Raw source datasets are not included in this repository. Check each source's terms before reuse or redistribution.
