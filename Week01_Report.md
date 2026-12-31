# Week 01 Report: Dataset Collection and Manifest

**Project:** Advanced Phishing Detection System Using URL Intelligence, NLP and Deep Learning
**Intern:** Aditya Raj
**Date:** 31 December 2026

## 1. Objective

Collect a licensed labeled URL dataset and its available text snippets, document provenance, validate inputs, and build a reproducible manifest. Conflicting labels are quarantined instead of assigning an arbitrary class. The available text is limited to titles; the requested full-page archive is not available in the supplied local data.

## 2. Source provenance

All data was downloaded manually from the dataset pages and processed offline. **No URL in the manifest was visited or fetched.**

| Source | Source date | License/status | Public output |
|---|---|---|---|
| PhiUSIIL Phishing URL Dataset (UCI) | 2024-03-03 (donation date) | CC BY 4.0 | Included with attribution |
| Web Page Phishing Detection Dataset (Hannousse & Yahiouche, Mendeley) | 2021-06-25 (publication date) | Dataset page does not state a data license | Excluded; local analysis only pending permission |

PhiUSIIL attribution: Prasad, A. & Chandra, S. (2024), [PhiUSIIL Phishing URL (Website), UCI Machine Learning Repository](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset), CC BY 4.0. The source page confirms that the dataset may be shared and adapted with attribution.

The Mendeley page describes URL and extracted-page features and a separate DOM-tree dataset, but the supplied local CSV is the 87-feature table and contains no page body. The page's license section did not provide a dataset license in the retrieved source metadata; this is not treated as permission to redistribute.

## 3. Manifest design

One row per unique normalized URL.

| Column | Meaning |
|---|---|
| `record_id` | Sequential row number |
| `match_id` | First 16 hex characters of SHA-256 of the normalized URL |
| `url` | URL as given by the source |
| `url_normalized` | Scheme removed; host lowercased; `www.` prefix and trailing path slash removed; query retained |
| `domain`, `tld` | Registered domain and public suffix (extracted offline) |
| `label` | 1 = phishing, 0 = legitimate |
| `source_name`, `source_date`, `license`, `source_url` | Provenance |
| `text_available`, `text_file` | Whether archived text exists, and its file name (`<match_id>.txt`) |

**Label handling:** PhiUSIIL uses 1 = legitimate and 0 = phishing, so its labels were inverted to match the project convention. The public pipeline uses PhiUSIIL only. The optional Mendeley source is excluded from committed outputs and can only be included in `output_local/` for local analysis with `--include-unlicensed-local`.

**Matching method:** `match_id` is computed from the normalized URL, and a URL is *matched* when a text file named `<match_id>.txt` exists in the text archive. The files contain the first non-empty source `Title` value per URL; they are page-title snippets, not full-page text. The compressed `output/text_archive_titles.tar.gz` bundle contains the title files referenced by the public manifest.

## 4. Results

| Metric | Value |
|---|---|
| Raw UCI rows loaded | 235,795 |
| Missing / malformed URL rows rejected | 0 / 0 |
| Unmapped label rows rejected | 0 |
| Same-label duplicate URLs removed | 4,206 |
| Conflicting URL IDs quarantined | 43 (86 source rows) |
| **Final non-conflicting records** | **231,503** |
| Unique registrable domains | 175,467 |
| Phishing | 96,696 (41.77%) |
| Legitimate | 134,807 (58.23%) |
| Imbalance ratio (legitimate : phishing) | 1.394 : 1 |
| **Final manifest URLs with title files** | **231,503 (100%)** |
| Canonical title files exactly checked | 231,546 / 231,546 |
| URLs with differing duplicate title values | 1,060 |
| Text archive validation issues / orphan files | 0 / 0 |
| Domains appearing in both classes | 77 |

Charts: `output/class_balance.png` and `output/source_breakdown.png`.

![Class balance](output/class_balance.png)
![Records per source](output/source_breakdown.png)

## 5. Data quality observations

- **Duplicates:** 4,206 valid same-label URL rows were removed after conflict quarantine.
- **Conflicting labels:** 43 unique UCI URLs had both classes (86 source rows). All 43 URLs are excluded from the modeling manifest; `output/label_conflicts.csv` preserves the source rows and labels for review. No class was chosen by row order.
- **URL validation:** the 14-case missing/malformed/valid test suite passes. The licensed UCI file has no missing or malformed URL rows; rejected rows are recorded in `output/rejected_rows.csv`.
- **Title integrity:** all 231,546 unique non-empty URL/title pairs were checked exactly against the first non-empty source `Title`; there were no missing, empty, mismatched or orphan files. For 1,060 URL IDs with differing duplicate title values, the first non-empty source-row title is selected and variants are listed in `output/text_archive_title_conflicts.csv`.
- **Domain overlap:** 77 registrable domains appear in both classes. Week 02 groups by normalized registrable domain to prevent cross-split leakage.
- **Class balance:** the public manifest has a 1.394:1 legitimate-to-phishing ratio. It is not a deployment-prevalence estimate; later evaluation should report precision, recall and false-alarm rates.

## 6. Limitations

1. **Full-page text remains an open reviewer item.** The only supplied page text is PhiUSIIL's `Title` column. The local Mendeley CSV contains extracted features, not page bodies; no separately licensed offline page archive was supplied. No live URL or archive service was queried. A permitted source/archive path and its license are needed before adding fuller text.
2. **Mendeley reuse is not cleared.** Its source page does not state a dataset license in the retrieved metadata. It is excluded from the public manifest, Week 02/03 artifacts, and the compressed title bundle. The raw local CSV remains untracked; confirm permission before sharing derived records.
3. **Source dates** are dataset publication/donation dates, not collection dates for individual URLs, so time-based generalization tests are limited.

## 7. Implications for the next weeks

- Split train/test **by normalized registrable domain** (and by time where possible) to avoid leakage from the 77 shared domains and near-duplicate URLs.
- Handle the mild class imbalance with class weights or resampling, and report precision/recall and false-alarm rate, not accuracy alone.
- Obtain an explicitly permitted offline page-text corpus and document its license before extending the text archive.
- Review the 43 quarantined conflicting-label URLs with source evidence before considering any label reinstatement.
- Confirm Mendeley dataset reuse rights before using its rows in any redistributed artifact.

## 8. Deliverables

| File | Description |
|---|---|
| `build_manifest.py` | Offline manifest builder |
| `output/manifest.csv.gz` | Public, licensed, conflict-filtered manifest |
| `output/manifest_sample.csv` | 5,000-row sample |
| `output/stats.json`, `output/summary.md` | Statistics |
| `output/label_conflicts.csv`, `output/rejected_rows.csv` | Conflict and invalid-input audit |
| `output/text_archive_titles.tar.gz` | Compressed title files referenced by the manifest |
| `output/text_archive_title_conflicts.csv`, `output/text_archive_validation_issues.csv` | Duplicate-title and exact-match audits |
| `output/url_validation_tests.csv` | URL validation test results |
| `output/class_balance.png`, `output/source_breakdown.png` | Charts |

*Predictions made later by this system are screening indicators, not definitive safety guarantees.*
