# Week 01 Report: Dataset Collection and Manifest

**Project:** Advanced Phishing Detection System Using URL Intelligence, NLP and Deep Learning
**Intern:** Aditya Raj
**Date:** 18 December 2026

## 1. Objective

Collect labeled URL datasets and available text snippets, document their source dates and license information, and build a manifest that links each labeled URL to its archived text through a matching ID. Quantify matched and unmatched records and document offline source provenance.

## 2. Source provenance

All data was downloaded manually from the dataset pages and processed offline. **No URL in the manifest was visited or fetched.**

| Source | Source date | License | Link |
|---|---|---|---|
| PhiUSIIL Phishing URL Dataset (UCI) | 2024-03-03 (donation date) | CC BY 4.0 | https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset |
| Web Page Phishing Detection Dataset (Hannousse & Yahiouche, Mendeley) | 2021-06-25 (publication date) | Not specified on the source page | https://data.mendeley.com/datasets/c2gw7fy2j4/3 |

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

**Label handling:** PhiUSIIL uses 1 = legitimate and 0 = phishing, so its labels were inverted to match the project convention. The Hannousse labels ("phishing" / "legitimate") were mapped directly.

**Matching method:** the `match_id` is computed from the normalized URL, and a URL is *matched* when a text file named `<match_id>.txt` exists in the text archive. For PhiUSIIL, these files contain the source CSV's `Title` value when non-empty; they are page-title snippets, not full-page text.

## 4. Results

| Metric | Value |
|---|---|
| Raw rows loaded | 247,225 |
| Duplicate URLs removed | 4,886 |
| **Final records** | **242,339** |
| Unique domains | 181,291 |
| Phishing | 101,976 (42.08%) |
| Legitimate | 140,363 (57.92%) |
| Imbalance ratio (legitimate : phishing) | 1.376 : 1 |
| **Matched (URL + text)** | **231,546 (95.55%)** |
| **Unmatched (URL without text)** | **10,793 (4.45%)** |
| Orphan text files (text with no manifest URL) | 0 |

Charts: `output/class_balance.png` and `output/source_breakdown.png`.

![Class balance](output/class_balance.png)
![Records per source](output/source_breakdown.png)

## 5. Data quality observations

- **Duplicates:** 4,886 rows shared a normalized URL with an earlier row and were removed (first occurrence kept).
- **Conflicting labels:** 43 URLs appeared with both a phishing and a legitimate label. Because the first occurrence was kept, the retained label depends on source and row order; these records should be reviewed.
- **Domain overlap:** 138 domains appear in both classes (about 0.08% of 181,291 domains). This overlap can complicate evaluation and should be considered when splitting data.
- **Class balance:** the dataset is close to balanced. Its class proportions may not reflect deployment prevalence, so evaluation should include precision, recall, and false-alarm rates.

## 6. Limitations

1. **Text is limited to page titles.** The matched text comes from the `Title` field of the PhiUSIIL dataset, not full webpage text. Of the 242,339 final records, 231,546 have a non-empty title snippet and 10,793 have no text snippet. Title snippets are short, so a text model trained on them will see little context.
2. **Unmatched records** have no corresponding text file. This can occur when a source has no text field or when a title value is missing; these records can still be used for URL-only (structured) models.
3. **Mendeley license** is not stated on the source page, so it is recorded as "Not specified" and should be confirmed before any redistribution. Raw datasets are therefore not included in the repository.
4. **Source dates** are the dataset publication/donation dates, not the collection dates of each individual URL, so time-based generalization tests are limited.

## 7. Implications for the next weeks

- Split train/test **by domain** (and by time where possible) to avoid leakage from the 138 shared domains and near-duplicate URLs.
- Handle the mild class imbalance with class weights or resampling, and report precision/recall and false-alarm rate, not accuracy alone.
- Look for an additional permitted offline source with fuller page text to strengthen the NLP part of the project.
- Review the 43 conflicting-label URLs.

## 8. Deliverables

| File | Description |
|---|---|
| `build_manifest.py` | Offline manifest builder |
| `output/manifest.csv.gz` | Full manifest |
| `output/manifest_sample.csv` | 5,000-row sample |
| `output/stats.json`, `output/summary.md` | Statistics |
| `output/class_balance.png`, `output/source_breakdown.png` | Charts |

*Predictions made later by this system are screening indicators, not definitive safety guarantees.*
