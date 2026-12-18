# Week 01 - Dataset Manifest Summary

## Permitted offline sources

| Source | Source date | License | Records | Link |
|---|---|---|---|---|
| PhiUSIIL (UCI) | 2024-03-03 | CC BY 4.0 | 231,546 | https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset |
| Web Page Phishing Detection (Hannousse & Yahiouche) | 2021-06-25 | Not specified on Mendeley Data page | 10,793 | https://data.mendeley.com/datasets/c2gw7fy2j4/3 |

All data was downloaded manually and processed offline. No URL in the manifest was visited or fetched.

## Text snippet scope

PhiUSIIL (UCI) text snippets come from the `Title` column (page titles, not full-page text).

## Key numbers

- **raw rows loaded**: 247,225
- **rows dropped unmapped label**: 0
- **duplicate urls removed**: 4,886
- **urls with conflicting labels**: 43
- **final records**: 242,339
- **phishing**: 101,976
- **legitimate**: 140,363
- **phishing pct**: 42.08
- **imbalance ratio legit to phish**: 1.376
- **matched url text**: 231,546
- **unmatched urls no text**: 10,793
- **matched pct**: 95.55
- **orphan text files**: 0
- **text files written from csv**: 0
- **unique domains**: 181,291
- **domains in both classes**: 138

## Records by source and class

|                                                                       |   legitimate |   phishing |
|:----------------------------------------------------------------------|-------------:|-----------:|
| ('PhiUSIIL (UCI)', '2024-03-03')                                      |       134825 |      96721 |
| ('Web Page Phishing Detection (Hannousse & Yahiouche)', '2021-06-25') |         5538 |       5255 |
