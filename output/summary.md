# Week 01 - Dataset Manifest Summary

## Permitted offline sources

| Source | Source date | License | Records | Link |
|---|---|---|---|---|
| PhiUSIIL (UCI) | 2024-03-03 | CC BY 4.0 | 231,503 | https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset |

All data was downloaded manually and processed offline. No URL in the manifest was visited or fetched.

## Text snippet scope

PhiUSIIL (UCI) text snippets come from the `Title` column (page titles, not full-page text).

## Key numbers

- **raw rows loaded**: 235,795
- **rows dropped unmapped label**: 0
- **rows rejected missing url**: 0
- **rows rejected malformed url**: 0
- **duplicate urls removed**: 4,206
- **urls with conflicting labels**: 43
- **conflicting source rows quarantined**: 86
- **final records**: 231,503
- **phishing**: 96,696
- **legitimate**: 134,807
- **phishing pct**: 41.77
- **imbalance ratio legit to phish**: 1.394
- **matched url text**: 231,503
- **unmatched urls no text**: 0
- **matched pct**: 100.0
- **orphan text files**: 0
- **text files written from csv**: 0
- **text archive files expected**: 231,546
- **text archive files exactly verified**: 231,546
- **text archive validation issues**: 0
- **text archive bundle files**: 231,503
- **urls with multiple source titles**: 1,060
- **unique domains**: 175,467
- **domains in both classes**: 77
- **mendeley source included**: 0

## Records by source and class

|                                  |   legitimate |   phishing |
|:---------------------------------|-------------:|-----------:|
| ('PhiUSIIL (UCI)', '2024-03-03') |       134807 |      96696 |
