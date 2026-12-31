# Week 02 Report: Deduplication, Normalized Domains and Grouped Partitions

**Project:** Advanced Phishing Detection System Using URL Intelligence, NLP and Deep Learning
**Intern:** Aditya Raj
**Date:** 31 December 2026

## 1. Objective

Parse URL strings locally, normalize hosts and registrable-domain keys, identify near-duplicates and repeated phishing path templates, create leakage-safe grouped partitions, and test missing/malformed inputs without visiting or fetching URLs.

## 2. Method

**Local parsing.** Each URL from the Week 01 public manifest (231,503 licensed, non-conflicting records) was parsed with string processing only. The output adds a normalized host (`parsed_host`), a canonical registrable-domain key (`normalized_domain`), a path template (`url_path_template`), sorted query parameter names (`query_keys`) and a validity flag (`url_parse_valid`). Missing values are explicitly rejected rather than stringified as hostnames.

**Deduplication.** The key is the canonical registrable domain, label, generalized path template and sorted unique query-parameter names. It is always derived from the normalized parsed host; source-provided `domain` strings are not used for grouping. Scheme, port and query values are not part of the key. Invalid URLs receive unique record keys and are not grouped under an untrusted source domain. After structural deduplication, a cap of **5 records per normalized domain** is applied in input order.

**Campaign detection.** A generalized path template among valid phishing URLs is considered a campaign only when it occurs on at least 2 and at most 50 distinct normalized domains. The lower bound excludes one-off paths; the upper bound avoids connecting many unrelated domains through generic paths. Query structure is not part of the campaign key.

**Grouped partitions.** Domains linked by a campaign are combined into connected groups, and whole groups are assigned to train, validation or test. Assignment balances class counts and total records against 70/15/15 targets while keeping each group intact. The split is not stratified by label.

## 3. Results

| Metric | Value |
|---|---|
| Input records (Week 01 public manifest) | 231,503 |
| Removed as structural near-duplicates | 45,496 |
| Removed by the 5-per-domain cap | 6,266 |
| **Final records** | **179,741** |
| Phishing / legitimate after cap | 47,670 / 132,071 (26.52% phishing) |
| Campaign templates included / generic templates skipped | 693 / 12 |
| Distinct recurring templates observed before 50-domain cutoff | 705 |
| Invalid URLs retained from current input | 0 |
| Parser cases / normalized-domain cases passed | 41 / 5 |
| Domain leakage across splits | 0 |
| Campaign leakage across splits | 0 |
| Input/output compatibility | Week 01 `.csv.gz` → Week 02 `.csv.gz` → Week 03 |

(231,503 − 45,496 − 6,266 = 179,741.)

### Partitions

| Split | Records | Phishing / legitimate | Phishing share |
|---|---:|---:|---:|
| Train | 125,819 | 33,326 / 92,493 | 26.49% |
| Validation | 26,961 | 7,117 / 19,844 | 26.40% |
| Test | 26,961 | 7,227 / 19,734 | 26.81% |
| **Overall** | **179,741** | **47,670 / 132,071** | **26.52%** |

No normalized domain or campaign appears in more than one split. The phishing share is similar, but not identical, across splits.

## 4. Parser validation on malformed strings

The 41 test cases (`parser_tests.csv`) include `None`, NaN, `pandas.NA`, empty strings, missing hosts, empty/invalid ports, whitespace, broken IPv6 brackets, control characters, unsupported schemes, over-limit URLs, userinfo, obfuscated IPs, IDNs, defanged hosts and backslashes. All pass. Five additional domain-key tests (`domain_key_tests.csv`) verify case/`www` normalization, multi-label public suffixes, IP canonicalization and single-label hosts.

For a malformed URL in a future input, the parser retains the row with `url_parse_valid = False`, leaves `normalized_domain` blank, and gives it a record-specific grouping key so it is neither deduplicated with other invalid URLs nor removed by the per-domain cap. The current Week 01 pipeline rejects invalid URLs before this step; all 179,741 current Week 02 inputs parse successfully.

## 5. Findings

1. **Deduplication and the cap change class balance.** The phishing share falls from **41.77%** in the conflict-filtered Week 01 manifest to **26.52%** after Week 02 deduplication and capping. Report this shift; do not treat the result as deployment prevalence.
2. **Five records/domain is a compromise, not an optimum.** `threshold_sensitivity.csv` shows cap 3 leaves 178,817 records (924 fewer than cap 5), cap 5 leaves 179,741, and cap 10 leaves 180,712 (971 more than cap 5). The phishing share moves from 26.14% at cap 3 to 26.52% at cap 5 and 26.92% at cap 10. Five limits domain domination while retaining more data than cap 3.
3. **The 2–50 campaign range is also a heuristic.** One-domain templates (7,182) are excluded because they do not evidence cross-domain reuse. At maximum 25, 682 templates link 2,949 phishing URLs and 23 broader templates are skipped; at maximum 50, 693 templates link 3,368 URLs and 12 are skipped; at maximum 100, 698 templates link 3,718 URLs and only 7 are skipped. Fifty is a compromise that avoids the broadest templates while retaining more repeated patterns than 25.
4. **Why grouping matters.** Canonical domain and campaign grouping prevent records from the same domain/template group appearing across train, validation and test.

## 6. Limitations

- Deduplication is based on URL structure only, so it cannot detect campaigns that use different domains *and* different URL templates.
- The domain cap of 5 and campaign limit of 50 are empirical heuristics; the sensitivity file reports nearby alternatives, but does not prove these values are universally optimal.
- The split targets record counts and keeps groups intact; it is not stratified by label.
- Text coverage from Week 01 (page titles only) is unchanged by this step.
- Source dates are dataset-level, so time-based generalization is still limited.

## 7. Deliverables

| File | Description |
|---|---|
| `week02_dedupe_partition.py` | Offline parser, deduplication, campaign grouping and grouped splitting |
| `output_week02/manifest_week02.csv.gz` | Final manifest (179,741 records) with normalized domains, parsed fields, `campaign_id` and `split` |
| `output_week02/parser_tests.csv` | Results of the 38 missing/malformed URL parser tests |
| `output_week02/domain_key_tests.csv` | Five canonical-domain/IP key tests |
| `output_week02/threshold_sensitivity.csv` | Record and campaign counts for nearby cap/threshold values |
| `output_week02/stats_week02.json` | Run statistics |

*Predictions made later by this system are screening indicators, not definitive safety guarantees.*
