# Week 02 Report: Deduplication, Grouped Partitions and URL Parser Validation

**Project:** Advanced Phishing Detection System Using URL Intelligence, NLP and Deep Learning
**Intern:** Aditya Raj
**Date:** 21 December 2026
**Repository commit:** `180225c` (Week 02: dedup, grouped partitions, parser tests)

## 1. Objective

Parse URL strings locally, normalize hostnames, identify duplicate domains and campaigns, create grouped partitions, and test parser behavior on malformed strings, all **without any network request**. No URL was visited, resolved or fetched at any point.

## 2. Method

**Local parsing.** Each URL from the Week 01 manifest (242,339 records) was parsed with string processing only. The output adds the normalized host (`parsed_host`), a path template (`url_path_template`, with numeric and token-like path segments generalized), the sorted query parameter names (`query_keys`) and a validity flag (`url_parse_valid`).

**Deduplication.** The deduplication key is the domain key, label, generalized path template and sorted unique query-parameter names. The domain key uses the source `domain` value when present, falling back to the normalized parsed host. Scheme, port and query values are not part of the key, so URLs differing only in those components can be deduplicated; records with different labels are kept separate. The first occurrence is retained, and invalid URLs get record-specific keys so they are not deduplicated. Afterward, a cap of **5 records per domain** is applied in input order.

**Campaign detection.** Path templates observed among valid phishing URLs on 2–50 different domains are assigned a shared `campaign_id`; query structure is not part of this campaign key. 783 campaign templates were found; 12 templates were skipped because they appeared on more than 50 domains and were considered too generic.

**Grouped partitions.** Domains linked by a campaign were combined into connected groups, and whole groups were assigned to train, validation or test. Assignment balances the counts of legitimate records, phishing records and total records against the 70/15/15 targets, while keeping each group intact. Because groups cannot be divided, the final record counts match those targets to within one record; the split is not stratified by label.

## 3. Results

| Metric | Value |
|---|---|
| Input records (Week 01 manifest) | 242,339 |
| Removed as near-duplicates | 47,279 |
| Removed by the 5-per-domain cap | 7,666 |
| **Final records** | **187,394** |
| Campaign templates found / skipped as generic | 783 / 12 |
| Domain leakage across splits | 0 |
| Campaign leakage across splits | 0 |
| Parser tests passed | 34 / 34 |

(242,339 − 47,279 − 7,666 = 187,394.)

### Partitions

| Split | Records | Phishing share |
|---|---|---|
| Train | 131,176 | 27.18% |
| Validation | 28,109 | 27.14% |
| Test | 28,109 | 27.21% |
| **Overall** | **187,394** | **27.18%** |

No domain or campaign appears in more than one split, and the phishing share is nearly identical across the three splits.

## 4. Parser validation on malformed strings

The 34 test cases (`parser_tests.csv`) cover empty and whitespace-only strings, missing hosts, empty labels (`a..b.com`), invalid ports, broken IPv6 brackets, spaces and control characters inside URLs, unsupported schemes such as `ftp://` and `javascript:`, very long URLs and hostnames, userinfo tricks (`paypal.com@host`), numeric/hex IP obfuscation, punycode and internationalized hostnames, defanged links and backslashes. All 34 pass, and the parser never crashed. The network was not used during parsing or testing.

On the real data, **3 URLs** are flagged `url_parse_valid = False`. All three contain an underscore in the hostname, which the parser rejects under strict hostname rules. They are kept in the output with the flag set, so they can be excluded or handled separately in later weeks.

## 5. Findings

1. **Deduplication affected phishing far more than legitimate URLs.** The phishing share fell from **42.08%** (Week 01) to **27.18%** after deduplication. As a rough estimate from these rounded shares, about half of the phishing records were removed compared with only a few thousand legitimate ones, and the legitimate-to-phishing ratio rose from about 1.4 : 1 to about 2.7 : 1. Phishing data is highly repetitive, with many URLs generated from the same templates, domains or campaigns.
2. **Why this matters.** Without deduplication, a model could score well by memorizing repeated campaign templates. Grouped splits and the cap reduce that risk, so later results should be a more honest estimate of generalization to unseen domains.
3. **The class imbalance is now larger**, which makes the Week 03+ imbalance study more important: class weights or resampling, and reporting precision, recall and false-alarm rate instead of accuracy alone.

## 6. Limitations

- Deduplication is based on URL structure only, so it cannot detect campaigns that use different domains *and* different URL templates.
- The domain cap of 5 and the near-duplicate rule are design choices. A different cap would change the class balance and the size of the dataset.
- The split is balanced by record count, not stratified by label, although the observed phishing share is nearly equal across splits.
- Text coverage from Week 01 (page titles only) is unchanged by this step.
- Source dates are dataset-level, so time-based generalization is still limited.

## 7. Deliverables

| File | Description |
|---|---|
| `week02_dedupe_partition.py` | Offline parser, deduplication, campaign grouping and grouped splitting |
| `output_week02/manifest_week02.csv.gz` | Final manifest (187,394 records) with parsed fields, `campaign_id` and `split` |
| `output_week02/parser_tests.csv` | Results of the 34 malformed-string tests |
| `output_week02/stats_week02.json` | Run statistics |

*Predictions made later by this system are screening indicators, not definitive safety guarantees.*
