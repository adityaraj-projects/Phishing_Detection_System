# Week 03 Report: Lexical URL Feature Extraction

**Project:** Advanced Phishing Detection System Using URL Intelligence, NLP and Deep Learning
**Intern:** Aditya Raj
**Date:** 31 December 2026

## 1. Objective

Implement lexical feature extraction for URL length, token counts, delimiters and character distributions; validate it against hand-calculated examples; and save a numeric feature schema. All features are computed from the URL **string only**. No URL was visited, DNS-resolved or fetched. The script blocks standard socket/DNS entry points and uses offline public-suffix data.

## 2. Input and method

- **Input:** the Week 02 public manifest (`output_week02/manifest_week02.csv.gz`), 179,741 UCI-only records after Week 01 conflict quarantine and Week 02 deduplication/capping, with grouped train/validation/test splits (125,819 / 26,961 / 26,961).
- **Extraction:** one function turns a URL string into a fixed set of numeric features. The tested empty, malformed and very long inputs produce complete feature rows. URL-derived measures use defined numeric values when input parts are absent; `url_parse_valid` carries the Week 02 parser flag (or defaults to 1 when no flag is supplied).
- **Host handling:** the normalized host from Week 02 (`parsed_host`) is used when available, and the registered domain/subdomain split uses an offline public-suffix list.
- No invalid URLs remain in this validated input; `url_parse_valid` is therefore constant in this dataset.

## 3. Feature set (69 features)

| Group | Count | Examples |
|---|---|---|
| Length | 8 | URL, host, path, query, fragment, domain, TLD and subdomain length |
| Character counts | 18 | dots, hyphens, underscores, slashes, digits, letters, uppercase, `@`, `?`, `=`, `&`, `%`, `#`, `~`, `:`, delimiters |
| Ratios (character distribution) | 7 | digit, letter, special, uppercase, lowercase, vowel and delimiter ratios |
| Host structure | 10 | host dots/hyphens/digits, label count, subdomain count, longest label, digit-letter transitions |
| Token counts | 8 | URL/host/path tokens, longest and average token length, path depth, query parameters, longest digit run |
| Entropy | 3 | Shannon entropy of URL, host and path |
| Binary flags | 12 | https, IP host, `user@` before host, port, punycode, percent-encoding, long hex token, file extension, script/executable extension, parse validity |
| Keyword heuristics | 3 | sensitive words (login, verify, secure...), brand names, brand outside the registered domain |

**Delimiters** are the characters `. / - _ ? = & # : ; , + @ % ~`. Every feature has a description in `feature_dictionary.csv`. The keyword features are simple string heuristics and not evidence of phishing on their own.

## 4. Validation against hand-calculated examples

Six URLs were counted **by hand, character by character**, covering a minimal URL, a URL with a login path and query, an IP-address URL, a URL with hyphen/underscore/fragment, a URL with uppercase letters and percent-encoding, and a URL with userinfo and a non-default port. The expected values were compared with the script output (`hand_calculated_validation.csv`, which also stores the written working for each URL).

**Result: 130 / 130 checks passed.**

Worked example, `http://a.com`:

| Feature | Hand calculation | Value |
|---|---|---|
| `url_length` | 4 (`http`) + 3 (`://`) + 1 (`a`) + 1 (`.`) + 3 (`com`) | 12 |
| `n_letters` | 4 + 1 + 3 | 8 |
| `n_special` and `n_delimiters` | `:` `/` `/` `.` | 4 |
| `lower_ratio` | 8 / 12 | 0.6667 |
| `vowel_ratio` | vowels `a`, `o` = 2, out of 8 letters | 0.25 |
| `url_token_count` | `http`, `a`, `com` | 3 |

Worked example, `https://secure.example.com/login.php?user=bob&id=42`: length = 8 + 18 + 10 + 1 + 14 = **51**; letters = 38; digits = 2; special characters = 11 (`:` 1, `/` 3, `.` 3, `?` 1, `=` 2, `&` 1); tokens = 10. The script reproduces all of these.

Additional automated tests cover robustness (empty, `None`, broken IPv6, spaces, control characters, a 5,000-character string) and confirm that the socket/DNS kill-switch blocks DNS lookups. All passed.

## 5. Numeric feature schema

Saved as `feature_schema.json` and `feature_schema.csv`. For each of the 69 features it records the column order, group, data type (**binary**, **integer** or **float**), observed minimum, maximum and mean, and a description. The script also checks that the saved feature file has exactly the schema's columns in the same order.

| Check | Result |
|---|---|
| Features in schema / in saved file | 69 / 69 |
| Missing values | 0 |
| Constant (zero-variance) features | `ext_is_executable`, `url_parse_valid` |
| Schema matches saved file | yes |
| Run time on 179,741 records | 31.2 seconds |

The feature file (`lexical_features.csv.gz`) holds `record_id`, `match_id`, `label`, `split` and the 69 numeric features, and is linked back to the manifest by those IDs.

## 6. Findings

Single-feature separation (|AUC − 0.5| × 2) was computed on the **train split only**, so validation and test stay untouched. Strongest features: `is_https` (0.7478), `n_slashes` (0.3631), `path_length` (0.3630), `n_special` and `n_delimiters` (0.2903), `lower_ratio` (0.2723), `letter_ratio` (0.2723), `path_depth` (0.2512), `path_entropy` (0.2512). Directions and means for all features are in `feature_summary.csv`.

1. **`is_https` is by far the strongest single feature.** In this UCI-only subset, its train mean is 1.0 for legitimate URLs and 0.2522 for phishing URLs (`higher_in=legitimate`). This likely reflects how the source data was collected rather than a general safety rule. A model that leans on it may generalize poorly, so it should be tested with and without this feature in the model-comparison weeks.
2. **Path-related features separate the classes next** (slashes, path length, depth, entropy, tokens), meaning URLs in the two classes differ in how much path they carry.
3. **Redundancy:** 14 feature pairs have |r| > 0.95 (including `n_special` / `n_delimiters`, `letter_ratio` / `lower_ratio`, `special_ratio` / `delimiter_ratio`, and `host_n_dots` / `host_label_count`, all at 1.0). Nothing was removed this week; these are candidates for pruning before linear models or for interpreting importance scores.
4. **Constant features:** `url_parse_valid` is constant because Week 01 rejects malformed URLs before producing the public manifest; `ext_is_executable` has no positive examples in this dataset. Keep these visible in the schema, but exclude or reassess them before modeling.

## 7. Limitations

- Features come from the URL string only. They do not use page text, WHOIS or any live lookup, which is intentional.
- Single-feature separation is a screening aid for feature selection, not a model result, and no classifier was trained this week.
- The keyword and brand lists are short, hand-picked heuristics and will miss other brands and languages.
- The dataset-collection bias noted for `is_https` may affect other features too.

## 8. Next steps

- Domain-related attributes (registered domain, TLD statistics) and structured-model baselines with grouped splits.
- Remove or keep the correlated pairs deliberately, and test the model with and without `is_https`.
- Report precision, recall and false-alarm rate, not accuracy alone, given the 26.52% phishing share after deduplication.

## 9. Deliverables

| File | Description |
|---|---|
| `week03_lexical_features.py` | Offline feature extraction, tests, validation and schema |
| `output_week03/lexical_features.csv.gz` | 179,741 rows with 69 numeric features |
| `output_week03/feature_schema.json`, `feature_schema.csv` | Numeric feature schema |
| `output_week03/hand_calculated_validation.csv` | Hand-calculated examples vs script output |
| `output_week03/feature_dictionary.csv`, `feature_summary.csv` | Descriptions and class statistics |
| `output_week03/stats_week03.json`, `summary_week03.md` | Run statistics |
| `output_week03/feature_separation.png`, `url_length_by_class.png` | Charts |

*Predictions made later by this system are screening indicators, not definitive safety guarantees.*
