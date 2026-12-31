# Week 03 - Lexical URL Features

All features were computed from URL strings offline; the network was disabled in code.

- Records: **187,394**; features: **69** in groups {'length': 8, 'count': 18, 'ratio': 7, 'host': 10, 'token': 8, 'entropy': 3, 'flag': 12, 'keyword': 3}
- FEATURE TESTS: PASSED all
- Hand-calculated validation: **130/130 passed** checks on 6 URLs (`hand_calculated_validation.csv`)
- Numeric schema saved (`feature_schema.json`, `feature_schema.csv`); matches saved feature file: **True**
- Missing values: **0**; constant (zero-variance) features: none
- Records the Week 02 parser flagged invalid: 3 (features still computed from the raw string)
- Highly correlated feature pairs (|r| > 0.95, train sample): 8

## Most separating single features (train split only)

| Feature | Group | Mean legit | Mean phish | AUC | Higher in |
|---|---|---|---|---|---|
| is_https | flag | 0.9814 | 0.2519 | 0.1352 | legitimate |
| n_slashes | count | 2.059 | 2.944 | 0.687 | phishing |
| path_length | length | 0.6516 | 7.9334 | 0.6862 | phishing |
| n_special | count | 5.3366 | 7.231 | 0.6537 | phishing |
| n_delimiters | count | 5.3364 | 7.2224 | 0.6537 | phishing |
| lower_ratio | ratio | 0.7997 | 0.7611 | 0.3616 | legitimate |
| path_depth | token | 0.0429 | 0.7024 | 0.6375 | phishing |
| path_entropy | entropy | 0.0706 | 0.9756 | 0.6367 | phishing |
| path_token_count | token | 0.0958 | 1.102 | 0.6366 | phishing |
| letter_ratio | ratio | 0.8 | 0.7631 | 0.3648 | legitimate |
| n_digits | count | 0.0903 | 3.1537 | 0.6202 | phishing |
| digit_ratio | ratio | 0.0026 | 0.037 | 0.6197 | phishing |

Single-feature AUC is a screening aid for feature selection, not a model result; it was computed on the train split only so the test split stays untouched.
