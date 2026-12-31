# Week 03 - Lexical URL Features

Features were computed from URL strings with offline suffix data; standard socket/DNS calls are blocked.

- Records: **179,741**; features: **69** in groups {'length': 8, 'count': 18, 'ratio': 7, 'host': 10, 'token': 8, 'entropy': 3, 'flag': 12, 'keyword': 3}
- FEATURE TESTS: PASSED all
- Hand-calculated validation: **130/130 passed** checks on 6 URLs (`hand_calculated_validation.csv`)
- Numeric schema saved (`feature_schema.json`, `feature_schema.csv`); matches saved feature file: **True**
- Missing values: **0**; constant (zero-variance) features: ['ext_is_executable', 'url_parse_valid']
- Records the Week 02 parser flagged invalid: 0 (features still computed from the raw string)
- Highly correlated feature pairs (|r| > 0.95, train sample): 14

## Most separating single features (train split only)

| Feature | Group | Mean legit | Mean phish | AUC | Higher in |
|---|---|---|---|---|---|
| is_https | flag | 1.0 | 0.2522 | 0.1261 | legitimate |
| n_slashes | count | 2.0 | 2.784 | 0.6815 | phishing |
| path_length | length | 0.0 | 6.4465 | 0.6815 | phishing |
| n_special | count | 5.2241 | 6.9034 | 0.6451 | phishing |
| n_delimiters | count | 5.2241 | 6.8979 | 0.6451 | phishing |
| lower_ratio | ratio | 0.8007 | 0.7648 | 0.3638 | legitimate |
| letter_ratio | ratio | 0.8007 | 0.7648 | 0.3638 | legitimate |
| path_depth | token | 0.0 | 0.5637 | 0.6256 | phishing |
| path_entropy | entropy | 0.0 | 0.8265 | 0.6256 | phishing |
| path_token_count | token | 0.0 | 0.9052 | 0.6255 | phishing |
| n_digits | count | 0.0503 | 2.6231 | 0.6138 | phishing |
| max_consecutive_digits | token | 0.0495 | 0.9525 | 0.6134 | phishing |

Single-feature AUC is a screening aid for feature selection, not a model result; it was computed on the train split only so the test split stays untouched.
