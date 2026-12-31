"""
Week 03 - Phishing Detection Project
Extract lexical URL features (lengths, token counts, character patterns,
entropy, simple keyword/flag features) from the Week 02 manifest.

OFFLINE ONLY: features are computed from the URL *string*. No URL is visited,
resolved or fetched; socket/DNS functions are disabled at start.

Input  : output_week02/manifest_week02.csv.gz   (or pass a path as argument)
         needs columns: url, label, split   (optional: record_id, match_id,
         parsed_host, url_parse_valid)
Output : output_week03/
    lexical_features.csv.gz     one row per record: ids, label, split + features
    lexical_features_sample.csv first 5,000 rows for quick viewing
    feature_dictionary.csv      feature name, group, description
    feature_schema.json/.csv    numeric feature schema (order, dtype, observed min/max/mean)
    hand_calculated_validation.csv  hand-calculated examples vs script output
    feature_summary.csv         per-feature class means + separation (train split only)
    feature_tests.txt           unit-test result
    stats_week03.json, summary_week03.md
    feature_separation.png, url_length_by_class.png

Run:
    python week03_lexical_features.py
"""

import ipaddress
import json
import math
import os
import re
import socket
import sys
import time
from collections import Counter
from functools import lru_cache
from urllib.parse import parse_qsl, unquote, urlsplit

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import tldextract

DEFAULT_IN = "output_week02/manifest_week02.csv.gz"
OUT_DIR = "output_week03"

_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)  # offline

SENSITIVE = ("login", "signin", "sign-in", "logon", "verify", "verification",
             "secure", "security", "account", "update", "confirm", "password",
             "passwd", "bank", "wallet", "support", "billing", "invoice",
             "payment", "suspend", "unlock", "alert", "webscr", "validate",
             "authenticate", "recover", "limited")
BRANDS = ("paypal", "ebay", "amazon", "apple", "microsoft", "netflix", "google",
          "facebook", "instagram", "whatsapp", "linkedin", "dropbox", "office365",
          "outlook", "adobe", "dhl", "fedex", "chase", "wellsfargo", "citibank",
          "hdfc", "icici", "paytm")
SCRIPT_EXT = {"php", "asp", "aspx", "jsp", "cgi", "cfm", "pl"}
EXEC_EXT = {"exe", "zip", "rar", "apk", "scr", "msi", "bat", "jar", "dmg", "iso"}
OBF_IP = re.compile(r"^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}$", re.I)
DELIMS = set("./-_?=&#:;,+@%~")
VOWELS = set("aeiouAEIOU")

# name -> (group, description)
FEATURES = {
    # lengths
    "url_length": ("length", "Total characters in the URL string"),
    "host_length": ("length", "Characters in the hostname"),
    "path_length": ("length", "Characters in the path"),
    "query_length": ("length", "Characters in the query string"),
    "fragment_length": ("length", "Characters in the #fragment"),
    "domain_length": ("length", "Length of the registered domain name (without suffix)"),
    "tld_length": ("length", "Length of the public suffix (e.g. 'co.uk' = 5)"),
    "subdomain_length": ("length", "Length of the subdomain part"),
    # character counts
    "n_dots": ("count", "Number of '.' in the URL"),
    "n_hyphens": ("count", "Number of '-' in the URL"),
    "n_underscores": ("count", "Number of '_' in the URL"),
    "n_slashes": ("count", "Number of '/' in the URL"),
    "n_digits": ("count", "Number of digit characters"),
    "n_letters": ("count", "Number of letters"),
    "n_upper": ("count", "Number of uppercase letters"),
    "n_special": ("count", "Number of non-alphanumeric characters"),
    "n_at": ("count", "Number of '@'"),
    "n_question": ("count", "Number of '?'"),
    "n_equal": ("count", "Number of '='"),
    "n_ampersand": ("count", "Number of '&'"),
    "n_percent": ("count", "Number of '%'"),
    "n_hash": ("count", "Number of '#'"),
    "n_tilde": ("count", "Number of '~'"),
    "n_colon": ("count", "Number of ':'"),
    "double_slash_in_path": ("count", "Occurrences of '//' inside the path"),
    # ratios
    "digit_ratio": ("ratio", "Digits / URL length"),
    "letter_ratio": ("ratio", "Letters / URL length"),
    "special_ratio": ("ratio", "Non-alphanumeric characters / URL length"),
    "upper_ratio": ("ratio", "Uppercase letters / URL length"),
    "lower_ratio": ("ratio", "Lowercase letters / URL length"),
    "vowel_ratio": ("ratio", "Vowels (a,e,i,o,u) / letters"),
    "n_delimiters": ("count", "Delimiter characters . / - _ ? = & # : ; , + @ % ~ in the URL"),
    "delimiter_ratio": ("ratio", "Delimiter characters / URL length"),
    # host structure
    "host_n_dots": ("host", "Number of '.' in the hostname"),
    "host_n_hyphens": ("host", "Number of '-' in the hostname"),
    "host_n_digits": ("host", "Number of digits in the hostname"),
    "host_digit_ratio": ("host", "Digits / hostname length"),
    "host_label_count": ("host", "Number of dot-separated labels in the hostname"),
    "subdomain_count": ("host", "Number of labels in the subdomain part"),
    "host_longest_label": ("host", "Length of the longest hostname label"),
    "domain_n_hyphens": ("host", "Hyphens inside the registered domain name"),
    "domain_n_digits": ("host", "Digits inside the registered domain name"),
    "host_digit_letter_transitions": ("host", "Digit<->letter switches inside the hostname"),
    # tokens
    "url_token_count": ("token", "Alphanumeric tokens in the whole URL"),
    "url_longest_token": ("token", "Length of the longest token"),
    "url_avg_token_len": ("token", "Average token length"),
    "host_token_count": ("token", "Alphanumeric tokens in the hostname"),
    "path_token_count": ("token", "Alphanumeric tokens in the path"),
    "path_depth": ("token", "Number of non-empty path segments"),
    "query_param_count": ("token", "Number of query parameters"),
    "max_consecutive_digits": ("token", "Longest run of digits"),
    # entropy
    "url_entropy": ("entropy", "Shannon entropy (bits/char) of the URL"),
    "host_entropy": ("entropy", "Shannon entropy of the hostname"),
    "path_entropy": ("entropy", "Shannon entropy of the path"),
    # flags
    "is_https": ("flag", "1 if scheme is https"),
    "has_ip_host": ("flag", "1 if the host is an IP address (incl. numeric/hex forms)"),
    "has_userinfo": ("flag", "1 if 'user@' appears before the host"),
    "has_port": ("flag", "1 if an explicit port is given"),
    "non_default_port": ("flag", "1 if the port is not 80/443"),
    "has_punycode": ("flag", "1 if the host contains 'xn--'"),
    "has_percent_encoding": ("flag", "1 if %XX encoding appears"),
    "has_long_hex_token": ("flag", "1 if the path/query holds a hex run of 16+ chars"),
    "has_file_ext": ("flag", "1 if the last path segment has a file extension"),
    "ext_is_script": ("flag", "1 if extension is php/asp/aspx/jsp/cgi/cfm/pl"),
    "ext_is_executable": ("flag", "1 if extension is exe/zip/apk/scr/..."),
    "url_parse_valid": ("flag", "1 if the Week 02 parser accepted the URL"),
    # keywords (simple lexical heuristics, not proof of phishing)
    "sensitive_keyword_count": ("keyword", "Occurrences of words like login/verify/secure/account"),
    "brand_keyword_count": ("keyword", "Occurrences of popular brand names in the URL"),
    "brand_in_subdomain_or_path": ("keyword", "1 if a brand name appears outside the registered domain"),
}


# --------------------------------------------------------------------------
# Network kill-switch
# --------------------------------------------------------------------------
class NetworkBlocked(RuntimeError):
    pass


def block_network():
    def _deny(*args, **kwargs):
        del args, kwargs
        raise NetworkBlocked("network access attempted and blocked")
    socket.socket = _deny
    socket.create_connection = _deny
    socket.getaddrinfo = _deny
    socket.gethostbyname = _deny


# --------------------------------------------------------------------------
# Feature extraction
# --------------------------------------------------------------------------
def entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


@lru_cache(maxsize=500000)
def _tld(host: str):
    e = _extract(host)
    return e.subdomain, e.domain, e.suffix


def _is_ip(host: str) -> bool:
    h = host.strip("[]")
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return bool(OBF_IP.match(h)) and h != ""


def split_url(s: str):
    """Return scheme, host, port, path, query, fragment, has_userinfo (never raises)."""
    m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.\-]*)://", s)
    scheme = m.group(1).lower() if m else ""
    body = s if m else "http://" + s.lstrip("/")
    try:
        p = urlsplit(body)
        host = (p.hostname or "").rstrip(".")
        try:
            port = p.port
        except ValueError:
            port = None
        return scheme, host, port, p.path, p.query, p.fragment, "@" in p.netloc
    except ValueError:
        return scheme, "", None, "", "", "", False


def extract_features(raw, host_hint=None, parse_valid=True) -> dict:
    s = "" if raw is None or (isinstance(raw, float) and raw != raw) else str(raw).strip()
    scheme, host, port, path, query, fragment, userinfo = split_url(s)
    if isinstance(host_hint, str) and host_hint:
        host = host_hint.lower()
    path_dec = unquote(path)
    low = s.lower()
    n = len(s)

    ip = _is_ip(host) if host else False
    if host and not ip:
        sub, dom, suf = _tld(host)
    else:
        sub, dom, suf = "", host, ""

    toks = [t for t in re.split(r"[^A-Za-z0-9]+", s) if t]
    host_toks = [t for t in re.split(r"[^A-Za-z0-9]+", host) if t]
    path_toks = [t for t in re.split(r"[^A-Za-z0-9]+", path_dec) if t]
    segs = [x for x in path_dec.split("/") if x]
    labels = host.split(".") if host else []
    digit_runs = re.findall(r"\d+", s)

    n_digits = sum(c.isdigit() for c in s)
    n_letters = sum(c.isalpha() for c in s)
    n_upper = sum(c.isupper() for c in s)
    n_lower = sum(c.islower() for c in s)
    n_vowels = sum(c in VOWELS for c in s)
    n_delims = sum(c in DELIMS for c in s)
    n_special = sum(not c.isalnum() for c in s)
    h_digits = sum(c.isdigit() for c in host)
    hl = len(host)

    last = segs[-1] if segs else ""
    ext = last.rsplit(".", 1)[-1].lower() if "." in last else ""
    has_ext = 1 <= len(ext) <= 5 and ext.isalnum()

    outside = (sub + "/" + path_dec + "?" + query).lower()
    brands_out = [b for b in BRANDS if b in outside]

    f = {
        "url_length": n,
        "host_length": hl,
        "path_length": len(path),
        "query_length": len(query),
        "fragment_length": len(fragment),
        "domain_length": len(dom) if not ip else 0,
        "tld_length": len(suf),
        "subdomain_length": len(sub),
        "n_dots": s.count("."),
        "n_hyphens": s.count("-"),
        "n_underscores": s.count("_"),
        "n_slashes": s.count("/"),
        "n_digits": n_digits,
        "n_letters": n_letters,
        "n_upper": n_upper,
        "n_special": n_special,
        "n_at": s.count("@"),
        "n_question": s.count("?"),
        "n_equal": s.count("="),
        "n_ampersand": s.count("&"),
        "n_percent": s.count("%"),
        "n_hash": s.count("#"),
        "n_tilde": s.count("~"),
        "n_colon": s.count(":"),
        "double_slash_in_path": path.count("//"),
        "digit_ratio": n_digits / n if n else 0.0,
        "letter_ratio": n_letters / n if n else 0.0,
        "special_ratio": n_special / n if n else 0.0,
        "upper_ratio": n_upper / n if n else 0.0,
        "lower_ratio": n_lower / n if n else 0.0,
        "vowel_ratio": n_vowels / n_letters if n_letters else 0.0,
        "n_delimiters": n_delims,
        "delimiter_ratio": n_delims / n if n else 0.0,
        "host_n_dots": host.count("."),
        "host_n_hyphens": host.count("-"),
        "host_n_digits": h_digits,
        "host_digit_ratio": h_digits / hl if hl else 0.0,
        "host_label_count": len(labels),
        "subdomain_count": len([x for x in sub.split(".") if x]),
        "host_longest_label": max((len(x) for x in labels), default=0),
        "domain_n_hyphens": dom.count("-") if not ip else 0,
        "domain_n_digits": sum(c.isdigit() for c in dom) if not ip else 0,
        "host_digit_letter_transitions": sum(
            (a.isdigit() and b.isalpha()) or (a.isalpha() and b.isdigit())
            for a, b in zip(host, host[1:])),
        "url_token_count": len(toks),
        "url_longest_token": max((len(t) for t in toks), default=0),
        "url_avg_token_len": sum(len(t) for t in toks) / len(toks) if toks else 0.0,
        "host_token_count": len(host_toks),
        "path_token_count": len(path_toks),
        "path_depth": len(segs),
        "query_param_count": len(parse_qsl(query, keep_blank_values=True)),
        "max_consecutive_digits": max((len(x) for x in digit_runs), default=0),
        "url_entropy": entropy(s),
        "host_entropy": entropy(host),
        "path_entropy": entropy(path_dec),
        "is_https": int(scheme == "https"),
        "has_ip_host": int(ip),
        "has_userinfo": int(userinfo),
        "has_port": int(port is not None),
        "non_default_port": int(port is not None and port not in (80, 443)),
        "has_punycode": int("xn--" in host),
        "has_percent_encoding": int(bool(re.search(r"%[0-9a-fA-F]{2}", s))),
        "has_long_hex_token": int(bool(re.search(r"[0-9a-fA-F]{16,}", path_dec + "?" + query))),
        "has_file_ext": int(has_ext),
        "ext_is_script": int(has_ext and ext in SCRIPT_EXT),
        "ext_is_executable": int(has_ext and ext in EXEC_EXT),
        "url_parse_valid": int(bool(parse_valid)),
        "sensitive_keyword_count": sum(low.count(k) for k in SENSITIVE),
        "brand_keyword_count": sum(low.count(b) for b in BRANDS),
        "brand_in_subdomain_or_path": int(any(b not in dom.lower() for b in brands_out)),
    }
    return f


# --------------------------------------------------------------------------
# Unit tests (known URLs with hand-checked values + robustness)
# --------------------------------------------------------------------------
def run_feature_tests() -> str:
    fails = []

    def chk(name, cond):
        if not cond:
            fails.append(name)

    f = extract_features("http://a.com")
    chk("simple.url_length", f["url_length"] == 12)
    chk("simple.n_dots", f["n_dots"] == 1)
    chk("simple.n_slashes", f["n_slashes"] == 2)
    chk("simple.host_length", f["host_length"] == 5)
    chk("simple.is_https", f["is_https"] == 0)
    chk("simple.path_depth", f["path_depth"] == 0)
    chk("simple.query_param_count", f["query_param_count"] == 0)

    f = extract_features("https://sub.example.co.uk/login/verify.php?id=1&t=2")
    chk("rich.is_https", f["is_https"] == 1)
    chk("rich.subdomain_count", f["subdomain_count"] == 1)
    chk("rich.host_label_count", f["host_label_count"] == 4)
    chk("rich.domain_length", f["domain_length"] == 7)
    chk("rich.tld_length", f["tld_length"] == 5)
    chk("rich.path_depth", f["path_depth"] == 2)
    chk("rich.query_param_count", f["query_param_count"] == 2)
    chk("rich.sensitive_keywords", f["sensitive_keyword_count"] == 2)
    chk("rich.ext_is_script", f["ext_is_script"] == 1)

    chk("ip.has_ip_host", extract_features("http://192.168.0.1/x")["has_ip_host"] == 1)
    chk("ip.hex_obfuscated", extract_features("http://0x7f.0.0.1/")["has_ip_host"] == 1)
    chk("ip.domain_not_ip", extract_features("http://example.com/")["has_ip_host"] == 0)

    f = extract_features("http://paypal.com@evil.com/")
    chk("userinfo.flag", f["has_userinfo"] == 1)
    chk("userinfo.n_at", f["n_at"] == 1)

    chk("punycode", extract_features("http://xn--80ak6aa92e.com")["has_punycode"] == 1)

    f = extract_features("http://example.com:8080/")
    chk("port.has_port", f["has_port"] == 1 and f["non_default_port"] == 1)
    f = extract_features("http://example.com:80/")
    chk("port.default", f["has_port"] == 1 and f["non_default_port"] == 0)

    f = extract_features("http://secure-paypal.example.com/signin")
    chk("brand.outside_domain", f["brand_in_subdomain_or_path"] == 1)
    chk("brand.count", f["brand_keyword_count"] == 1)
    chk("brand.sensitive", f["sensitive_keyword_count"] == 2)
    f = extract_features("http://paypal.com/login")
    chk("brand.inside_domain", f["brand_in_subdomain_or_path"] == 0)

    chk("entropy.ab", abs(entropy("ab") - 1.0) < 1e-9)
    chk("entropy.empty", entropy("") == 0.0)
    chk("entropy.same", entropy("aaaa") == 0.0)

    names = set(FEATURES)
    for bad in ["", None, float("nan"), "http://", "[", "http://[::1", "http://exa mple.com",
                "a" * 5000, "http://a..b.com", "javascript:alert(1)", "\x00\x01"]:
        try:
            out = extract_features(bad)
            chk(f"robust.keys[{str(bad)[:12]!r}]", set(out) == names)
        except Exception as exc:  # extractor must never crash
            fails.append(f"robust.crash[{str(bad)[:12]!r}]: {exc!r}")

    try:
        socket.getaddrinfo("example.com", 80)
        fails.append("network.not_blocked")
    except NetworkBlocked:
        pass

    n_checks = "all"
    msg = ("FEATURE TESTS: PASSED " + n_checks) if not fails else "FEATURE TESTS: FAILED " + ", ".join(fails)
    return msg


# --------------------------------------------------------------------------
# Analysis helpers
# --------------------------------------------------------------------------
# --------------------------------------------------------------------------
# Hand-calculated examples: expected values were counted BY HAND character by
# character (working shown) and are compared with the script's output.
# --------------------------------------------------------------------------
HAND_EXAMPLES = [
    ("http://a.com",
     "length 4(http)+3(://)+1(a)+1(.)+3(com)=12; letters 4+1+3=8; specials : / / . =4; "
     "tokens http,a,com=3; vowels a,o=2 of 8 letters",
     {"url_length": 12, "host_length": 5, "n_dots": 1, "n_hyphens": 0, "n_slashes": 2,
      "n_digits": 0, "n_letters": 8, "n_special": 4, "n_delimiters": 4, "digit_ratio": 0.0,
      "delimiter_ratio": 0.3333, "lower_ratio": 0.6667, "vowel_ratio": 0.25,
      "url_token_count": 3, "url_longest_token": 4, "path_depth": 0,
      "query_param_count": 0, "subdomain_count": 0, "is_https": 0, "has_ip_host": 0}),
    ("https://secure.example.com/login.php?user=bob&id=42",
     "length 8(https://)+18(secure.example.com)+10(/login.php)+1(?)+14(user=bob&id=42)=51; "
     "letters https5+secure6+example7+com3+login5+php3+user4+bob3+id2=38; digits 42=2; "
     "specials : 1, / 3, . 3, ? 1, = 2, & 1 = 11; tokens https,secure,example,com,login,php,user,bob,id,42=10; "
     "vowels secure3+example3+com1+login2+user2+bob1+id1=13",
     {"url_length": 51, "host_length": 18, "path_length": 10, "query_length": 14,
      "n_dots": 3, "n_hyphens": 0, "n_slashes": 3, "n_digits": 2, "n_letters": 38,
      "n_special": 11, "n_delimiters": 11, "n_question": 1, "n_equal": 2, "n_ampersand": 1,
      "digit_ratio": 0.0392, "lower_ratio": 0.7451, "vowel_ratio": 0.3421,
      "path_depth": 1, "query_param_count": 2, "url_token_count": 10,
      "url_longest_token": 7, "max_consecutive_digits": 2, "subdomain_count": 1,
      "domain_length": 7, "tld_length": 3, "is_https": 1, "has_ip_host": 0,
      "sensitive_keyword_count": 2, "ext_is_script": 1}),
    ("http://192.168.1.1/admin/login",
     "length 7(http://)+11(192.168.1.1)+6(/admin)+6(/login)=30; digits 3+3+1+1=8; "
     "letters http4+admin5+login5=14; specials : 1, / 4, . 3 = 8; tokens http,192,168,1,1,admin,login=7",
     {"url_length": 30, "host_length": 11, "n_dots": 3, "n_slashes": 4, "n_digits": 8,
      "n_letters": 14, "n_special": 8, "n_delimiters": 8, "digit_ratio": 0.2667,
      "host_digit_ratio": 0.7273, "has_ip_host": 1, "subdomain_count": 0, "domain_length": 0,
      "path_depth": 2, "url_token_count": 7, "url_longest_token": 5,
      "max_consecutive_digits": 3, "sensitive_keyword_count": 1, "is_https": 0}),
    ("http://my-bank_login.com/a/b/c?x=1#top",
     "length 7+17(my-bank_login.com)+6(/a/b/c)+4(?x=1)+4(#top)=38; letters http4+my2+bank4+login5+com3+a,b,c 3+x1+top3=25; "
     "digits 1; specials : 1, / 5, . 1, - 1, _ 1, ? 1, = 1, # 1 = 12; tokens http,my,bank,login,com,a,b,c,x,1,top=11",
     {"url_length": 38, "host_length": 17, "path_length": 6, "query_length": 3,
      "fragment_length": 3, "n_dots": 1, "n_hyphens": 1, "n_underscores": 1, "n_slashes": 5,
      "n_digits": 1, "n_letters": 25, "n_special": 12, "n_delimiters": 12, "n_question": 1,
      "n_equal": 1, "n_hash": 1, "digit_ratio": 0.0263, "host_n_hyphens": 1,
      "path_depth": 3, "query_param_count": 1, "url_token_count": 11, "url_longest_token": 5,
      "sensitive_keyword_count": 2}),
    ("HTTP://Example.COM/A%20B?Q=1",
     "length 7(HTTP://)+11(Example.COM)+6(/A%20B)+4(?Q=1)=28; uppercase H,T,T,P,E,C,O,M,A,B,Q=11; "
     "letters 4+7+3+1+1+1=17 (lowercase 6); digits 2+1=3; specials : 1, / 3, . 1, % 1, ? 1, = 1 = 8; "
     "tokens HTTP,Example,COM,A,20B,Q,1=7",
     {"url_length": 28, "host_length": 11, "path_length": 6, "n_upper": 11, "n_letters": 17,
      "n_digits": 3, "n_special": 8, "n_delimiters": 8, "n_percent": 1,
      "has_percent_encoding": 1, "is_https": 0, "upper_ratio": 0.3929, "lower_ratio": 0.2143,
      "url_token_count": 7, "url_longest_token": 7, "max_consecutive_digits": 2,
      "query_param_count": 1}),
    ("https://user@host.example.org:8443/p?a=1&b=2&c=3",
     "length 8(https://)+26(user@host.example.org:8443)+2(/p)+12(?a=1&b=2&c=3)=48; digits 8443=4 + 1,2,3 = 7; "
     "letters https5+user4+host4+example7+org3+p1+a,b,c 3=27; specials : 2, / 3, @ 1, . 2, ? 1, = 3, & 2 = 14; "
     "tokens https,user,host,example,org,8443,p,a,1,b,2,c,3=13",
     {"url_length": 48, "host_length": 16, "n_dots": 2, "n_slashes": 3, "n_digits": 7,
      "n_letters": 27, "n_special": 14, "n_delimiters": 14, "n_colon": 2, "n_at": 1,
      "n_equal": 3, "n_ampersand": 2, "has_userinfo": 1, "has_port": 1, "non_default_port": 1,
      "is_https": 1, "query_param_count": 3, "subdomain_count": 1, "url_token_count": 13,
      "url_longest_token": 7, "max_consecutive_digits": 4, "path_depth": 1}),
]


def validate_hand_examples() -> pd.DataFrame:
    """Compare script output with the hand-calculated expectations."""
    rows = []
    for url, working, expected in HAND_EXAMPLES:
        got = extract_features(url)
        for feat, exp in expected.items():
            act = got[feat]
            rows.append({"url": url, "feature": feat, "expected": exp,
                         "actual": round(float(act), 4),
                         "passed": abs(float(act) - float(exp)) <= 1e-4,
                         "hand_working": working})
    return pd.DataFrame(rows)


# --------------------------------------------------------------------------
# Numeric feature schema
# --------------------------------------------------------------------------
FLOAT_EXTRA = {"host_digit_ratio", "url_avg_token_len"}
BINARY_EXTRA = {"brand_in_subdomain_or_path"}


def declared_dtype(name: str) -> str:
    group = FEATURES[name][0]
    if group == "flag" or name in BINARY_EXTRA:
        return "binary"
    if group in ("ratio", "entropy") or name in FLOAT_EXTRA:
        return "float"
    return "integer"


def build_schema(feats: pd.DataFrame):
    cols, problems = [], []
    for i, name in enumerate(FEATURES, start=1):
        dt, s = declared_dtype(name), feats[name]
        if not pd.api.types.is_numeric_dtype(s):
            problems.append(f"{name}: not numeric")
            continue
        if s.isna().any():
            problems.append(f"{name}: has missing values")
        if dt == "binary" and not set(s.unique()) <= {0, 1}:
            problems.append(f"{name}: declared binary but has other values")
        if dt == "integer" and not ((s % 1) == 0).all():
            problems.append(f"{name}: declared integer but has fractions")
        cols.append({"order": i, "feature": name, "group": FEATURES[name][0], "dtype": dt,
                     "min": float(s.min()), "max": float(s.max()),
                     "mean": round(float(s.mean()), 4), "description": FEATURES[name][1]})
    return cols, problems


def univariate_auc(X: pd.DataFrame, y: pd.Series) -> pd.Series:
    """AUC of each feature as a single score (rank-based, handles ties)."""
    ranks = X.rank(method="average")
    pos = y.values == 1
    n1, n0 = int(pos.sum()), int((y.values == 0).sum())
    return (ranks[pos].sum() - n1 * (n1 + 1) / 2) / (n1 * n0)


def main(path=DEFAULT_IN):
    t0 = time.time()
    block_network()
    os.makedirs(OUT_DIR, exist_ok=True)

    test_msg = run_feature_tests()
    print(test_msg)
    with open(os.path.join(OUT_DIR, "feature_tests.txt"), "w") as fh:
        fh.write(test_msg + "\n")
    if "FAILED" in test_msg:
        sys.exit(1)
    hv = validate_hand_examples()
    hv.to_csv(os.path.join(OUT_DIR, "hand_calculated_validation.csv"), index=False)
    hv_fail = hv[hv["passed"].eq(False)]
    print(f"Hand-calculated validation: {len(hv) - len(hv_fail)}/{len(hv)} checks passed")
    if len(hv_fail):
        print(hv_fail.drop(columns="hand_working").to_string(index=False))
        sys.exit(1)

    if not os.path.exists(path):
        raise SystemExit(f"{path} not found. Run the Week 02 script first.")
    head = pd.read_csv(path, nrows=0).columns
    for need in ("url", "label", "split"):
        if need not in head:
            raise SystemExit(f"Required column '{need}' missing. Columns: {list(head)}")
    want = [c for c in ("record_id", "match_id", "url", "label", "split",
                        "parsed_host", "url_parse_valid") if c in head]
    df = pd.read_csv(path, usecols=want, low_memory=False)
    print(f"Loaded {len(df):,} records from {path}")

    hosts = df["parsed_host"] if "parsed_host" in df else [None] * len(df)
    valid = df["url_parse_valid"] if "url_parse_valid" in df else [True] * len(df)
    feats = pd.DataFrame([extract_features(u, h, v) for u, h, v in zip(df["url"], hosts, valid)])
    feats = feats[list(FEATURES)]
    float_cols = feats.select_dtypes("float").columns
    feats[float_cols] = feats[float_cols].round(4)

    id_cols = [c for c in ("record_id", "match_id") if c in df]
    out = pd.concat([df[id_cols + ["label", "split"]], feats], axis=1)
    out.to_csv(os.path.join(OUT_DIR, "lexical_features.csv.gz"), index=False)
    out.head(5000).to_csv(os.path.join(OUT_DIR, "lexical_features_sample.csv"), index=False)

    # ---- numeric feature schema + self-check against the saved file ----------
    schema_cols, schema_problems = build_schema(feats)
    expected_header = id_cols + ["label", "split"] + list(FEATURES)
    saved_header = list(pd.read_csv(os.path.join(OUT_DIR, "lexical_features.csv.gz"), nrows=0).columns)
    schema_ok = (saved_header == expected_header) and not schema_problems
    schema = {"schema_version": "week03-v1", "source_file": path, "id_columns": id_cols,
              "label_column": "label", "label_meaning": "1 = phishing, 0 = legitimate",
              "split_column": "split", "feature_count": len(schema_cols),
              "missing_value_policy": "No missing values in the extracted output. URL-derived metrics "
                                      "have defined numeric values for empty or malformed inputs; "
                                      "url_parse_valid reflects the supplied parser flag (default 1).",
              "features": schema_cols}
    with open(os.path.join(OUT_DIR, "feature_schema.json"), "w") as fh:
        json.dump(schema, fh, indent=2)
    pd.DataFrame(schema_cols).to_csv(os.path.join(OUT_DIR, "feature_schema.csv"), index=False)
    if not schema_ok:
        print("SCHEMA PROBLEMS:", schema_problems or "column order differs from saved file")
    pd.DataFrame([(k, g, d) for k, (g, d) in FEATURES.items()],
                 columns=["feature", "group", "description"]).to_csv(
        os.path.join(OUT_DIR, "feature_dictionary.csv"), index=False)

    # ---- quality + separation (TRAIN split only, so test stays untouched) ----
    nan_cells = int(feats.isna().sum().sum())
    constant = [c for c in feats.columns if feats[c].nunique() <= 1]
    tr = out[out["split"] == "train"]
    X, y = tr[list(FEATURES)], tr["label"]
    auc = univariate_auc(X, y)
    summ = pd.DataFrame({
        "group": [FEATURES[c][0] for c in X.columns],
        "mean_legit": X[y == 0].mean().round(4).values,
        "mean_phish": X[y == 1].mean().round(4).values,
        "auc_train": auc.round(4).values,
        "separation": (auc - 0.5).abs().mul(2).round(4).values,
        "higher_in": ["phishing" if a > 0.5 else "legitimate" for a in auc],
    }, index=X.columns).sort_values("separation", ascending=False)
    summ.to_csv(os.path.join(OUT_DIR, "feature_summary.csv"), index_label="feature")

    sample = X.sample(min(50000, len(X)), random_state=0)
    corr = sample.loc[:, sample.nunique() > 1].corr().abs()
    pairs = [(a, b, round(float(corr.loc[a, b]), 3))
             for i, a in enumerate(corr.columns) for b in corr.columns[i + 1:]
             if corr.loc[a, b] > 0.95]
    pairs.sort(key=lambda t: -t[2])

    stats = {
        "records": int(len(out)),
        "feature_count": len(FEATURES),
        "hand_calculated_checks": f"{len(hv) - len(hv_fail)}/{len(hv)} passed",
        "hand_calculated_urls": len(HAND_EXAMPLES),
        "schema_problems": schema_problems,
        "schema_matches_saved_file": bool(schema_ok),
        "feature_groups": dict(Counter(g for g, _ in FEATURES.values())),
        "nan_cells": nan_cells,
        "constant_features": constant,
        "records_with_parse_invalid": int((out["url_parse_valid"] == 0).sum()),
        "split_sizes": out["split"].value_counts().to_dict(),
        "top_features_by_separation_train": summ["separation"].head(10).to_dict(),
        "highly_correlated_pairs_gt_0.95": len(pairs),
        "top_correlated_pairs": pairs[:10],
        "runtime_seconds": round(time.time() - t0, 1),
    }
    with open(os.path.join(OUT_DIR, "stats_week03.json"), "w") as fh:
        json.dump(stats, fh, indent=2)

    # ---- charts -----------------------------------------------------------------
    top = summ.head(15)[::-1]
    colors = ["#e74c3c" if h == "phishing" else "#2ecc71" for h in top["higher_in"]]
    plt.figure(figsize=(7, 5))
    plt.barh(top.index, top["separation"], color=colors)
    plt.title("Single-feature separation on train (red = higher in phishing)")
    plt.xlabel("separation = |AUC - 0.5| x 2")
    plt.tight_layout()
    plt.savefig(os.path.join(OUT_DIR, "feature_separation.png"), dpi=150)
    plt.close()

    cap = out["url_length"].quantile(0.99)
    plt.figure(figsize=(7, 4))
    for lab, name, col in ((0, "legitimate", "#2ecc71"), (1, "phishing", "#e74c3c")):
        plt.hist(out.loc[out["label"] == lab, "url_length"].clip(upper=cap), bins=60,
                 alpha=0.6, label=name, color=col, density=True)
    plt.title("URL length by class (clipped at 99th percentile)")
    plt.xlabel("URL length (characters)")
    plt.legend()
    plt.tight_layout()
    plt.savefig(os.path.join(OUT_DIR, "url_length_by_class.png"), dpi=150)
    plt.close()

    # ---- summary ------------------------------------------------------------------
    L = ["# Week 03 - Lexical URL Features", "",
         "Features were computed from URL strings with offline suffix data; standard socket/DNS calls are blocked.", "",
         f"- Records: **{stats['records']:,}**; features: **{stats['feature_count']}** in groups {stats['feature_groups']}",
         f"- {test_msg}",
         f"- Hand-calculated validation: **{stats['hand_calculated_checks']}** checks on {len(HAND_EXAMPLES)} URLs (`hand_calculated_validation.csv`)",
         f"- Numeric schema saved (`feature_schema.json`, `feature_schema.csv`); matches saved feature file: **{schema_ok}**",
         f"- Missing values: **{nan_cells}**; constant (zero-variance) features: {constant or 'none'}",
         f"- Records the Week 02 parser flagged invalid: {stats['records_with_parse_invalid']} (features still computed from the raw string)",
         f"- Highly correlated feature pairs (|r| > 0.95, train sample): {len(pairs)}", "",
         "## Most separating single features (train split only)", "",
         "| Feature | Group | Mean legit | Mean phish | AUC | Higher in |", "|---|---|---|---|---|---|"]
    for name, r in summ.head(12).iterrows():
        L.append(f"| {name} | {r['group']} | {r['mean_legit']} | {r['mean_phish']} | {r['auc_train']} | {r['higher_in']} |")
    L += ["", "Single-feature AUC is a screening aid for feature selection, not a model result; "
              "it was computed on the train split only so the test split stays untouched.", ""]
    with open(os.path.join(OUT_DIR, "summary_week03.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(L))

    print(json.dumps(stats, indent=2))
    print(f"\nDone in {stats['runtime_seconds']}s. See ./{OUT_DIR}/")
    if not schema_ok:
        sys.exit(1)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else DEFAULT_IN)
