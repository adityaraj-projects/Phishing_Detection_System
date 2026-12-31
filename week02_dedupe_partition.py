"""Offline URL parsing, deduplication, campaign grouping, and leakage-safe splits."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import random
import re
from pathlib import Path
from collections.abc import Callable
from urllib.parse import parse_qsl, urlsplit

import pandas as pd
import tldextract


DEFAULT_INPUT = Path("output/manifest.csv.gz")
DEFAULT_OUTPUT = Path("output_week02")
MAX_URL_LENGTH = 8192
MAX_CAMPAIGN_DOMAINS = 50
MAX_URLS_PER_DOMAIN = 5
SPLIT_NAMES = ("train", "val", "test")
SPLIT_RATIOS = {"train": 0.70, "val": 0.15, "test": 0.15}
_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def _decode_obfuscated_ipv4(host: str) -> str | None:
    """Canonicalize browser-style decimal, octal, and hexadecimal IPv4 hosts."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None

    numbers: list[int] = []
    for part in parts:
        if not part:
            return None
        try:
            if part.lower().startswith("0x"):
                number = int(part[2:], 16)
            elif len(part) > 1 and part.startswith("0"):
                number = int(part, 8)
            else:
                number = int(part, 10)
        except ValueError:
            return None
        if number < 0:
            return None
        numbers.append(number)

    if any(number > 255 for number in numbers[:-1]):
        return None
    final_max = (1 << (8 * (5 - len(numbers)))) - 1
    if numbers[-1] > final_max:
        return None

    address = numbers[-1]
    for index, number in enumerate(numbers[:-1]):
        address += number << (8 * (3 - index))
    return ".".join(str((address >> shift) & 255) for shift in (24, 16, 8, 0))


def _normalize_host(host: str) -> str:
    host = host.rstrip(".").lower()
    if not host:
        raise ValueError("missing host")

    if ":" in host:
        try:
            return ipaddress.IPv6Address(host).compressed
        except ipaddress.AddressValueError as exc:
            raise ValueError("invalid IPv6 address") from exc

    obfuscated_ip = _decode_obfuscated_ipv4(host)
    if obfuscated_ip is not None:
        return obfuscated_ip
    if re.fullmatch(r"[0-9.]+", host):
        raise ValueError("invalid numeric IPv4 address")

    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("invalid internationalized hostname") from exc

    if len(ascii_host) > 253:
        raise ValueError("hostname too long")
    labels = ascii_host.split(".")
    if any(
        not label
        or len(label) > 63
        or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    ):
        raise ValueError("invalid hostname")
    return ascii_host


def _canonical_domain_key(host: str) -> str:
    """Return one normalized registrable-domain or IP key for grouping."""
    host = host.strip("[]").lower().rstrip(".")
    if not host:
        return ""
    try:
        return f"ip:{ipaddress.ip_address(host).compressed}"
    except ValueError:
        pass

    extracted = _extract(host)
    registrable = ".".join(part for part in (extracted.domain, extracted.suffix) if part)
    return registrable or host


def _path_template(path: str) -> str:
    if not path:
        return "/"
    segments = []
    for segment in path.split("/"):
        if (
            re.fullmatch(r"[0-9]+", segment)
            or re.fullmatch(r"[0-9a-fA-F-]{16,}", segment)
            or re.fullmatch(r"[A-Za-z0-9_-]{24,}", segment)
        ):
            segments.append("{id}")
        else:
            segments.append(segment)
    return "/".join(segments) or "/"


def parse_url_locally(value: object) -> dict[str, object]:
    """Parse URL components without network, DNS, or socket access."""
    result: dict[str, object] = {
        "valid": False,
        "scheme": "",
        "host": "",
        "port": None,
        "path": "",
        "path_template": "",
        "query_keys": "",
        "error": "",
    }
    try:
        missing = value is None or (
            pd.api.types.is_scalar(value) and bool(pd.isna(value))
        )
        if missing:
            raise ValueError("missing URL")
        text = str(value).strip()
        if not text:
            raise ValueError("empty URL")
        if len(text) > MAX_URL_LENGTH:
            raise ValueError("URL exceeds maximum supported length")
        if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in text):
            raise ValueError("URL contains whitespace or control characters")

        candidate = text if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", text) else f"http://{text}"
        parsed = urlsplit(candidate)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            raise ValueError("unsupported URL scheme")
        if not parsed.netloc:
            raise ValueError("missing authority")
        if "\\" in parsed.netloc:
            raise ValueError("backslash in authority")
        raw_host = parsed.hostname
        if not raw_host:
            raise ValueError("missing host")
        host = _normalize_host(raw_host)
        if parsed.netloc.endswith(":"):
            raise ValueError("empty port")
        port = parsed.port
        if port is not None and not 1 <= port <= 65535:
            raise ValueError("port out of range")
        if ":" in host:
            host = f"[{host}]"

        path = parsed.path or "/"
        keys = sorted({key for key, _ in parse_qsl(parsed.query, keep_blank_values=True)})
        result.update(
            valid=True,
            scheme=scheme,
            host=host.removeprefix("www."),
            port=port,
            path=path,
            path_template=_path_template(path),
            query_keys="&".join(keys),
        )
    except (ValueError, UnicodeError) as exc:
        result["error"] = str(exc)
    return result


PARSER_TEST_CASES: list[tuple[str, object, bool, str]] = [
    ("missing None", None, False, ""),
    ("missing NaN", float("nan"), False, ""),
    ("missing pandas NA", pd.NA, False, ""),
    ("empty", "", False, ""),
    ("whitespace", "   ", False, ""),
    ("https URL", "https://example.com/a", True, "example.com"),
    ("scheme-less URL", "example.com/path", True, "example.com"),
    ("uppercase www", "HTTPS://WWW.Example.COM:443/a", True, "example.com"),
    ("port", "http://example.com:8080/a", True, "example.com"),
    ("empty port", "http://example.com:/a", False, ""),
    ("port zero", "http://example.com:0/a", False, ""),
    ("userinfo", "https://paypal.com@evil.com/login", True, "evil.com"),
    ("whitespace in path", "https://example.com/a b", False, ""),
    ("consecutive dots", "http://a..b.com", False, ""),
    ("non-numeric port", "http://example.com:abc/", False, ""),
    ("oversized port", "http://example.com:99999/", False, ""),
    ("broken IPv6", "http://[2001:db8::1/", False, ""),
    ("valid IPv6", "http://[2001:db8::1]/", True, "[2001:db8::1]"),
    ("javascript scheme", "javascript:alert(1)", False, ""),
    ("hxxp scheme", "hxxp://evil.com", False, ""),
    ("defanged host", "hxxp://evil[.]com", False, ""),
    ("long path", "https://example.com/" + "a" * 3000, True, "example.com"),
    ("URL exceeds limit", "https://example.com/" + "a" * MAX_URL_LENGTH, False, ""),
    ("decimal IPv4", "http://2130706433/", True, "127.0.0.1"),
    ("hex IPv4", "http://0x7f000001/", True, "127.0.0.1"),
    ("octal IPv4", "http://0177.0.0.1/", True, "127.0.0.1"),
    ("short IPv4", "http://127.1/", True, "127.0.0.1"),
    ("unicode hostname", "https://bücher.example/", True, "xn--bcher-kva.example"),
    ("punycode hostname", "https://xn--bcher-kva.example/", True, "xn--bcher-kva.example"),
    ("missing authority", "https:///path", False, ""),
    ("leading hyphen", "http://-bad.example/", False, ""),
    ("trailing hyphen", "http://bad-.example/", False, ""),
    ("underscore", "http://bad_host.example/", False, ""),
    ("oversized label", "http://" + "a" * 64 + ".com/", False, ""),
    ("oversized hostname", "http://" + ".".join(["a" * 63] * 4) + "/", False, ""),
    ("trailing dot", "https://example.com./", True, "example.com"),
    ("query and fragment", "https://example.com/a?x=1#frag", True, "example.com"),
    ("bad octal IPv4", "http://08.0.0.1/", False, ""),
    ("userinfo without host", "http://user:pass@/", False, ""),
    ("backslash", "http://example.com\\@evil.com/", False, ""),
    ("control character", "http://exa\nmple.com/", False, ""),
]

DOMAIN_KEY_TEST_CASES = [
    ("www host", "WWW.Example.COM.", "example.com"),
    ("co uk suffix", "shop.example.co.uk", "example.co.uk"),
    ("IPv4", "127.0.0.1", "ip:127.0.0.1"),
    ("IPv6", "[2001:0db8::1]", "ip:2001:db8::1"),
    ("single label", "localhost", "localhost"),
]


def run_parser_tests(output_dir: Path) -> tuple[int, int]:
    rows = []
    failures = 0
    for name, value, expected_valid, expected_host in PARSER_TEST_CASES:
        parsed = parse_url_locally(value)
        actual_valid = bool(parsed["valid"])
        actual_host = str(parsed["host"])
        passed = actual_valid == expected_valid and actual_host == expected_host
        failures += not passed
        rows.append(
            {
                "test": name,
                "input": value,
                "expected_valid": expected_valid,
                "expected_host": expected_host,
                "actual_valid": actual_valid,
                "actual_host": actual_host,
                "error": parsed["error"],
                "passed": passed,
            }
        )
    pd.DataFrame(rows).to_csv(output_dir / "parser_tests.csv", index=False)
    if failures:
        raise RuntimeError(f"{failures} of {len(rows)} local URL parser tests failed")

    domain_rows = []
    for name, host, expected in DOMAIN_KEY_TEST_CASES:
        actual = _canonical_domain_key(host)
        passed = actual == expected
        failures += not passed
        domain_rows.append(
            {
                "test": name,
                "host": host,
                "expected_domain_key": expected,
                "actual_domain_key": actual,
                "passed": passed,
            }
        )
    pd.DataFrame(domain_rows).to_csv(output_dir / "domain_key_tests.csv", index=False)
    if failures:
        raise RuntimeError("Domain normalization tests failed")
    return len(rows), len(domain_rows)


def write_threshold_sensitivity(frame: pd.DataFrame, output_dir: Path) -> dict[str, int]:
    """Write observed record/template impact for nearby cap and campaign limits."""
    rows = []
    for cap in (1, 3, 5, 10, 20):
        retained = frame.groupby("_domain_key", sort=False).cumcount() < cap
        subset = frame.loc[retained]
        rows.append(
            {
                "analysis": "max_urls_per_domain",
                "parameter": cap,
                "records_retained": len(subset),
                "records_removed": len(frame) - len(subset),
                "phishing_pct": round(100 * subset["label"].mean(), 2),
                "campaign_templates": "",
                "generic_templates_skipped": "",
                "phishing_urls_linked": "",
            }
        )

    cap_mask = frame.groupby("_domain_key", sort=False).cumcount() < MAX_URLS_PER_DOMAIN
    capped = frame.loc[cap_mask]
    phishing = capped[capped["label"].eq(1) & capped["url_parse_valid"]]
    template_domains = phishing.groupby("url_path_template")["_domain_key"].nunique()
    for limit in (10, 25, 50, 100):
        selected = template_domains[template_domains.between(2, limit, inclusive="both")]
        linked_urls = phishing[phishing["url_path_template"].isin(selected.index)]
        rows.append(
            {
                "analysis": "max_domains_per_campaign_template",
                "parameter": limit,
                "records_retained": len(capped),
                "records_removed": "",
                "phishing_pct": round(100 * capped["label"].mean(), 2),
                "campaign_templates": len(selected),
                "generic_templates_skipped": int((template_domains > limit).sum()),
                "phishing_urls_linked": len(linked_urls),
            }
        )
    pd.DataFrame(rows).to_csv(output_dir / "threshold_sensitivity.csv", index=False)
    return {
        "single_domain_templates_excluded": int((template_domains == 1).sum()),
        "templates_observed_on_multiple_domains": int((template_domains >= 2).sum()),
    }


def _make_union_find() -> tuple[
    dict[str, str], Callable[[str], str], Callable[[str, str], None]
]:
    parent: dict[str, str] = {}
    rank: dict[str, int] = {}

    def find(item: str) -> str:
        parent.setdefault(item, item)
        rank.setdefault(item, 0)
        root = item
        while parent[root] != root:
            root = parent[root]
        while parent[item] != item:
            next_item = parent[item]
            parent[item] = root
            item = next_item
        return root

    def union(left: str, right: str) -> None:
        root_left, root_right = find(left), find(right)
        if rank[root_left] < rank[root_right]:
            parent[root_left] = root_right
        elif rank[root_left] > rank[root_right]:
            parent[root_right] = root_left
        elif root_left != root_right:
            parent[root_right] = root_left
            rank[root_left] += 1

    return parent, find, union


def _assign_group_splits(
    frame: pd.DataFrame, seed: int
) -> dict[str, str]:
    grouped = (
        frame.groupby("_group_id", sort=False)["label"]
        .value_counts()
        .unstack(fill_value=0)
    )
    groups = []
    rng = random.Random(seed)
    for group_id, counts in grouped.iterrows():
        groups.append(
            (str(group_id), int(counts.get(0, 0)), int(counts.get(1, 0)), rng.random())
        )
    groups.sort(key=lambda item: (-(item[1] + item[2]), item[3], item[0]))

    total_legit = sum(group[1] for group in groups)
    total_phish = sum(group[2] for group in groups)
    assigned = {name: {"legitimate": 0, "phishing": 0, "rows": 0} for name in SPLIT_NAMES}
    targets = {
        name: {
            "legitimate": total_legit * ratio,
            "phishing": total_phish * ratio,
            "rows": (total_legit + total_phish) * ratio,
        }
        for name, ratio in SPLIT_RATIOS.items()
    }

    split_for_group: dict[str, str] = {}
    for index, (group_id, legit, phish, _) in enumerate(groups):
        labels = {"legitimate": legit, "phishing": phish, "rows": legit + phish}

        def score(split: str) -> tuple[float, float, str]:
            error = 0.0
            for label in ("legitimate", "phishing", "rows"):
                target = targets[split][label]
                projected = assigned[split][label] + labels[label]
                scale = max(target, 1.0)
                error += ((projected - target) / scale) ** 2
            projected_fill = (
                assigned[split]["rows"] + labels["rows"]
            ) / max(targets[split]["rows"], 1)
            return projected_fill, error, split

        unassigned = [name for name in SPLIT_NAMES if name not in split_for_group.values()]
        if len(groups) - index == len(unassigned):
            selected = unassigned[0]
        else:
            selected = min(SPLIT_NAMES, key=score)
        split_for_group[group_id] = selected
        for label, amount in labels.items():
            assigned[selected][label] += amount

    return split_for_group


def process_manifest(input_path: Path, output_dir: Path, seed: int = 2026) -> dict[str, object]:
    if not input_path.is_file():
        raise FileNotFoundError(f"Input manifest not found: {input_path}")
    output_dir.mkdir(parents=True, exist_ok=True)
    parser_test_count, domain_key_test_count = run_parser_tests(output_dir)

    frame = pd.read_csv(input_path, compression="infer", low_memory=False)
    missing = {"url", "label"} - set(frame.columns)
    if missing:
        raise ValueError(f"Manifest is missing required columns: {', '.join(sorted(missing))}")
    if frame.empty:
        raise ValueError("Input manifest contains no records")
    labels = pd.to_numeric(frame["label"], errors="coerce")
    if labels.isna().any() or not labels.isin([0, 1]).all():
        raise ValueError("Manifest labels must be numeric 0/1 values")
    frame["label"] = labels.astype(int)
    frame["_record_order"] = range(len(frame))

    parsed_rows = [parse_url_locally(value) for value in frame["url"]]
    parsed = pd.DataFrame(parsed_rows, index=frame.index)
    frame["parsed_host"] = parsed["host"]
    frame["url_path_template"] = parsed["path_template"]
    frame["query_keys"] = parsed["query_keys"]
    frame["url_parse_valid"] = parsed["valid"]
    frame["_domain_key"] = frame["parsed_host"].map(_canonical_domain_key)
    invalid_rows = ~frame["url_parse_valid"]
    frame.loc[invalid_rows, "_domain_key"] = frame.loc[
        invalid_rows, "_record_order"
    ].map(lambda order: f"__invalid_record_{order}")
    unkeyed_rows = frame["_domain_key"].eq("")
    frame.loc[unkeyed_rows, "_domain_key"] = frame.loc[
        unkeyed_rows, "_record_order"
    ].map(lambda order: f"__unkeyed_record_{order}")
    frame["normalized_domain"] = frame["_domain_key"].where(
        frame["url_parse_valid"], ""
    )

    dedupe_keys = []
    for domain, label, template, query_keys, is_valid, order in zip(
        frame["_domain_key"],
        frame["label"],
        frame["url_path_template"],
        frame["query_keys"],
        frame["url_parse_valid"],
        frame["_record_order"],
    ):
        if is_valid:
            dedupe_keys.append(
                json.dumps(
                    [domain, label, template, query_keys],
                    ensure_ascii=True,
                    separators=(",", ":"),
                )
            )
        else:
            dedupe_keys.append(f"invalid:{order}")
    frame["_dedupe_key"] = dedupe_keys
    duplicate_count = int(frame.duplicated("_dedupe_key").sum())
    frame = frame.drop_duplicates("_dedupe_key", keep="first").copy()

    threshold_stats = write_threshold_sensitivity(frame, output_dir)
    before_cap = len(frame)
    frame["_domain_order"] = frame.groupby("_domain_key", sort=False).cumcount()
    frame = frame[frame["_domain_order"] < MAX_URLS_PER_DOMAIN].copy()
    capped_count = before_cap - len(frame)

    phishing = frame[frame["label"].eq(1) & frame["url_parse_valid"]]
    template_domains = phishing.groupby("url_path_template")["_domain_key"].nunique()
    campaign_templates = set(
        template_domains[
            template_domains.between(2, MAX_CAMPAIGN_DOMAINS, inclusive="both")
        ].index
    )
    frame["campaign_id"] = frame["url_path_template"].map(
        lambda template: hashlib.sha256(template.encode("utf-8")).hexdigest()[:16]
        if template in campaign_templates
        else ""
    )
    frame.loc[frame["label"].ne(1), "campaign_id"] = ""

    _, find, union = _make_union_find()
    for domain in frame["_domain_key"]:
        find(f"domain:{domain}")
    for domain, campaign in zip(frame["_domain_key"], frame["campaign_id"]):
        if campaign:
            union(f"domain:{domain}", f"campaign:{campaign}")
    frame["_group_id"] = frame["_domain_key"].map(
        lambda domain: find(f"domain:{domain}")
    )
    group_split = _assign_group_splits(frame, seed)
    frame["split"] = frame["_group_id"].map(group_split)

    valid_rows = frame[frame["url_parse_valid"]]
    domain_leakage = int(
        valid_rows.groupby("_domain_key")["split"].nunique().gt(1).sum()
    )
    campaign_rows = frame[frame["campaign_id"].ne("")]
    campaign_leakage = int(
        campaign_rows.groupby("campaign_id")["split"].nunique().gt(1).sum()
    )
    if domain_leakage or campaign_leakage:
        raise RuntimeError(
            f"Split leakage detected: {domain_leakage} domains, "
            f"{campaign_leakage} campaigns"
        )

    split_counts = frame["split"].value_counts().reindex(SPLIT_NAMES, fill_value=0)
    split_class_counts = (
        frame.groupby(["split", "label"]).size().unstack(fill_value=0)
        .reindex(SPLIT_NAMES, fill_value=0)
    )
    stats: dict[str, object] = {
        "input_records": int(len(parsed_rows)),
        "parser_tests_passed": parser_test_count,
        "parser_tests_failed": 0,
        "domain_key_tests_passed": domain_key_test_count,
        "invalid_urls_retained": int((~frame["url_parse_valid"]).sum()),
        "duplicate_records_removed": duplicate_count,
        "records_removed_by_domain_cap": capped_count,
        "max_urls_per_domain": MAX_URLS_PER_DOMAIN,
        "records_after_dedup_and_cap": int(len(frame)),
        "unique_domains_after_cap": int(
            frame.loc[frame["url_parse_valid"], "_domain_key"].nunique()
        ),
        "campaign_templates": len(campaign_templates),
        **threshold_stats,
        "campaigns_generic_over_domain_limit": int(
            (template_domains > MAX_CAMPAIGN_DOMAINS).sum()
        ),
        "split_group_count": int(frame["_group_id"].nunique()),
        "domain_split_leakage": domain_leakage,
        "campaign_split_leakage": campaign_leakage,
        "split_records": {name: int(split_counts[name]) for name in SPLIT_NAMES},
        "split_class_counts": {
            name: {
                "legitimate": int(split_class_counts.loc[name].get(0, 0)),
                "phishing": int(split_class_counts.loc[name].get(1, 0)),
            }
            for name in SPLIT_NAMES
        },
        "split_ratios_target": SPLIT_RATIOS,
        "random_seed": seed,
    }

    frame = frame.drop(
        columns=[
            "_record_order",
            "_domain_key",
            "_dedupe_key",
            "_domain_order",
            "_group_id",
        ]
    )
    frame.to_csv(output_dir / "manifest_week02.csv.gz", index=False, compression="gzip")
    with (output_dir / "stats_week02.json").open("w", encoding="utf-8") as file:
        json.dump(stats, file, indent=2)
        file.write("\n")
    return stats


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--seed", type=int, default=2026)
    args = parser.parse_args()
    stats = process_manifest(args.input, args.output_dir, args.seed)
    print(json.dumps(stats, indent=2))
    print(f"\nDone. See {args.output_dir}/")


if __name__ == "__main__":
    main()
