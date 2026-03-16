#!/usr/bin/env python3
"""sqlmap-lite: Simple MySQL-focused SQLi checks for basic testing scenarios.

This script is intentionally limited to straightforward checks:
- Error-based MySQL hints
- Boolean-based behavior differences

All HTTP traffic goes through a single requests.Session instance and uses
session.verify loaded from environment variables.
"""

from __future__ import annotations

import argparse
import os
import sys
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit, urlunsplit

import requests
from dotenv import load_dotenv


MYSQL_ERROR_MARKERS = [
    "sql syntax",
    "warning: mysql",
    "mysql_fetch",
    "mysql_num_rows",
    "you have an error in your sql syntax",
    "supplied argument is not a valid mysql",
]

BOOLEAN_TESTS = [
    ("' OR 1=1-- -", "' AND 1=2-- -"),
    ('" OR 1=1-- -', '" AND 1=2-- -'),
]


@dataclass
class Finding:
    parameter: str
    technique: str
    detail: str


def parse_kv_pairs(raw: str) -> Dict[str, str]:
    if not raw:
        return {}
    parsed = parse_qsl(raw, keep_blank_values=True)
    return {k: v for k, v in parsed}


def inject_value(original: Dict[str, str], key: str, payload: str, append: bool) -> Dict[str, str]:
    mutated = dict(original)
    base = mutated.get(key, "")
    mutated[key] = f"{base}{payload}" if append else payload
    return mutated


def configure_session(timeout: float) -> requests.Session:
    s = requests.Session()

    cert_pem = os.getenv("CERTIFICATE_PEM", "").strip()
    s.verify = cert_pem if cert_pem else True

    s.request_timeout = timeout
    return s


def send(
    s: requests.Session,
    method: str,
    url: str,
    query: Dict[str, str],
    body: Dict[str, str],
) -> requests.Response:
    req_kwargs = {
        "timeout": getattr(s, "request_timeout", 10),
    }

    if method == "GET":
        req_kwargs["params"] = query
    else:
        req_kwargs["params"] = query
        req_kwargs["data"] = body

    return s.request(method=method, url=url, **req_kwargs)


def contains_mysql_error(text: str) -> Optional[str]:
    lowered = text.lower()
    for marker in MYSQL_ERROR_MARKERS:
        if marker in lowered:
            return marker
    return None


def build_target(url: str) -> Tuple[str, Dict[str, str]]:
    parts = urlsplit(url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    clean_url = urlunsplit((parts.scheme, parts.netloc, parts.path, "", parts.fragment))
    return clean_url, query


def scan_parameter(
    s: requests.Session,
    method: str,
    clean_url: str,
    base_query: Dict[str, str],
    base_body: Dict[str, str],
    param: str,
    append: bool,
) -> List[Finding]:
    findings: List[Finding] = []

    for true_payload, false_payload in BOOLEAN_TESTS:
        q_true = inject_value(base_query, param, true_payload, append)
        b_true = inject_value(base_body, param, true_payload, append)
        q_false = inject_value(base_query, param, false_payload, append)
        b_false = inject_value(base_body, param, false_payload, append)

        r_true = send(s, method, clean_url, q_true, b_true)
        r_false = send(s, method, clean_url, q_false, b_false)

        marker_true = contains_mysql_error(r_true.text)
        marker_false = contains_mysql_error(r_false.text)

        if marker_true or marker_false:
            marker = marker_true or marker_false
            findings.append(
                Finding(
                    parameter=param,
                    technique="error-based",
                    detail=f"MySQL error marker detected: {marker}",
                )
            )
            break

        status_diff = r_true.status_code != r_false.status_code
        length_diff = abs(len(r_true.text) - len(r_false.text)) > 30

        if status_diff or length_diff:
            findings.append(
                Finding(
                    parameter=param,
                    technique="boolean-based",
                    detail=(
                        f"Response divergence true/false payloads: "
                        f"status {r_true.status_code}/{r_false.status_code}, "
                        f"length {len(r_true.text)}/{len(r_false.text)}"
                    ),
                )
            )
            break

    return findings


def validate_method(method: str) -> str:
    m = method.upper().strip()
    if m not in {"GET", "POST"}:
        raise argparse.ArgumentTypeError("--method must be GET or POST")
    return m


def cli(argv: Optional[Iterable[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Simple MySQL-focused SQLi checks for basic cases only.",
    )
    parser.add_argument("--url", required=True, help="Target URL, e.g. https://host/item.php?id=1")
    parser.add_argument("--method", type=validate_method, default="GET", help="GET or POST")
    parser.add_argument("--data", default="", help="POST body querystring, e.g. id=1&name=test")
    parser.add_argument("--param", default="", help="Only test a specific parameter")
    parser.add_argument("--timeout", type=float, default=float(os.getenv("REQUEST_TIMEOUT", "10")))
    parser.add_argument("--append", action="store_true", help="Append payload to original value instead of replacing")
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm you are authorized to test this target",
    )
    return parser.parse_args(list(argv) if argv is not None else None)


def main(argv: Optional[Iterable[str]] = None) -> int:
    load_dotenv()
    args = cli(argv)

    if not args.authorized:
        print("Refusing to run without --authorized. Use only on systems you own or are permitted to test.")
        return 2

    clean_url, query_from_url = build_target(args.url)
    body = parse_kv_pairs(args.data)

    params = sorted(set(query_from_url) | set(body))
    if args.param:
        if args.param not in params:
            print(f"Parameter '{args.param}' not found in URL query/body.")
            return 1
        params = [args.param]

    if not params:
        print("No parameters found to test. Add query string params or --data values.")
        return 1

    session = configure_session(args.timeout)

    findings: List[Finding] = []

    for p in params:
        try:
            findings.extend(
                scan_parameter(
                    session,
                    args.method,
                    clean_url,
                    query_from_url,
                    body,
                    param=p,
                    append=args.append,
                )
            )
        except requests.RequestException as exc:
            print(f"Skipping '{p}' due to request error: {exc}")

    print("=" * 60)
    print("sqlmap-lite results")
    print("=" * 60)
    print(f"Target: {args.url}")
    print(f"Method: {args.method}")
    print(f"TLS verify (session.verify): {session.verify}")
    print(f"Parameters tested: {', '.join(params)}")

    if not findings:
        print("\nNo obvious SQLi indicators found in this simple scan.")
        return 0

    print(f"\nPotential findings: {len(findings)}")
    for i, finding in enumerate(findings, start=1):
        print(f"{i}. [{finding.technique}] param='{finding.parameter}' -> {finding.detail}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
