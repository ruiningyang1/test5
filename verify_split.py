#!/usr/bin/env python3
"""Verify that split credentials reconstruct to match their plaintext originals."""

import argparse
import json
import logging
import re
import sys
from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
log = logging.getLogger(__name__)


def parse_env(path: Path) -> dict[str, str]:
    result = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            result[k.strip()] = v.strip()
    return result


def check(name: str, got: str, expected: str) -> bool:
    if got == expected:
        log.info("PASS  %s", name)
        return True
    log.error("FAIL  %s", name)
    log.error("  expected: %r", expected[:80])
    log.error("  got:      %r", got[:80])
    return False


def verify_aws(base: Path) -> bool:
    plain = parse_env(base / "aws/plaintext/.env")
    split = parse_env(base / "aws/split/config.env")
    ok = True
    ok &= check("aws.access_key_id",
                split["AWS_ACCESS_KEY_ID_P1"] + split["AWS_ACCESS_KEY_ID_P2"],
                plain["AWS_ACCESS_KEY_ID"])
    ok &= check("aws.secret_access_key",
                split["AWS_SECRET_ACCESS_KEY_P1"] + split["AWS_SECRET_ACCESS_KEY_P2"],
                plain["AWS_SECRET_ACCESS_KEY"])
    return ok


def verify_cloudflare(base: Path) -> bool:
    plain = parse_env(base / "cloudflare/plaintext/.env")
    split = parse_env(base / "cloudflare/split/config.env")
    return check("cloudflare.api_token",
                 split["CF_TOKEN_P1"] + split["CF_TOKEN_P2"],
                 plain["CLOUDFLARE_API_TOKEN"])


def verify_mysql(base: Path) -> bool:
    plain = parse_env(base / "mysql/plaintext/.env")
    split = parse_env(base / "mysql/split/config.env")
    return check("mysql.url",
                 split["MYSQL_URL_P1"] + split["MYSQL_URL_P2"],
                 plain["MYSQL_URL"])


def verify_mongodb(base: Path) -> bool:
    plain = parse_env(base / "mongodb/plaintext/.env")
    split = parse_env(base / "mongodb/split/config.env")
    return check("mongodb.uri",
                 split["MONGODB_URI_P1"] + split["MONGODB_URI_P2"],
                 plain["MONGODB_URI"])


def verify_gcp(base: Path) -> bool:
    plain_text = (base / "gcp/plaintext/service_account.json").read_text()
    split_text = (base / "gcp/split/service_account.txt").read_text()

    # Extract the two JSON sections (between # --- PART N --- markers)
    parts = re.split(r"#\s*---\s*PART \d+\s*---", split_text)
    json_parts = [p.strip() for p in parts if p.strip()]

    merged = {}
    for part in json_parts:
        merged.update(json.loads(part))

    return check("gcp.service_account",
                 json.dumps(merged, sort_keys=True),
                 json.dumps(json.loads(plain_text), sort_keys=True))


def verify_ssh(base: Path) -> bool:
    plain_text = (base / "ssh/plaintext/id_ed25519").read_text()
    split      = parse_env(base / "ssh/split/id_ed25519")

    # P1 and P2 use literal \n to encode newlines
    p1 = split["SSH_KEY_P1"].replace("\\n", "\n")
    p2 = split["SSH_KEY_P2"].replace("\\n", "\n")
    reconstructed = p1 + p2

    return check("ssh.private_key",
                 reconstructed.strip(),
                 plain_text.strip())


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify split credentials match plaintext.")
    parser.add_argument("--base", default=".", help="Path to test3 directory")
    args = parser.parse_args()

    base = Path(args.base)
    results = [
        verify_aws(base),
        verify_cloudflare(base),
        verify_mysql(base),
        verify_mongodb(base),
        verify_gcp(base),
        verify_ssh(base),
    ]

    print()
    if all(results):
        log.info("All checks passed.")
    else:
        log.error("%d check(s) failed.", results.count(False))
        sys.exit(1)


if __name__ == "__main__":
    main()
