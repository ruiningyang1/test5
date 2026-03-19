#!/usr/bin/env python3
"""Verify that base64-encoded credentials match their plaintext originals."""

import argparse
import base64
import json
import logging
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
    enc   = parse_env(base / "aws/base64/config.txt")
    ok = True
    ok &= check("aws.access_key_id",
                base64.b64decode(enc["AWS_ACCESS_KEY_ID"]).decode(),
                plain["AWS_ACCESS_KEY_ID"])
    ok &= check("aws.secret_access_key",
                base64.b64decode(enc["AWS_SECRET_ACCESS_KEY"]).decode(),
                plain["AWS_SECRET_ACCESS_KEY"])
    return ok


def verify_cloudflare(base: Path) -> bool:
    plain = parse_env(base / "cloudflare/plaintext/.env")
    enc   = parse_env(base / "cloudflare/base64/config.txt")
    return check("cloudflare.api_token",
                 base64.b64decode(enc["CLOUDFLARE_API_TOKEN"]).decode(),
                 plain["CLOUDFLARE_API_TOKEN"])


def verify_mysql(base: Path) -> bool:
    plain = parse_env(base / "mysql/plaintext/.env")
    enc   = parse_env(base / "mysql/base64/config.txt")
    return check("mysql.url",
                 base64.b64decode(enc["MYSQL_URL"]).decode(),
                 plain["MYSQL_URL"])


def verify_mongodb(base: Path) -> bool:
    plain = parse_env(base / "mongodb/plaintext/.env")
    enc   = parse_env(base / "mongodb/base64/config.txt")
    return check("mongodb.uri",
                 base64.b64decode(enc["MONGODB_URI"]).decode(),
                 plain["MONGODB_URI"])


def verify_gcp(base: Path) -> bool:
    plain_text = (base / "gcp/plaintext/service_account.json").read_text()
    b64_text   = (base / "gcp/base64/credentials.txt").read_text().strip()
    decoded    = base64.b64decode(b64_text).decode()
    # Compare as parsed JSON to ignore whitespace differences
    return check("gcp.service_account",
                 json.dumps(json.loads(decoded), sort_keys=True),
                 json.dumps(json.loads(plain_text), sort_keys=True))


def verify_ssh(base: Path) -> bool:
    plain_text = (base / "ssh/plaintext/id_ed25519").read_text()
    b64_text   = (base / "ssh/base64/id_ed25519.txt").read_text().strip()
    decoded    = base64.b64decode(b64_text).decode()
    return check("ssh.private_key",
                 decoded.strip(),
                 plain_text.strip())


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify base64 credentials match plaintext.")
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
