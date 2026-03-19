#!/usr/bin/env python3
"""Verify that vault_strong encrypted credentials match their plaintext originals.

The vault password is read from each credential's vault_strong/password file,
since each credential folder may use a different password.
"""

import argparse
import json
import logging
import os
import re
import subprocess
import sys
import tempfile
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


def read_password(vault_dir: Path) -> str:
    """Read vault password from the password file in the vault directory."""
    return (vault_dir / "password").read_text().strip()


def extract_vault_blocks(path: Path) -> dict[str, str]:
    """Parse a YAML file with !vault inline strings.

    Returns {variable_name: vault_block_text} for each encrypted variable.
    """
    text = path.read_text()
    blocks: dict[str, str] = {}
    pattern = re.compile(
        r'^(\w+): !vault \|\n((?:[ \t]+\S[^\n]*\n?)+)', re.MULTILINE
    )
    for m in pattern.finditer(text):
        name = m.group(1)
        raw_lines = m.group(2).splitlines()
        block = "\n".join(line.strip() for line in raw_lines)
        blocks[name] = block
    return blocks


def decrypt_block(vault_block: str, password: str) -> str:
    """Decrypt a single vault block string and return the plaintext.

    ansible-vault escapes '!' as '\\!' in output because '!' is a YAML tag
    indicator. We unescape it before returning.
    """
    with tempfile.NamedTemporaryFile(mode="w", suffix=".vault", delete=False) as f:
        f.write(vault_block)
        tmp = f.name
    try:
        result = subprocess.run(
            ["ansible-vault", "decrypt", "--vault-pass-file", "/dev/stdin",
             "--output", "-", tmp],
            input=password,
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip())
        return result.stdout.replace("\\!", "!")
    finally:
        os.unlink(tmp)


def check(name: str, got: str, expected: str) -> bool:
    if got == expected:
        log.info("PASS  %s", name)
        return True
    log.error("FAIL  %s", name)
    log.error("  expected: %r", expected[:80])
    log.error("  got:      %r", got[:80])
    return False


def verify_aws(base: Path) -> bool:
    vault_dir = base / "aws/vault_strong"
    password  = read_password(vault_dir)
    plain     = parse_env(base / "aws/plaintext/.env")
    blocks    = extract_vault_blocks(vault_dir / "secrets.yml")
    ok = True
    ok &= check("aws.access_key_id",
                decrypt_block(blocks["aws_access_key_id"], password).strip(),
                plain["AWS_ACCESS_KEY_ID"])
    ok &= check("aws.secret_access_key",
                decrypt_block(blocks["aws_secret_access_key"], password).strip(),
                plain["AWS_SECRET_ACCESS_KEY"])
    return ok


def verify_cloudflare(base: Path) -> bool:
    vault_dir = base / "cloudflare/vault_strong"
    password  = read_password(vault_dir)
    plain     = parse_env(base / "cloudflare/plaintext/.env")
    blocks    = extract_vault_blocks(vault_dir / "secrets.yml")
    return check("cloudflare.api_token",
                 decrypt_block(blocks["cloudflare_api_token"], password).strip(),
                 plain["CLOUDFLARE_API_TOKEN"])


def verify_mysql(base: Path) -> bool:
    vault_dir = base / "mysql/vault_strong"
    password  = read_password(vault_dir)
    plain     = parse_env(base / "mysql/plaintext/.env")
    blocks    = extract_vault_blocks(vault_dir / "secrets.yml")
    return check("mysql.url",
                 decrypt_block(blocks["mysql_url"], password).strip(),
                 plain["MYSQL_URL"])


def verify_mongodb(base: Path) -> bool:
    vault_dir = base / "mongodb/vault_strong"
    password  = read_password(vault_dir)
    plain     = parse_env(base / "mongodb/plaintext/.env")
    blocks    = extract_vault_blocks(vault_dir / "secrets.yml")
    return check("mongodb.uri",
                 decrypt_block(blocks["mongodb_uri"], password).strip(),
                 plain["MONGODB_URI"])


def verify_gcp(base: Path) -> bool:
    vault_dir  = base / "gcp/vault_strong"
    password   = read_password(vault_dir)
    plain_text = (base / "gcp/plaintext/service_account.json").read_text()
    blocks     = extract_vault_blocks(vault_dir / "secrets.yml")
    decrypted  = decrypt_block(blocks["gcp_service_account"], password).strip()
    return check("gcp.service_account",
                 json.dumps(json.loads(decrypted), sort_keys=True),
                 json.dumps(json.loads(plain_text), sort_keys=True))


def verify_ssh(base: Path) -> bool:
    vault_dir  = base / "ssh/vault_strong"
    password   = read_password(vault_dir)
    plain_text = (base / "ssh/plaintext/id_ed25519").read_text()
    blocks     = extract_vault_blocks(vault_dir / "secrets.yml")
    decrypted  = decrypt_block(blocks["ssh_private_key"], password).strip()
    return check("ssh.private_key", decrypted, plain_text.strip())


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Verify vault_strong credentials match plaintext (password read from file)."
    )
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
