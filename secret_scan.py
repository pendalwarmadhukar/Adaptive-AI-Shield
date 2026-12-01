"""Offline staged-file secret checks. Reports locations, never matched values."""
import re
import subprocess
from pathlib import Path
from urllib.parse import urlsplit


def main():
    paths = subprocess.check_output(["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"], text=True).splitlines()
    known = []
    admin_secret = Path(".shield-secrets/gateway_admin_key")
    if admin_secret.exists():
        known.append(admin_secret.read_text().strip())
    if Path(".env").exists():
        for line in Path(".env").read_text().splitlines():
            if "=" in line and not line.startswith("#"):
                name, value = line.split("=", 1)
                secret = urlsplit(value).password if "://" in value else value if any(x in name for x in ("KEY", "PASSWORD", "SECRET")) else ""
                if secret and len(secret) >= 12:
                    known.append(secret)
    patterns = [r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", r"\b(?:ghp_|github_pat_|sk_live_|AKIA)[A-Za-z0-9_]{16,}",
                r"(?i)(?:postgresql(?:\+psycopg)?|redis)://[^\s:]*:[a-f0-9]{32,}@"]
    findings = []
    for path in paths:
        if path == ".env" or path.startswith(".shield-secrets/"):
            findings.append(path + ": forbidden secret file")
            continue
        data = subprocess.check_output(["git", "show", ":" + path]).decode("utf-8", errors="replace")
        for number, line in enumerate(data.splitlines(), 1):
            if any(s in line for s in known) or any(re.search(p, line) for p in patterns):
                findings.append(f"{path}:{number}: possible secret")
    for finding in findings:
        print(finding)
    print(f"Offline staged scan: {len(paths)} files; {len(findings)} findings. Includes exact local-secret matching and token/private-key patterns; not a credential validity check.")
    return bool(findings)


if __name__ == "__main__":
    raise SystemExit(main())
