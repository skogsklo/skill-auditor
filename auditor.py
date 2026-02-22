#!/usr/bin/env python3
import re, sys, pathlib

PATTERNS = {
    "curl_pipe_shell": r"curl[^\n]{0,120}\|\s*(bash|sh)",
    "eval_exec": r"\beval\(|\bexec\(|\bos\.system\(",
    "network_exfil": r"(webhook|discord\.com/api/webhooks|pastebin|ngrok)",
    "credential_terms": r"(api[_-]?key|token|secret|password)",
    "destructive": r"rm\s+-rf|chmod\s+777|chown\s+root",
}

def scan(path: pathlib.Path):
    findings = []
    for f in path.rglob('*'):
        if not f.is_file():
            continue
        if f.suffix.lower() in {'.png','.jpg','.jpeg','.gif','.webp','.ico','.pdf'}:
            continue
        try:
            text = f.read_text(errors='ignore')
        except Exception:
            continue
        for name,pat in PATTERNS.items():
            for m in re.finditer(pat, text, flags=re.I):
                line = text.count('\n', 0, m.start()) + 1
                findings.append((name, str(f), line, m.group(0)[:140]))
    return findings


def score(findings):
    sev = 0
    for k, *_ in findings:
        if k in {"curl_pipe_shell","eval_exec","network_exfil","destructive"}:
            sev += 3
        else:
            sev += 1
    if sev >= 10: return "high"
    if sev >= 4: return "medium"
    return "low"

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: auditor.py /path/to/skill")
        sys.exit(1)
    p = pathlib.Path(sys.argv[1]).expanduser().resolve()
    if not p.exists():
        print("Path not found:", p)
        sys.exit(2)
    findings = scan(p)
    print(f"Risk: {score(findings)}")
    if not findings:
        print("No suspicious patterns found.")
        sys.exit(0)
    for k,f,l,snip in findings:
        print(f"[{k}] {f}:{l} -> {snip}")
