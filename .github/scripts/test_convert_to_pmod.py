#!/usr/bin/env python3
"""Tests for convert_to_pmod.py.

Run from the repository root or anywhere:
  python3 .github/scripts/test_convert_to_pmod.py [path-to-converter]

The four real-world samples are checked when the sample/manual files are
present next to this script's checkout (they are not part of the repo);
synthetic Loon/Surge/Egern fixtures are embedded below and always run.
Generated .pmod files are syntax-checked with `node --check` when node
is available. Upstream scripts are never executed; Tieba conversion in
the sample check uses --no-fetch-scripts semantics via fetch=False.
"""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CONVERTER = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
    HERE, "convert_to_pmod.py")
if not os.path.isfile(CONVERTER):
    CONVERTER = "/tmp/pmodconv/work/convert_to_pmod.py"
spec = importlib.util.spec_from_file_location("convert_to_pmod", CONVERTER)
conv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(conv)

FAILURES = []


def check(name, condition, detail=""):
    print(("PASS " if condition else "FAIL ") + name +
          (f" — {detail}" if detail and not condition else ""))
    if not condition:
        FAILURES.append(name)


def rules_of(pmod_text):
    m = re.search(r"ctx\.rules\(\[(.*?)\]\);", pmod_text, re.S)
    if not m:
        return []
    return re.findall(r'^\s*"([A-Z][A-Z0-9-]*,[^"]*)",?\s*$',
                      m.group(1), re.M)


def node_check(name, pmod_text, tmp):
    if not shutil.which("node"):
        print(f"SKIP node --check {name} (no node)")
        return
    path = os.path.join(tmp, name + ".mjs")
    open(path, "w", encoding="utf-8").write(pmod_text)
    r = subprocess.run(["node", "--check", path],
                       capture_output=True, text=True)
    check(f"node --check {name}", r.returncode == 0, r.stderr[:300])


SAMPLES = "/tmp/pmodconv/samples"
MANUAL = os.path.expanduser("~/workspace/your_files")


def sample_tests(tmp):
    cases = [
        ("hgdj", "hgdj.lpx", "loon", "红果短剧广告拦截.pmod", 15,
         {"ignore_system": True}),
        ("awavenue", "awavenue.sgmodule", "surge",
         "AWAvenue-Ads-Rule.pmod", 997, {}),
    ]
    for name, src, fmt, manual_name, count, kw in cases:
        src_path = os.path.join(SAMPLES, src)
        manual_path = os.path.join(MANUAL, manual_name)
        if not (os.path.isfile(src_path) and os.path.isfile(manual_path)):
            print(f"SKIP sample {name} (files not present)")
            continue
        text = open(src_path, encoding="utf-8").read()
        pmod, report = conv.convert(text, fmt, src, fetch_scripts=False,
                                    **kw)
        manual = open(manual_path, encoding="utf-8").read()
        check(f"{name}: {count} rules", len(rules_of(pmod)) == count,
              str(len(rules_of(pmod))))
        check(f"{name}: rules identical to manual port, in order",
              rules_of(pmod) == rules_of(manual))
        check(f"{name}: nothing dropped", not report.data["dropped"],
              repr(report.data["dropped"][:2]))
        node_check(name, pmod, tmp)

    # Reddit: jq + header toggle + decrypt/engine hosts.
    src_path = os.path.join(SAMPLES, "reddit.sgmodule")
    if os.path.isfile(src_path):
        pmod, report = conv.convert(open(src_path, encoding="utf-8").read(),
                                    "surge", "reddit.sgmodule",
                                    fetch_scripts=False)
        check("reddit: jq program preserved with NSFW placeholder",
              "walk(" in pmod and "ctx.settings.NSFW" in pmod)
        check("reddit: decrypt + engine hosts",
              "gql.reddit.com" in pmod and "engineHosts" in pmod)
        check("reddit: header toggle converted",
              'ctx.settings.TRANSLATION === "http-request"' in pmod)
        check("reddit: nothing dropped", not report.data["dropped"])
        node_check("reddit", pmod, tmp)
    else:
        print("SKIP sample reddit")

    # Tieba: rules, 8 jq filters, 6 handlers, 25 settings. Scripts are
    # not fetched here, so handlers are stubs and the report must say so.
    src_path = os.path.join(SAMPLES, "tieba.yaml")
    manual_path = os.path.join(MANUAL, "贴吧Lite.pmod")
    if os.path.isfile(src_path):
        pmod, report = conv.convert(open(src_path, encoding="utf-8").read(),
                                    "egern", "tieba.yaml",
                                    fetch_scripts=False)
        check("tieba: 2 rules", rules_of(pmod) == [
            "DOMAIN,180.76.76.200,REJECT-DROP",
            "IP-CIDR,180.76.76.200/32,REJECT-DROP,no-resolve"],
            repr(rules_of(pmod)))
        if os.path.isfile(manual_path):
            manual = open(manual_path, encoding="utf-8").read()
            check("tieba: rules identical to manual port",
                  rules_of(pmod) == rules_of(manual))
        check("tieba: 8 jq body rewrites",
              report.data["converted"].get("body_rewrites") == 8)
        check("tieba: 6 handlers",
              report.data["converted"].get("handlers") == 6)
        check("tieba: 25 settings", len(report.data["settings"]) == 25,
              str(len(report.data["settings"])))
        check("tieba: decrypt hosts",
              set(report.data["decrypt_hosts"]) == {
                  "tiebac.baidu.com", "c.tieba.baidu.com",
                  "tieba.baidu.com"})
        check("tieba: unfetched scripts reported as errors",
              report.has_errors())
        node_check("tieba", pmod, tmp)
    else:
        print("SKIP sample tieba")


LOON = """#!name = T
#!desc = d
[Argument]
enabled = switch,true,tag=On
region = select,"CN","US",tag=Region
[Rule]
DOMAIN-SUFFIX,ads.example.com,REJECT
[Rewrite]
^https://ads\\.example\\.com/ reject-dict
^https://api\\.example\\.com/config response-body-json-del data.ad
request if ${enabled} == true && ${url} ~= /^https:\\/\\/api\\.example\\.com\\// then request.header.set("X-T", "1")
[Script]
cron "30 7 * * *" script-path=https://example.com/sign.js,tag=Sign
[MitM]
hostname = api.example.com
"""

SURGE = """#!name=T
#!desc=d
#!arguments=hide:true,limit:50
[Rule]
DOMAIN-SUFFIX,ads.example.com,REJECT,pre-matching
[Body Rewrite]
http-response-jq ^https://api\\.example\\.com/config 'del(.ads) | .limit = {{{limit}}}'
[Script]
feed = type=http-response,pattern=^https://api\\.example\\.com/feed,script-path=https://example.com/feed.js,requires-body=true
[MITM]
hostname = %APPEND% api.example.com
"""

EGERN = """name: T
description: d
compat_arguments:
  启用: 'true'
compat_arguments_schema:
  启用:
    name: 启用
    options: ['true', 'false']
rules:
  - domain_suffix: {match: ads.example.com, policy: REJECT}
body_rewrites:
  - response_jq: {match: "^https://api\\\\.example\\\\.com/config", filter: "del(.ads)"}
scriptings:
  - schedule: {name: Sign, cron: "30 7 * * *", script_url: "https://example.com/sign.js", env: {enabled: "{{{启用}}}"}}
mitm:
  hostnames: [api.example.com]
"""


def synthetic_tests(tmp):
    for name, text, fmt in (("loon", LOON, "loon"),
                            ("surge", SURGE, "surge"),
                            ("egern", EGERN, "egern")):
        pmod, report = conv.convert(text, fmt, name, fetch_scripts=False)
        check(f"synthetic {name}: rule converted",
              "DOMAIN-SUFFIX,ads.example.com,REJECT" in pmod)
        check(f"synthetic {name}: nothing dropped",
              not report.data["dropped"], repr(report.data["dropped"]))
        node_check(f"synthetic-{name}", pmod, tmp)
    # Determinism, including script ids across conversions in one process.
    a, _ = conv.convert(EGERN, "egern", "x", fetch_scripts=False)
    b, _ = conv.convert(EGERN, "egern", "x", fetch_scripts=False)
    check("deterministic output", a == b)
    # Strict mode refuses a lossy conversion.
    with tempfile.TemporaryDirectory() as td:
        src = os.path.join(td, "bad.lpx")
        open(src, "w").write("#!name=X\n[Unknown]\nfoo = bar\n")
        r = subprocess.run([sys.executable, CONVERTER, src, "-o",
                            os.path.join(td, "x.pmod"), "--strict"],
                           capture_output=True, text=True)
        check("strict exits 3 on dropped items", r.returncode == 3,
              f"exit={r.returncode} {r.stderr[:200]}")
        check("strict still writes output",
              os.path.isfile(os.path.join(td, "x.pmod")))


def main():
    with tempfile.TemporaryDirectory() as tmp:
        sample_tests(tmp)
        synthetic_tests(tmp)
    print()
    if FAILURES:
        print(f"{len(FAILURES)} failure(s): {FAILURES}")
        return 1
    print("all tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
