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


# Egern module in the style of IBL3ND's YouTube module: Surge-style
# scripts fed through _compat.$argument, logical rules, top-level
# rewrites, mitm includes/excludes.
EGERN_COMPAT = """name: YT
description: d
compat_arguments:
  屏蔽按钮: 'true'
  label: ''
compat_arguments_schema:
  屏蔽按钮:
    name: 屏蔽按钮
    options: ['true', 'false']
rules:
  - and:
      match:
        - domain_suffix: {match: googlevideo.com}
        - protocol: {match: UDP}
      policy: REJECT
  - or:
      match:
        - domain: {match: a.example.com}
        - and:
            match:
              - domain_suffix: {match: b.example.com}
              - not:
                  match:
                    - dest_port: {match: '443'}
      policy: DIRECT
rewrites:
  - match: "(^https://x\\\\.example\\\\.com/.+?)&ctier=L(&.+)"
    actions:
      - redirect: {status: 302, location: "$1$2"}
  - match: "^https://www\\\\.example\\\\.com/api/stats/ads"
    actions:
      - respond: {status: 404}
  - match: "^https://www\\\\.example\\\\.com/timedtext\\\\?tlang=([^&#]+)$"
    actions:
      - respond: {status: 302, headers: {Location: "https://www.example.com/timedtext?subtype=Translate"}}
scriptings:
  - http_response:
      name: yt.response
      match: "^https://youtubei\\\\.googleapis\\\\.com/youtubei/v1/player"
      script_url: compat.js
      env:
        _compat.$argument: '{"hide":{{{屏蔽按钮}}},"label":"{{{label}}}"}'
      body_required: true
      binary_body: true
mitm:
  hostnames:
    includes: ['*.googlevideo.com', www.youtube.com]
    excludes: ['redirector*.googlevideo.com']
"""

COMPAT_JS = """
const opts = typeof $argument === "string" && !$argument.includes("{{{")
  ? JSON.parse($argument) : {};
$persistentStore.write(JSON.stringify(opts), "opts");
$done({ body: JSON.stringify(opts) });
"""


def egern_compat_tests(tmp):
    src_dir = os.path.join(tmp, "egern-compat")
    os.makedirs(src_dir)
    open(os.path.join(src_dir, "compat.js"), "w").write(COMPAT_JS)
    pmod, report = conv.convert(EGERN_COMPAT, "egern", "yt.yaml",
                                base_dir=src_dir, fetch_scripts=True)
    check("egern-compat: nothing dropped, no errors",
          not report.has_errors(),
          repr(report.data["dropped"]) + repr(
              [w for w in report.data["warnings"]
               if w["level"] == "error"]))
    check("egern-compat: logical rules converted",
          '"AND,((DOMAIN-SUFFIX,googlevideo.com),(PROTOCOL,UDP)),REJECT"'
          in pmod
          and '"OR,((DOMAIN,a.example.com),'
              '(AND,((DOMAIN-SUFFIX,b.example.com),'
              '(NOT,((DEST-PORT,443)))))),DIRECT"' in pmod,
          repr(rules_of(pmod)))
    check("egern-compat: rewrites -> urls + replies",
          report.data["converted"].get("url_rewrites") == 2
          and report.data["converted"].get("replies") == 1
          and '"$1$2"' in pmod and "status: 404" in pmod)
    check("egern-compat: decrypt exclusion first",
          report.data["decrypt_hosts"][0]
          == "-redirector*.googlevideo.com")
    check("egern-compat: script style detected as compat",
          report.data["scripts"][0].get("style") == "compat",
          repr(report.data["scripts"]))
    check("egern-compat: $argument built from settings",
          "String(pipe.settings.arg)" in pmod
          and "JSON.stringify(String(pipe.settings.label" in pmod)
    node_check("egern-compat", pmod, tmp)
    # Runtime: run the handler with a fake Pipe API. The label setting
    # holds quotes/backslashes; the $argument JSON must stay valid.
    if not shutil.which("node"):
        print("SKIP egern-compat runtime (no node)")
        return
    mod_path = os.path.join(tmp, "egern-compat.mjs")
    open(mod_path, "w", encoding="utf-8").write(pmod)
    harness = os.path.join(tmp, "harness.mjs")
    open(harness, "w", encoding="utf-8").write("""
import mod from %s;
const store = new Map();
const pipe = {
  settings: { arg: false, label: 'a"b\\c' },
  device: { system: "ios", language: "zh", model: "iPhone" },
  network: { wifi: null, ipv4: null, ipv6: null, dns: [],
             cellular: null },
  script: { name: "yt.response", type: "response" },
  storage: { get: (k) => store.get(k),
             set: (k, v) => store.set(k, v),
             delete: (k) => store.delete(k),
             keys: () => [...store.keys()] },
  notify: () => {},
};
const req = new Request(
  "https://youtubei.googleapis.com/youtubei/v1/player");
const res = new Response(new Uint8Array([1, 2, 3]),
                         { status: 200 });
const out = await mod.handlers["yt.response"].response(req, res, pipe);
const body = JSON.parse(await out.text());
if (body.hide !== false || body.label !== 'a"b\\c') {
  console.error("bad argument round-trip", body);
  process.exit(1);
}
if (JSON.parse(store.get("opts")).label !== 'a"b\\c') {
  console.error("bad persistent store round-trip");
  process.exit(1);
}
console.log("runtime ok");
""" % json.dumps(mod_path))
    r = subprocess.run(["node", harness], capture_output=True, text=True)
    check("egern-compat: runtime $argument round-trip",
          r.returncode == 0 and "runtime ok" in r.stdout,
          (r.stdout + r.stderr)[:400])


def main():
    with tempfile.TemporaryDirectory() as tmp:
        sample_tests(tmp)
        synthetic_tests(tmp)
        egern_compat_tests(tmp)
    print()
    if FAILURES:
        print(f"{len(FAILURES)} failure(s): {FAILURES}")
        return 1
    print("all tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
