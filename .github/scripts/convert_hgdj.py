#!/usr/bin/env python3
"""Convert Tartarus2014's hgdj.lpx (Loon plugin, rules only) to a Pipe .pmod sub-module.

Usage: convert.py <upstream.lpx> <output.pmod> [version]
Prints JSON {rules, name}. Exits 1 without writing if upstream format
changed unexpectedly (sections other than [Rule], scripts, unknown rule types).
"""
import json, re, sys

RULE_TYPES = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6",
              "GEOIP", "FINAL", "USER-AGENT", "URL-REGEX", "PROCESS-NAME"}

def main():
    src, out = sys.argv[1], sys.argv[2]
    version = sys.argv[3] if len(sys.argv) > 3 else "1.0.0"
    text = open(src, encoding="utf-8").read()
    meta, section, items = {}, None, []  # items: ("comment", s) | ("rule", s)
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("#!"):
            m = re.match(r"#!(\w+)\s*=\s*(.*)", line)
            if m:
                meta[m.group(1)] = m.group(2).strip()
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            if section.lower() != "rule":
                sys.exit(f"unexpected section [{section}]: manual port needed")
            continue
        if not line:
            continue
        if section is None:
            continue
        if line.startswith("#") or line.startswith("//"):
            items.append(("comment", line.lstrip("#/ ").strip()))
            continue
        rtype = line.split(",", 1)[0].strip().upper()
        if rtype not in RULE_TYPES:
            sys.exit(f"unrecognized rule line: {line}")
        if rtype == "IP-CIDR6":
            line = "IP-CIDR," + line.split(",", 1)[1]
        items.append(("rule", line))
    rules = [v for k, v in items if k == "rule"]
    if not rules:
        sys.exit("no rules found")
    name = meta.get("name", "红果短剧广告拦截")
    desc = meta.get("desc", "")
    if desc and not desc.endswith("。"):
        desc += "。"
    lines = [
        "// @pipe-pmod 1 module",
        f"// {name}的 Pipe 移植版，原为 Loon 插件 hgdj.lpx。",
        "// 原作 Tartarus2014：https://github.com/Tartarus2014/Loon-Script",
        "// 规则原文嵌入；上游更新由 Muse 自动重新转换并上传到 H-kl/pipe。",
        "/** @satisfies {PmodSubModule} */",
        "export default {",
        "  meta: {",
        f'    name: {json.dumps(name, ensure_ascii=False)},',
        f'    desc: {json.dumps(desc, ensure_ascii=False)},',
        '    author: "Tartarus2014",',
        f'    category: {json.dumps(meta.get("tag", "去广告"), ensure_ascii=False)},',
        f'    homepage: {json.dumps(meta.get("homepage", "https://github.com/Tartarus2014/Loon-Script"))},',
    ]
    if meta.get("icon"):
        lines.append(f'    icon: {json.dumps(meta["icon"])},')
    lines += [
        f'    version: {json.dumps(version)},',
        "  },",
        "  configure(ctx) {",
        "    ctx.rules([",
    ]
    for kind, val in items:
        if kind == "comment":
            lines.append(f"      // {val}")
        else:
            lines.append(f"      {json.dumps(val, ensure_ascii=False)},")
    lines += ["    ]);", "  },", "};", ""]
    open(out, "w", encoding="utf-8").write("\n".join(lines))
    print(json.dumps({"rules": len(rules), "name": name}, ensure_ascii=False))

if __name__ == "__main__":
    main()
