#!/usr/bin/env python3
# attribute_upstreams.py — 上游逐源归因: 拉现行上游, 统计每源对现
# blacklist/whitelist 的覆盖与独有贡献, 无源部分 = 自家/历史存量。
# 用法: python3 scripts/attribute_upstreams.py [--out FILE]
# 口径与 daily_merge_review.py 一致 (复用其 SOURCES/parse_text/rule_core)。
import argparse, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from daily_merge_review import SOURCES, fetch, parse_text, rule_core, ROOT

def cores(path):
    out = set()
    for line in Path(path).read_text(errors="replace").splitlines():
        c = rule_core(line)
        if c:
            out.add(c.lower())
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    args = ap.parse_args()
    black, white = cores(ROOT / "blacklist.txt"), cores(ROOT / "whitelist.txt")
    rows, src_count, allow_count = [], {}, {}
    fetched = []
    for kind, label, url, _section in SOURCES:
        try:
            text = fetch(url)
        except Exception as e:
            # raw.githubusercontent 不通时走 jsDelivr 镜像兜底
            mirror = None
            if url.startswith("https://raw.githubusercontent.com/"):
                parts = url[len("https://raw.githubusercontent.com/"):].split("/", 3)
                if len(parts) == 4:
                    mirror = (f"https://cdn.jsdelivr.net/gh/{parts[0]}/{parts[1]}"
                              f"@{parts[2]}/{parts[3]}")
            try:
                text = fetch(mirror) if mirror else (_ for _ in ()).throw(e)
            except Exception as e2:
                rows.append(f"| {label} | 下载失败 {e2} | - | - |")
                continue
        if label == "oisd-small":
            import re
            text = "\n".join("||" + m.group(1) + "^" for m in
                             (re.match(r"^\*\.(.+)$", l.strip())
                              for l in text.splitlines()) if m)
        plain, wild = parse_text(text)
        fetched.append((kind, label, plain | wild))
        for d in plain | wild:
            (src_count if kind == "block" else allow_count)[d] = \
                (src_count if kind == "block" else allow_count).get(d, 0) + 1
    lines = ["# 上游逐源归因", "",
             f"现黑名单 {len(black)} 条, 白名单 {len(white)} 条。", "",
             "| 上游 | 上游条数 | 覆盖现名单 | 独有(仅此源) |",
             "|---|---|---|---|"]
    lines += rows
    for kind, label, up in fetched:
        target = black if kind == "block" else white
        counts = src_count if kind == "block" else allow_count
        covered = up & target
        sole = sum(1 for d in covered if counts.get(d, 0) == 1)
        lines.append(f"| {label} ({kind}) | {len(up)} | {len(covered)} | {sole} |")
    for name, target, counts in (("黑名单自家/历史存量", black, src_count),
                                 ("白名单自家/历史存量", white, allow_count)):
        n = sum(1 for d in target if counts.get(d, 0) == 0)
        lines.append(f"| {name} | - | {n} | {n} |")
    out = "\n".join(lines) + "\n"
    if args.out:
        Path(args.out).write_text(out)
    print(out)

if __name__ == "__main__":
    main()
