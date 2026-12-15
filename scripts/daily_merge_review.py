#!/usr/bin/env python3
# daily_merge_review.py — GitHub Actions 每日: 拉上游合并 + 自动审查。
# 口径与本地 merge-ad-dns-upstreams.sh / review-cloud-rules.py 一致:
#   上游 Kuner 黑/白 + 海哥 hg1/hg2 + anti-AD + banad dnslist + oisd small + 秋风广告规则
#   白名单优先; review-rejected.txt 驳回清单永久剔除; 关键主域裸整域不加;
#   明确误杀形态 (业务/图片CDN/验证码/公共CDN/短子串通配) 新增不入黑名单;
#   拿不准的存量可疑条目写入 REVIEW-REPORT.md 待人工看, 不自动删。
# 护栏: 上游失败>2 / 新增异常 / 条数大幅变化 -> 退出非0, workflow 不提交。
# 输出规范化 (2026-12-15): 只输出模块 parse-rules 真正生效的规则, 一行一条,
# 无注释/空行/重复/无效/护栏丢弃行, 文件行数 = 生效条数 (纯域名+通配)。
# 父域覆盖子域保留: IP 层按子域解析 IP, 删了伤 IP 拦截 (2026-12-13 已定)。
import hashlib, re, sys, urllib.request
from datetime import datetime, timezone, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCES = [
    ("block", "kuner-black", "https://raw.githubusercontent.com/Kuner-mw/DNS-Kuner/main/FilterRules/blacklist.txt", "Kuner 黑名单"),
    ("allow", "kuner-allow", "https://raw.githubusercontent.com/Kuner-mw/DNS-Kuner/main/FilterRules/allowlist.txt", "Kuner 白名单"),
    ("block", "hg1", "https://raw.githubusercontent.com/2771936993/HG/main/hg1.txt", "海哥 hg1"),
    ("allow", "hg2", "https://raw.githubusercontent.com/2771936993/HG/main/hg2.txt", "海哥 hg2"),
    ("block", "anti-ad", "https://anti-ad.net/domains.txt", "anti-AD"),
    ("block", "banad-dnslist", "https://raw.githubusercontent.com/damengzhu/banad/main/dnslist.txt", "banad DNS 规则"),
    ("block", "oisd-small", "https://small.oisd.nl/domainswild", "oisd small"),
    ("block", "awavenue", "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/AWAvenue-Ads-Rule.txt", "秋风广告规则"),
]
CRITICAL_BARE = set("""example.com gifshow.com ksapisrv.com kwaizt.com kuaishouzt.com
wsukwai.com yximgs.com kuaishou.com kwai.com kwaishop.com kuaixiaodian.com k-dyn.com
kwaicdn.com douyin.com snssdk.com toutiao.com byteimg.com bytedance.com qq.com
wechat.com alipay.com taobao.com tmall.com jd.com pinduoduo.com yangkeduo.com
bilibili.com bilivideo.com weibo.com weibo.cn baidu.com meituan.com dianping.com
xiaohongshu.com zhihu.com apple.com google.com microsoft.com aliyun.com 163.com
sina.com.cn voicecloud.cn""".split())
EXCLUDE_WILD = {"*toutiao*", "*gifshow.com*", "*open*kuaishou*", "*kwai*", "*kuaishou*"}
# 明确误杀形态: 新增命中直接不入黑名单 (与 2026-12-15 预审驳回口径一致)
CLEAR_FP = re.compile(
    r"(^|[.-])(api|passport|login|auth|account|pay|payment|checkout|order|cart|trade|"
    r"cashier|video|vod|play|stream|live|cdn|img|image|static|media|music|audio|"
    r"download|update|upgrade|gateway|core|normal|captcha|verify)([.-]|$)"
    r"|(pddpic|douyinpic|byteimg|ecombdimg|bdxiguaimg|yximgs|bootcdn|bootcss|unpkg|"
    r"staticfile|jsdelivr|cloudflare|fqnovel|fqnovelvod)\.")
ADLOG = re.compile(r"(^|[.-])(ad|ads|adx|adv|banner|pop|popup|sdk|union|log|logs|upload|"
                   r"report|collect|tracker|tracking|track|analytics|telemetry|crash|"
                   r"beacon|stat|stats|metrics|monitor|applog|dreport|catdot)([.-]|$)")
BIG_BRAND = re.compile(r"(^|\.)(qq\.com|baidu\.com|alipay\.com|taobao\.com|tmall\.com|"
                       r"jd\.com|bilibili\.com|douyin\.com|kuaishou\.com|apple\.com|"
                       r"google\.com|microsoft\.com|aliyun\.com|163\.com|weibo\.com|"
                       r"zhihu\.com|meituan\.com|pinduoduo\.com|bytedance\.com|"
                       r"snssdk\.com|toutiao\.com)$")
DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")

def parse_text(text):
    """与模块 parse_rules_file awk 版等价: 返回 (plain set, wild set)。"""
    plain, wild = set(), set()
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s[0] in "!#":
            continue
        if s.startswith("@@||"):
            s = s[4:]
        elif s.startswith("||"):
            s = s[2:]
        elif s.startswith("|"):
            s = s[1:]
        for sep in "^$":
            p = s.find(sep)
            if p >= 0:
                s = s[:p]
        parts = s.split()
        if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1", "::"):
            d = parts[1]
        elif len(parts) == 1:
            d = parts[0]
        else:
            continue
        d = d.lower().rstrip(".")
        if d.startswith("*."):
            d = d[2:]
        if not d or "/" in d:
            continue
        if "*" in d:
            if re.search(r"[^a-z0-9.*-]", d) or re.fullmatch(r"\*+", d):
                continue
            lit = d.replace("*", "")
            if not lit or not re.search(r"[a-z0-9]", lit) or len(d) > 253:
                continue
            wild.add(d)
        elif DOMAIN_RE.match(d):
            plain.add(d)
    return plain, wild

def parents(d):
    p = d.split(".")
    return [".".join(p[i:]) for i in range(1, len(p) - 1)]

def rule_core(line):
    r = line.strip()
    if not r or r[0] in "#!":
        return None
    core = r[2:] if r.startswith("@@") else r
    c = re.sub(r"\$.*$", "", core)
    if c.startswith("||"):
        return c[2:].rstrip("^")
    return c.rstrip("^")

# --- 模块 parse-rules 口径 (daemon parsecmd.go / list.go 同表) ---
PROTECTED_BARE = set("""gifshow.com ksapisrv.com kwaizt.com kuaishouzt.com kwaishop.com
kuaixiaodian.com wsukwai.com kwaicdn.com k-dyn.com yximgs.com kuaishou.com kwai.com
douyin.com snssdk.com toutiao.com bytedance.com byteimg.com qq.com wechat.com
alipay.com taobao.com tmall.com jd.com pinduoduo.com yangkeduo.com bilibili.com
bilivideo.com weibo.com weibo.cn baidu.com""".split())
SHARED_SUFFIX = set("""cloudfront.net github.io gitlab.io googleapis.com
googleusercontent.com amazonaws.com amazonaws.com.cn akamai.net akamaiedge.net
akamaized.net edgesuite.net edgekey.net fastly.net azureedge.net azurefd.net
cloudflare.net githubusercontent.com appspot.com firebaseapp.com web.app
netlify.app vercel.app herokuapp.com s3.amazonaws.com com.cn net.cn org.cn
gov.cn co.uk com.tw com.hk co.jp co.kr com.au com.br""".split())
COMMON_TLDS = set("""app arpa asia audio biz blog cc click cloud club cn com company
corp dev digital download edu fun game games global gov group home host icu info
int internal io lan link live local lol mail me media mil mobi name net network
news online onion org photo pics play press pro run shop site space store stream
systems tech today top tv video vip wang website wiki work world xin xyz zone""".split())
# 原 whitelist 里的护栏裸域 (模块从不生效, 规范化后不再输出); 合并过滤仍按
# 旧口径把它们当放行父域, 免得规范化后上游拦截子域突然涌入。
LEGACY_ALLOW_BARE = {"byteimg.com", "baidu.com", "gov.cn", "jd.com", "yangkeduo.com"}

def _valid_wild_module(d):
    if not d or len(d) > 253 or re.search(r"[^a-z0-9.*-]", d):
        return False
    if not re.search(r"[a-z0-9]", d):
        return False
    if max(len(x) for x in d.split("*")) < 3:
        return False
    labels = [x for x in d.replace("*", "").split(".") if x]
    if not labels:
        return False
    if len(labels) == 1:
        return len(labels[0]) >= 4 and labels[0] not in COMMON_TLDS
    return any(len(x) >= 3 and x not in COMMON_TLDS for x in labels)

def _glob_match(pat, dom):
    segs = pat.split("*")
    leading, trailing = pat.startswith("*"), pat.endswith("*")
    if not leading and not trailing and len(segs) == 1:
        return dom == pat
    if pat.startswith("*.") and dom == pat[2:]:
        return True
    pos, lo = 0, 1
    if not leading:
        if not dom.startswith(segs[0]):
            return False
        pos = len(segs[0])
    hi, trail = len(segs), ""
    if not trailing and hi > lo:
        trail, hi = segs[hi - 1], hi - 1
    for seg in segs[lo:hi]:
        if not seg:
            continue
        i = dom.find(seg, pos)
        if i < 0:
            return False
        pos = i + len(seg)
    if trail:
        return dom.endswith(trail) and len(dom) - len(trail) >= pos
    return True

def _wild_equiv_protected(pat):
    return any(_glob_match(pat, d) and _glob_match(pat, "x." + d)
               for d in PROTECTED_BARE)

def module_rule(line, kind):
    """一行 -> (去重键, 规范行) 或 None; 口径同模块 parse-rules。"""
    s = line.strip()
    if not s or s[0] in "!#":
        return None
    if s.startswith("@@||"):
        s = s[4:]
    elif s.startswith("||"):
        s = s[2:]
    elif s.startswith("|"):
        s = s[1:]
    important = False
    if "$" in s:
        for opt in s[s.index("$") + 1:].split(","):
            o = opt.strip().lower()
            if o == "badfilter":
                return None
            if o == "important":
                important = True
    if "^" in s:
        s = s[:s.index("^")]
    if "$" in s:
        s = s[:s.index("$")]
    fields = s.split()
    if len(fields) >= 2 and fields[0] in ("0.0.0.0", "127.0.0.1", "::"):
        d = fields[1]
    elif len(fields) == 1:
        d = fields[0]
    else:
        return None
    d = d.lower()
    if d.endswith("."):
        d = d[:-1]
    if d.startswith("*."):
        d = d[2:]
    if not d or "/" in d:
        return None
    prefix = "@@" if kind == "allow" else ""
    suffix = "^$important" if important else "^"
    if "*" in d:
        if not _valid_wild_module(d) or _wild_equiv_protected(d):
            return None
        return (("!" if important else "") + d, f"{prefix}||{d}{suffix}")
    if not DOMAIN_RE.match(d) or d in PROTECTED_BARE or d in SHARED_SUFFIX:
        return None
    return (("!" if important else "") + d, f"{prefix}||{d}{suffix}")

def normalize_lines(lines, kind):
    """去注释/空行/重复/模块无效行; 保留首次出现顺序与父域覆盖子域。"""
    out, seen = [], set()
    stats = {"comment_blank": 0, "dup": 0, "invalid": 0}
    for line in lines:
        if not line.strip() or line.strip()[0] in "!#":
            stats["comment_blank"] += 1
            continue
        r = module_rule(line, kind)
        if r is None:
            stats["invalid"] += 1
            continue
        if r[0] in seen:
            stats["dup"] += 1
            continue
        seen.add(r[0])
        out.append(r[1])
    return out, stats

def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "ad-dns-daily-review/1.0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode(errors="replace")

def main():
    date = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d")
    black_path, white_path = ROOT / "blacklist.txt", ROOT / "whitelist.txt"
    black_lines = black_path.read_text(errors="replace").splitlines()
    white_lines = white_path.read_text(errors="replace").splitlines()
    before_b, before_w = len(black_lines), len(white_lines)

    my_block, my_block_w = parse_text("\n".join(black_lines))
    my_allow, my_allow_w = parse_text("\n".join(white_lines))
    safety_plain, _ = parse_text((ROOT / "scripts/safety-whitelist.txt").read_text(errors="replace"))
    allow_plain = my_allow | safety_plain | LEGACY_ALLOW_BARE
    allow_parents = set()
    for d in allow_plain:
        allow_parents.update(parents(d))

    # 驳回清单: 精确规则 + 域名/通配排除集
    rejected_rules, rej_domains, rej_wild = set(), set(), set()
    rej_file = ROOT / "review-rejected.txt"
    if rej_file.exists():
        for line in rej_file.read_text(errors="replace").splitlines():
            r = line.strip()
            if not r or r[0] in "#!":
                continue
            rejected_rules.add(r)
            core = rule_core(r) or ""
            if "*" in core:
                rej_wild.add(core.lower())
            elif core:
                rej_domains.add(core.lower().lstrip("*."))
    exclude_domains = CRITICAL_BARE | SHARED_SUFFIX | rej_domains
    exclude_wild = EXCLUDE_WILD | rej_wild

    # --- 存量自动审查: 只删明确项 (驳回清单 / 白名单冲突 / 关键裸整域) ---
    removed = []
    kept_lines = []
    for line in black_lines:
        r = line.strip()
        core = rule_core(line)
        drop = None
        if r in rejected_rules:
            drop = "审查驳回清单"
        elif core and "*" not in core:
            dom = core.lower().lstrip("*.")
            if dom in CRITICAL_BARE and len(dom.split(".")) <= 2:
                drop = "关键主域裸整域"
            elif dom in my_allow:
                drop = "黑白冲突(白名单优先)"
        if drop:
            removed.append((r, drop))
        else:
            kept_lines.append(line)
    black_lines = kept_lines
    my_block, my_block_w = parse_text("\n".join(black_lines))

    # --- 拉上游合并 ---
    all_plain = my_block | my_allow
    all_wild = my_block_w | my_allow_w
    report_src, failures = [], 0
    total_new_b = total_new_w = total_fp = 0
    for kind, label, url, section in SOURCES:
        try:
            text = fetch(url)
        except Exception as e:
            failures += 1
            report_src.append(f"| {label} | 下载失败 {e} |")
            print(f"FAIL {label}: {e}")
            continue
        if label == "oisd-small":
            text = "\n".join("||" + m.group(1) + "^" for m in
                             (re.match(r"^\*\.(.+)$", l.strip()) for l in text.splitlines()) if m)
        up_plain, up_wild = parse_text(text)
        new_plain = sorted(up_plain - all_plain)
        new_wild = sorted(up_wild - all_wild)
        fp = 0
        if kind == "block":
            kept = []
            for d in new_plain:
                if any(p in my_block for p in parents(d)):
                    fp += 1  # 后缀覆盖去重: 父域已拦, 子域不用重复加
                elif (d in exclude_domains or d in allow_plain or d in allow_parents
                        or any(p in allow_plain for p in parents(d))):
                    fp += 1
                elif CLEAR_FP.search(d) and not ADLOG.search(d):
                    fp += 1  # 明确误杀形态, 不入黑名单
                else:
                    kept.append(d)
            new_plain = kept
            kept_w = []
            for w in new_wild:
                inner = w.strip("*")
                if (w in exclude_wild or len(inner) <= 8
                        or not _valid_wild_module(w) or _wild_equiv_protected(w)):
                    fp += 1
                else:
                    kept_w.append(w)
            new_wild = kept_w
        else:
            # 放行侧同样按模块口径过滤, 否则规范化删掉的护栏裸域/
            # 无效通配每天被上游重新加回。
            kept = [d for d in new_plain
                    if d not in PROTECTED_BARE and d not in SHARED_SUFFIX]
            fp += len(new_plain) - len(kept)
            new_plain = kept
            kept_w = [w for w in new_wild
                      if _valid_wild_module(w) and not _wild_equiv_protected(w)]
            fp += len(new_wild) - len(kept_w)
            new_wild = kept_w
        if new_plain or new_wild:
            target = black_lines if kind == "block" else white_lines
            target += [("||" + d + "^") if kind == "block" else ("@@||" + d + "^") for d in new_plain]
            target += [(("||" + w + "^") if kind == "block" else ("@@||" + w + "^")) for w in new_wild]
            all_plain.update(new_plain)
            all_wild.update(new_wild)
            if kind == "block":
                my_block.update(new_plain)
            if kind == "block":
                total_new_b += len(new_plain) + len(new_wild)
            else:
                total_new_w += len(new_plain) + len(new_wild)
        total_fp += fp
        report_src.append(f"| {label} | 新增 {len(new_plain) + len(new_wild)}，审查剔除 {fp} |")
        print(f"OK {label}: new={len(new_plain) + len(new_wild)} fp_skipped={fp}")

    # --- 输出规范化: 行数 = 模块生效条数 ---
    black_lines, norm_b = normalize_lines(black_lines, "block")
    white_lines, norm_w = normalize_lines(white_lines, "allow")
    print(f"NORMALIZE block comment_blank={norm_b['comment_blank']} dup={norm_b['dup']} "
          f"invalid={norm_b['invalid']} -> {len(black_lines)}")
    print(f"NORMALIZE allow comment_blank={norm_w['comment_blank']} dup={norm_w['dup']} "
          f"invalid={norm_w['invalid']} -> {len(white_lines)}")

    # --- 护栏 ---
    after_b, after_w = len(black_lines), len(white_lines)
    problems = []
    if failures > 2:
        problems.append(f"上游下载失败 {failures} 个")
    if after_b < 100000 or abs(after_b - before_b) > max(8000, before_b * 0.05):
        problems.append(f"黑名单行数异常 {before_b} -> {after_b}")
    if total_new_b > 8000 or total_new_w > 500:
        problems.append(f"新增异常 block={total_new_b} allow={total_new_w}")
    if len(removed) > 1000:
        problems.append(f"自动删除异常 {len(removed)} 条")
    if problems:
        print("GUARD ABORT: " + "; ".join(problems))
        return 1

    # --- 存量可疑待审 (只报告不删, 口径同 review-cloud-rules.py) ---
    pending = []
    seen = set()
    for line in black_lines:
        r = line.strip()
        core = rule_core(line)
        if not core or r in seen or r.startswith("@@"):
            continue
        seen.add(r)
        dom = core.lower().lstrip("*.")
        score, reasons = 0, []
        if any(p in my_allow for p in parents(dom)):
            score += 85; reasons.append("位于白名单放行域之下")
        if dom in allow_parents:
            score += 80; reasons.append("白名单子域的父域整片连带")
        if "*" in core:
            inner = core.strip("*|^@")
            if len(inner) <= 8:
                score += 65; reasons.append("通配过宽")
            elif core.startswith("*") and core.endswith("*"):
                score += 45; reasons.append("子串通配易误伤")
            else:
                score += 20; reasons.append("通配规则")
        if CLEAR_FP.search(dom):
            score += 35; reasons.append("业务/图片CDN形态")
        if BIG_BRAND.search(dom) and len(dom.split(".")) <= 3:
            score += 25; reasons.append("大厂主域连带")
        if ADLOG.search(dom):
            score -= 45
        if score >= 40:
            pending.append((score, r, "、".join(reasons)))
    pending.sort(key=lambda x: -x[0])

    black_path.write_text("\n".join(black_lines) + "\n")
    white_path.write_text("\n".join(white_lines) + "\n")
    rep = [f"# 每日自动审查报告 {date}", "",
           f"- 黑名单 {before_b} -> {after_b} 行，白名单 {before_w} -> {after_w} 行",
           f"- 新增拦截 {total_new_b}，新增放行 {total_new_w}，审查剔除新增误杀形态 {total_fp}",
           f"- 存量自动删除 {len(removed)} 条（驳回清单/黑白冲突/关键裸整域）",
           f"- 待人工看可疑 {len(pending)} 条（只报告，未自动删）",
           f"- 规范化清理：黑名单去注释空行 {norm_b['comment_blank']}、重复 {norm_b['dup']}、"
           f"模块无效 {norm_b['invalid']}；白名单去注释空行 {norm_w['comment_blank']}、"
           f"重复 {norm_w['dup']}、模块无效 {norm_w['invalid']}（文件行数=生效条数）", "",
           "| 上游 | 结果 |", "|---|---|"] + report_src + ["", "## 自动删除", ""]
    rep += [f"- `{r}` — {why}" for r, why in removed] or ["- 无"]
    rep += ["", "## 待人工看（按风险分）", ""]
    rep += [f"- [{s}] `{r}` — {why}" for s, r, why in pending[:300]] or ["- 无"]
    (ROOT / "REVIEW-REPORT.md").write_text("\n".join(rep) + "\n")
    print(f"TOTAL new_block={total_new_b} new_allow={total_new_w} fp={total_fp} "
          f"removed={len(removed)} pending={len(pending)}")
    print(f"blacklist {before_b}->{after_b} whitelist {before_w}->{after_w}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
