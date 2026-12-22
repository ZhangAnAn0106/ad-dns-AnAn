#!/usr/bin/env python3
# daily_merge_review.py — GitHub Actions 每日: 拉上游合并 + 自动审查。
# 口径与本地 merge-ad-dns-upstreams.sh / review-cloud-rules.py 一致:
#   上游 Kuner 白 + 海哥 hg1/hg2 + anti-AD + banad dnslist + oisd small + 秋风广告规则
#   Kuner 黑名单已移除 (2026-12-22): 独有仅42条且17条中危、多为子串通配,
#   以免误杀为准不值得保留; 其独有条目已入 review-rejected 防加回。
#   白名单优先; review-rejected.txt 驳回清单永久剔除; 关键主域裸整域不加;
#   明确误杀形态 (业务/图片CDN/验证码/公共CDN/短子串通配) 新增不入黑名单;
#   拿不准的存量可疑条目写入 REVIEW-REPORT.md 待人工看, 不自动删。
# 智能 AI 打分审核 (2026-12-19 并入, 口径同模块 learnai 先验 +
#   2026-12-19 云端规则 AI 审核报告): 每条黑名单规则算 AI 广告分
#   (强/弱广告词、业务词、数字比、熵、随机串、标签形态) 再叠业务
#   后缀/共享 CDN/保险丝放行冲突/通配形态/上游印证算误杀风险分
#   0-100。高危 >=70: 新增自动拦下不进黑名单, 存量自动删除, 并
#   写入 review-rejected.txt 永久剔除 + 报告列明。2026-12-22 起以免
#   误杀为准: 新增中危 >=40 也不入黑名单 (存量精确域名不批量删,
#   只删 fp_first_reject 命中的明确误杀面)。护栏不变。
# 护栏: 上游失败>2 / 新增异常 / 条数大幅变化 -> 退出非0, workflow 不提交。
# 输出规范化 (2026-12-15): 只输出模块 parse-rules 真正生效的规则, 一行一条,
# 无注释/空行/重复/无效/护栏丢弃行, 文件行数 = 生效条数 (纯域名+通配)。
# 父域覆盖子域冗余瘦身 (2026-12-21): IP 拦截层已取消 (r16), 父域已拦/已放行时
# 子域重复条目删除不降拦截; $important 条目保留。存量一次删 9452 条。
import hashlib, math, re, sys, urllib.request
from datetime import datetime, timezone, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCES = [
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
EXCLUDE_WILD = {"*toutiao*", "*gifshow.com*", "*gifshow*", "*open*kuaishou*", "*kwai*",
                "*kuaishou*", "*bytedance*", "*zijieapi*", "*snssdk*", "*douyin*",
                "*byteimg*", "*amemv*", "*pstatp*", "*fqnovel*", "*ecombdapi*"}  # 裸子串通配连坐业务域, 永不入黑名单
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
# 2026-12-19 Nora 选2: hicloud 整域白名单收窄为 grs 业务子域, 华为日志/指标
# 5 条入黑名单; 上游放行侧再报 hicloud.com 整域不加回, 防收窄被每日合并冲掉。
ALLOW_EXCLUDE = {"hicloud.com"}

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
               for d in PROTECTED_BARE | ALLOW_EXCLUDE)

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
    """去注释/空行/重复/模块无效行; 保留首次出现顺序。
    父域覆盖子域冗余瘦身: 纯域名条目被同表父域覆盖且非 $important 时删除
    (父域已拦/已放行, 子域重复; IP 层已取消, 不再需要子域解析)。"""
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
    plain = {k.lstrip("!") for k in seen if "*" not in k}
    slimmed = []
    for line in out:
        core = rule_core(line) or ""
        if ("*" not in core and "$important" not in line
                and any(par in plain for par in parents(core.lower()))):
            stats["dup"] += 1
            continue
        slimmed.append(line)
    return slimmed, stats


# --- 智能 AI 打分审核 (口径同模块 engine/learnai.rs 先验权重) ---
AI_STRONG_KW = set("""ad ads adx adservice adserver advert advertising banner
track tracker tracking analytics telemetry beacon pixel sponsor promo
promotion marketing attribution fingerprint audience impression click cpc
cpm popunder popup interstitial monetization adsdk admob gdt pangolin""".split())
AI_WEAK_KW = set("""log logs stat stats metrics collect collector report
crash monitor probe sdk push notice recommend rec event events profile
device identify segment insight measure measurement experiment abtest
growth retention""".split())
AI_BUSINESS_KW = set("""api www mail login auth pay payment search video
live shop store bank gov edu news music game cloud cdn img image static
download upload account user order ticket map weather health school
work""".split())
# 抖音/字节业务后缀 (engine/domain.rs BUSINESS_SUFFIXES 同表)
BUSINESS_SUFFIXES = set("""douyin.com douyinec.com ecombdapi.com
ecombdimg.com ecombdstatic.com douyinstatic.com douyincdn.com
jinritemai.com douyinpay.com bytedancepay.com bytedance.com snssdk.com
amemv.com douyinvod.com douyinpic.com byteimg.com pstatp.com
zijieapi.com ndcpp.com ndcimgs.com iesdouyin.com toutiaoimg.com
toutiaovod.com toutiaoapi.com bytedanceapi.com volces.com
byte008.com""".split())
# 业务域内广告/日志保拦子域 (BUSINESS_KEEP_BLOCK_SUFFIXES 同表)
KEEP_BLOCK_SUFFIXES = set("""ad.douyin.com ad.ecombdimg.com
pangolin-sdk-toutiao.com pangolin-sdk-toutiao1.com
pangolin-sdk-toutiao-b.com pglstatp-toutiao.com
gromore.pangolin-sdk-toutiao.com log.zijieapi.com mssdk.volces.com
mssdk-bu.bytedance.com apmplus.volces.com
minigame-normal-lf.zijieapi.com minigame-normal-hl.zijieapi.com
minigame-normal-lq.zijieapi.com""".split())
# 保险丝放行表 (daemon legacy.rs ECOM_ALLOW + COOLAPK_ALLOW 同表):
# 与之冲突的云端黑条目模块侧会被救回, 属脏条目, 高危删。
FUSE_ALLOW = set("""ecomuser.snssdk.com ecom-normal-m.ecombdapi.com
ecom3-normal-m-hj.ecombdapi.com ecom3-normal-hl.ecombdapi.com
ecom5-normal-m-hj.ecombdapi.com ecset5-core-m-hj.ecombdapi.com
growth5-normal-m-hj.ecombdapi.com p26-item.ecombdimg.com
p3-cm-sign.ecombdimg.com mall.douyin.com ec.douyin.com life.douyin.com
order.douyin.com pay.douyin.com douyinpay.com sso.douyin.com
login.douyin.com sso.bytedance.com passport.bytedance.com
pay.bytedance.com ecom5-normal-lq.ecombdapi.com
ecom5-normal-xh.ecombdapi.com ecom5-normal-lf.ecombdapi.com
stark-gate.zijieapi.com verify-hj.zijieapi.com scc.bytedance.com
pitaya.bytedance.com frontier.snssdk.com api.amemv.com aweme.snssdk.com
webcast.amemv.com vcs-hj.zijieapi.com vc-gate.ndcpp.com
lf3-vccdn.ndcpp.com lf6-vccdn.ndcpp.com lf9-vccdn.ndcpp.com
coolapk.com coolapkmarket.com dun.163.com cstaticdun.126.net shuzilm.cn
tpns.tencent.com cmpassport.com e.189.cn tnc0-aliec2.zijieapi.com
tnc0-alisc1.zijieapi.com tnc0-bjlgy.zijieapi.com tnc11-bjlgy.zijieapi.com
tnc3-aliec1.zijieapi.com tnc3-aliec2.zijieapi.com tnc3-aliec2.snssdk.com
tnc3-aliec2.toutiaoapi.com tnc3-alisc1.snssdk.com
tnc3-alisc1.toutiaoapi.com tnc3-bjlgy.snssdk.com tnc3-bjlgy.toutiaoapi.com
tnc16-alisg.isnssdk.com tnc16-useast1a.isnssdk.com sdk.e.qq.com
android.bugly.qq.com baichuan-sdk.alicdn.com i.gtimg.cn
qzonestyle.gtimg.cn umengacs.m.taobao.com
umengjmacs.m.taobao.com""".split())
SHARED_CDN = set("""cloudfront.net akamai.net akamaiedge.net
akamaized.net edgesuite.net edgekey.net fastly.net azureedge.net
azurefd.net cloudflare.net cdn77.org keycdn.com b-cdn.net llnwd.net
cdngc.net googleusercontent.com amazonaws.com githubusercontent.com
amemv.com snssdk.com byteimg.com pstatp.com zijieapi.com douyincdn.com
douyinstatic.com douyinvod.com douyinpic.com toutiaoapi.com
bytedanceapi.com volces.com ndcpp.com ndcimgs.com iesdouyin.com
toutiaoimg.com toutiaovod.com""".split())
AI_HIGH = 70   # 高危: 自动拦下/删除
AI_MID = 40    # 中危: 新增不入 (免误杀); 存量精确域名只报告

def _suffix_hit(dom, table):
    return any(dom == suf or dom.endswith("." + suf) for suf in table)

def ai_ad_score(dom):
    """learnai 先验逻辑回归 (token 哈希桶未训练权重为 0, 不计)。
    返回 (广告分 0-1, strong, weak, business)。"""
    name = dom.replace("*", ".").strip(".")
    labels = [x for x in name.split(".") if x]
    toks = []
    for lab in labels:
        toks += [t for t in re.split(r"[^a-z]+", lab) if len(t) >= 2]
    strong = sum(t in AI_STRONG_KW for t in toks)
    weak = sum(t in AI_WEAK_KW for t in toks)
    business = sum(t in AI_BUSINESS_KW for t in toks)
    n = max(len(name), 1)
    digits = sum(c.isdigit() for c in name)
    letters = sum(c.isalpha() for c in name)
    vowels = sum(c in "aeiou" for c in name)
    freq = {}
    for c in name:
        freq[c] = freq.get(c, 0) + 1
    entropy = -sum((v / n) * math.log2(v / n) for v in freq.values())
    longest = max((len(x) for x in labels), default=0)
    vowel_ratio = vowels / letters if letters else 0.0
    random_like = longest >= 12 and (vowel_ratio < 0.22
                                     or digits / n > 0.25 or entropy > 3.6)
    ad_shape = name.startswith("ad") or ".ad" in name or "-ad" in name
    z = (-2.2 + 2.4 * min(strong, 3) + 0.9 * min(weak, 3)
         - 1.6 * min(business, 3) + 1.2 * digits / n
         + 0.5 * max(-1.5, min(2.0, entropy - 3.0))
         + 0.4 * min(longest / 24.0, 1.5)
         + 0.25 * max(0.0, min(4.0, len(labels) - 2)) * 0.5
         + 0.3 * min(name.count("-"), 4) * 0.5
         + 0.8 * max(-0.4, min(0.4, 0.38 - vowel_ratio)) * 2
         + 1.1 * (1 if random_like else 0) + 1.4 * (1 if ad_shape else 0))
    return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z)))), strong, weak, business

def ai_risk(core, source_count=1):
    """误杀风险分 0-100 + 原因 + AI 广告分。core 为规则域名/通配。"""
    dom = core.lower().lstrip("*.")
    plain = dom.replace("*", "")
    ai, strong, weak, business = ai_ad_score(dom)
    reasons = []
    if _suffix_hit(plain.strip("."), KEEP_BLOCK_SUFFIXES):
        return 0, ["业务域广告保拦子域"], ai
    risk = 0
    plain_dom = plain.strip(".")
    # 保险丝放行冲突: 精确命中放行主机 (父域整片如 e.qq.com 不算,
    # 那是优量汇投放域, 模块侧救回 sdk.e.qq.com 即可, 云端照拦)
    fuse_exact = plain_dom in FUSE_ALLOW
    if fuse_exact:
        reasons.append("与保险丝放行表冲突")
    is_wild = "*" in core
    biz_roots = {suf.split(".")[0] for suf in BUSINESS_SUFFIXES
                 if len(suf.split(".")[0]) >= 6}
    biz = _suffix_hit(plain_dom, BUSINESS_SUFFIXES) or (
        is_wild and any(root in plain for root in biz_roots))
    if biz and strong == 0:
        risk += 45; reasons.append("字节业务后缀内非广告子域")
    shared_bare = plain_dom in SHARED_CDN
    if shared_bare:
        reasons.append("共享CDN整域拦")
    if is_wild:
        inner = core.strip("*")
        lit = inner.replace("*", "").strip(".")
        if len(lit) <= 8 or ("." not in lit and len(lit) <= 10):
            risk += 55; reasons.append("裸/极短通配")
        elif core.startswith("*") and core.endswith("*"):
            risk += 30; reasons.append("子串通配易误伤")
        else:
            risk += 15; reasons.append("通配规则")
        if core.endswith(".*"):
            risk += 25; reasons.append("顶级域通配")
        # 星号代点/嵌中段: * 不在标签边界
        if re.search(r"[a-z0-9]\*[a-z0-9]", core):
            risk += 20; reasons.append("通配嵌中段/星号代点")
        if biz:
            risk += 10; reasons.append("通配命中业务后缀")
    labels = [x for x in plain_dom.split(".") if x]
    if not is_wild and len(labels) == 2 and len(labels[0]) <= 3:
        risk += 10; reasons.append("短裸域整域拦")
    if business and not strong:
        risk += 25; reasons.append(f"业务词{business}无强广告词")
    if ai < 0.10:
        risk += 25; reasons.append(f"AI广告分{ai:.2f}极低")
    elif ai < 0.30:
        risk += 15; reasons.append(f"AI广告分{ai:.2f}低")
    if strong:
        risk -= 35 * min(strong, 2); reasons.append(f"强广告词{strong}降分")
    if weak:
        risk -= 15 * min(weak, 2); reasons.append(f"弱广告词{weak}降分")
    if ADLOG.search(dom.replace("*", ".")):
        risk -= 45; reasons.append("日志/统计形态降分")
    # 已知广告交换/保拦根: 通配形态再野也是真广告, 不自动删
    if any(k in plain for k in ("tanx", "doubleclick", "googlesyndication",
           "adnxs", "criteo", "taboola", "outbrain", "smartadserver",
           "rubiconproject", "pubmatic", "openx", "casalemedia",
           "amazon-adsystem", "apmplus", "mssdk", "pglstatp",
           "pangolin", "adservice", "adsdk")):
        risk -= 60; reasons.append("已知广告/保拦根降分")
    if ai >= 0.60:
        risk -= 25; reasons.append(f"AI广告分{ai:.2f}高降分")
    # 多上游印证降分 (存量未知来源按单源)
    if source_count >= 3:
        risk -= 20; reasons.append(f"{source_count}上游印证降分")
    elif source_count == 2:
        risk -= 10; reasons.append("2上游印证降分")
    if fuse_exact:
        risk = max(risk, 80)
    if shared_bare:
        risk = max(risk, 75)
    return max(0, min(100, risk)), reasons, ai


# --- 以免误杀为准 (2026-12-22): 明确误杀面存量删、新增不入 ---
# 1) gov/edu/mil 精确子域多为学校/政府业务与营销页, 不是广告基础设施;
# 2) 顶级域通配与风险>=40 的通配连坐面大;
# 3) 大厂第一方后缀内无广告/日志/统计/SDK 标记的业务/内容/资源主机
#    (api/chat/mall/pay/auth/图片/视频/游戏/静态资源等) 不进广告黑名单。
# 明确保拦: ad/ads/dsp/ssp/log/applog/mssdk/pangolin/apmplus/abtest/
# analytics/tracker/beacon/monitor/metrics/collect/report/stat/sdk/
# httpdns/dns/checkin/minigame/ad-sign($important) 等标记主机。
# push/frontier 长连接与通知通道按免误杀删除, 不保拦。
FIRST_PARTY_SUFFIXES = set("""qq.com baidu.com alipay.com taobao.com tmall.com
jd.com bilibili.com bilivideo.com kuaishou.com gifshow.com yximgs.com
apple.com google.com googleapis.com gstatic.com microsoft.com aliyun.com
alicdn.com 163.com 126.net weibo.com weibo.cn zhihu.com meituan.com
dianping.com pinduoduo.com yangkeduo.com xiaohongshu.com douyin.com
snssdk.com toutiao.com byteimg.com bytedance.com zijieapi.com amemv.com
iqiyi.com youku.com kugou.com ctrip.com bitauto.com doubanio.com
sina.com.cn ecombdapi.com ecombdimg.com jinritemai.com douyinvod.com
douyinpic.com pstatp.com toutiaoapi.com volces.com ndcpp.com
ndcimgs.com""".split())
FIRST_PARTY_KEEP = re.compile(
    r"(^|[.\-_])(ad|ads|adx|adv|adbox|adimg|adlog|adshare|adtrack|adsfile|"
    r"adservice|adserver|advertising|adash|adp|adpm|adnet|adping|adsclick|"
    r"adsense|adsgroup|adshm|adsolution|adsqq|adsrich|adss|adstest|adsview|"
    r"adver|adfilter|admaterial|adcreative|adchannel|adconfig|adapi|"
    r"adgateway|adplatform|adunion|admarket|adpromo|adsdk|adstat|adclick|"
    r"adview|adim|banner|dsp|ssp|rtb|union|promote|promotion|tuijian|tui|"
    r"sax|saxn|dmp|tracker|tracking|track|trace|analytics|analytic|stat|"
    r"stats|statistic|statistics|log|logs|loggw|clientlog|mobilelog|"
    r"searchlog|exceptionlog|applog|rtlog|extlog|xlog|toblog|wlog|ulog|"
    r"report|collect|collector|beacon|monitor|metrics|metric|crash|"
    r"telemetry|apm|masdk|bksdk|nbsdk|aegis|bugly|tajs|mta|gdt|"
    r"pangolin|mssdk|apmplus|abtest|abtestvm|sdfp|fingerprint|attribution|"
    r"click|conversion|splash|marketing|promo|sponsor|pixel|minigame|"
    r"httpdns|doh|checkin|catdot|umeng|tanx|alimama|simba|simaba|uland|"
    r"taoquan|tunion|sugar|gaoneng|mercury|growth|recommend|recmd|"
    r"fission|huodong|campaign|material|creative|mon|timon|"
    r"tdid|fourier|appchannel|pmir|compliance|disp|dp3|qbuc|"
    r"searchrecommend|settings|vortex|aria|data|iad|iads|searchads|"
    r"mobileads|pagead|fundingchoices|imasdk|ogads|firebaselogging|"
    r"crashlytics|clouderrorreporting|federatedcompute|footprints|"
    r"optimizationguide|infinitedata|gmscompliance|content-autofill)"
    r"([.\-_/]|$)|ads[0-9]|[-_]ad([.\-_]|$)|ad[-_]|applog|rtlog|extlog|"
    r"xlog|toblog|mssdk|pangolin|adash|analytics|tracker|beacon|monitor|"
    r"metrics|collect|report|statistic|adservice|adserver|advertising|"
    r"minigame|httpdns|checkin|catdot|umeng|tanx|alimama|simba|uland|"
    r"taoquan|tunion|sugar|gaoneng|clientlog|mobilelog|searchlog|"
    r"exceptionlog|loggw|mvads|searchads|mobileads|pagead|imasdk|ogads|"
    r"firebaselogging|crashlytics|"
    r"(^|[.-])ad(?!min|aptive)[0-9a-z-]*([.-]|$)|[-_]ad([.-_0-9]|$)|"
    r"afd|afp|agstat|alitui|amdc|analy|appcloud|asearch|audid|banner|"
    r"bglog|bingads|bkcommdata|btrace|campaign|carstat|catfront|commdata|"
    r"count|dcads|dmplog|dspsdk|event|fcmatch|fundingchoices|fusion|gad|"
    r"gdfp|gma|growth|gstat|guanggao|iad|ifacelog|impdsp|interest|"
    r"ipservice|jpush|jqmt|jsqmt|kgmobilestat|lstat|marketing|masdk|"
    r"mbdlog|mdevstat|mdh-|media-watchmen|missile|mqqad|msads|mtrace|"
    r"netapm|newlog|omgid|omgmta|partnerad|pfp|ping|pmmtk|popme|advp|"
    r"pvstat|rlog|rqd|sax|dspsdk|sdkconfig|sdkinit|sdksp|sentry|sjarvis|slog|sngapm|sngmta|snowflake|"
    r"splash|spynet|statis|tcss|tdrec|tmead|tmfsdk|toggle|ugcdn|"
    r"ugcup|ulog|uploadlog|uplog|uve|watson|wbclick|webstat|wmlog|"
    r"wxsnsad|xmaterial|ykrec|ztd|zymo|\.atm\.|iyes|p4p|dns|playlog|crash|tdid|cpm|"
    r"(^|[.-])act(ives)?([.-]|$)|(^|[.-])mon[0-9]*([.-]|$)|monsetting|"
    r"(^|[.-])log[0-9]*([.-]|$)|logtj|logwebs|loggw|clientlog|mobilelog|"
    r"searchlog|exceptionlog|applog|rtlog|extlog|xlog|toblog|wlog")
FIRST_PARTY_KEEP_EXACT = {"e.qq.com", "cm.bilibili.com", "e.kuaishou.com",
                          "as.xiaohongshu.com", "at1.doubanio.com",
                          "at2.doubanio.com", "at*.doubanio.com"}

def fp_first_reject(core):
    """明确误杀面判定: 返回原因或 None。$important 由调用方豁免。"""
    plain = core.lower().replace("*", "").strip(".")
    if re.search(r"\.(gov|edu|mil)(\.[a-z]{2})?$", plain):
        return "gov/edu/mil业务域"
    if core.endswith(".*"):
        return "顶级域通配"
    if "*" in core and ai_risk(core)[0] >= AI_MID:
        return "通配误杀风险>=40"
    if (_suffix_hit(plain, FIRST_PARTY_SUFFIXES)
            and plain not in FIRST_PARTY_KEEP_EXACT
            and not FIRST_PARTY_KEEP.search(plain)):
        return "第一方业务/内容主机无广告日志标记"
    return None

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

    # --- 存量自动审查: 只删明确项 (驳回清单 / 白名单冲突 / 关键裸整域
    #     / AI 打分高危 >=70) ---
    removed = []
    ai_blocked = []  # (规则, 风险分, AI广告分, 原因, 来源)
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
        if not drop and core and "$important" not in r:
            fp_reason = fp_first_reject(core)
            if fp_reason:
                drop = f"免误杀清理({fp_reason})"
        if not drop and core and "$important" not in r:
            risk, why, ai = ai_risk(core)
            if risk >= AI_HIGH:
                drop = f"AI高危{risk}分"
                ai_blocked.append((r, risk, ai, "、".join(why), "存量"))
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
    fetched = []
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
        fetched.append((kind, label, parse_text(text)))
    # 多上游印证计数 (只算拦截侧): 同一条被越多上游收录越不像误杀
    src_count = {}
    for kind, label, (up_plain, up_wild) in fetched:
        if kind == "block":
            for d in up_plain | up_wild:
                src_count[d] = src_count.get(d, 0) + 1
    for kind, label, (up_plain, up_wild) in fetched:
        new_plain = sorted(up_plain - all_plain)
        new_wild = sorted(up_wild - all_wild)
        fp = 0
        if kind == "block":
            kept = []
            for d in new_plain:
                if any(p in my_block for p in parents(d)):
                    fp += 1  # 后缀覆盖去重: 父域已拦, 子域不用重复加
                elif (d in exclude_domains or d in allow_plain or d in allow_parents
                        or any(p in allow_plain for p in parents(d))
                        or any(_glob_match(w, d) for w in my_allow_w)):
                    fp += 1  # 白名单优先 (含通配放行), 命中即死规则不入
                elif CLEAR_FP.search(d) and not ADLOG.search(d):
                    fp += 1  # 明确误杀形态, 不入黑名单
                elif fp_first_reject(d):
                    fp += 1  # 免误杀清理面, 不入黑名单
                else:
                    risk, why, ai = ai_risk(d, src_count.get(d, 1))
                    if risk >= AI_MID:
                        fp += 1  # 以免误杀为准: 中危新增也不入
                        if risk >= AI_HIGH:
                            ai_blocked.append((f"||{d}^", risk, ai,
                                               "、".join(why), label))
                    else:
                        kept.append(d)
            new_plain = kept
            kept_w = []
            for w in new_wild:
                inner = w.strip("*")
                if (w in exclude_wild or len(inner) <= 8
                        or not _valid_wild_module(w) or _wild_equiv_protected(w)
                        or fp_first_reject(w)):
                    fp += 1
                else:
                    risk, why, ai = ai_risk(w, src_count.get(w, 1))
                    if risk >= AI_MID:
                        fp += 1  # 以免误杀为准: 中危通配新增也不入
                        if risk >= AI_HIGH:
                            ai_blocked.append((f"||{w}^", risk, ai,
                                               "、".join(why), label))
                    else:
                        kept_w.append(w)
            new_wild = kept_w
        else:
            # 放行侧同样按模块口径过滤, 否则规范化删掉的护栏裸域/
            # 无效通配每天被上游重新加回。
            kept = [d for d in new_plain
                    if d not in PROTECTED_BARE and d not in SHARED_SUFFIX
                    and d not in ALLOW_EXCLUDE]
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
    bands = {"high": 0, "mid": 0, "low": 0, "ok": 0}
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
        if ADLOG.search(dom.replace("*", ".")):
            score -= 45
        risk, why, ai = ai_risk(core)
        bands["high" if risk >= AI_HIGH else "mid" if risk >= AI_MID
              else "low" if risk >= 15 else "ok"] += 1
        if risk > score:
            score = risk
            reasons += [f"AI风险{risk}分"] + why
        if score >= 40:
            pending.append((score, r, "、".join(reasons)))
    pending.sort(key=lambda x: -x[0])

    # 同一条存量删 + 上游同日再报只记一次
    _seen_ai = set()
    ai_blocked = [x for x in ai_blocked
                  if not (x[0] in _seen_ai or _seen_ai.add(x[0]))]
    if ai_blocked:
        old_rej = rej_file.read_text(errors="replace") if rej_file.exists() else ""
        add = [r for r, *_ in ai_blocked if r not in rejected_rules]
        if add:
            rej_file.write_text(old_rej.rstrip("\n") + "\n"
                                + "\n".join(add) + "\n")
    black_path.write_text("\n".join(black_lines) + "\n")
    white_path.write_text("\n".join(white_lines) + "\n")
    rep = [f"# 每日自动审查报告 {date}", "",
           f"- 黑名单 {before_b} -> {after_b} 行，白名单 {before_w} -> {after_w} 行",
           f"- 新增拦截 {total_new_b}，新增放行 {total_new_w}，审查剔除新增误杀形态 {total_fp}",
           f"- 存量自动删除 {len(removed)} 条（驳回清单/黑白冲突/关键裸整域/AI高危）",
           f"- AI 打分审核：高危拦下 {len(ai_blocked)} 条（不进黑名单，已入驳回清单）；"
           f"存量分级 高危{bands['high']}/中危{bands['mid']}/低危{bands['low']}/正常{bands['ok']}",
           f"- 待人工看可疑 {len(pending)} 条（只报告，未自动删）",
           f"- 规范化清理：黑名单去注释空行 {norm_b['comment_blank']}、重复 {norm_b['dup']}、"
           f"模块无效 {norm_b['invalid']}；白名单去注释空行 {norm_w['comment_blank']}、"
           f"重复 {norm_w['dup']}、模块无效 {norm_w['invalid']}（文件行数=生效条数）", "",
           "| 上游 | 结果 |", "|---|---|"] + report_src + ["", "## 自动删除", ""]
    rep += [f"- `{r}` — {why}" for r, why in removed] or ["- 无"]
    rep += ["", "## AI 高危拦下（自动，不进黑名单）", ""]
    rep += [f"- [{risk}] `{r}` — AI广告分{ai:.2f}；{why}；来源:{src}"
            for r, risk, ai, why, src in sorted(ai_blocked, key=lambda x: -x[1])] or ["- 无"]
    rep += ["", "## 待人工看（按风险分）", ""]
    rep += [f"- [{s}] `{r}` — {why}" for s, r, why in pending[:300]] or ["- 无"]
    # 上游逐源归因 (存量): 每源覆盖现黑名单多少、独有贡献多少; 无源=自家/历史存量
    final_cores = set()
    for line in black_lines:
        c = rule_core(line)
        if c:
            final_cores.add(c.lower())
    rep += ["", "## 上游逐源归因（存量黑名单）", "",
            "| 上游 | 上游条数 | 覆盖现黑名单 | 独有(仅此源) |", "|---|---|---|---|"]
    block_sets = [(label, up_plain | up_wild)
                  for kind, label, (up_plain, up_wild) in fetched if kind == "block"]
    for label, up in block_sets:
        covered = up & final_cores
        sole = sum(1 for d in covered if src_count.get(d, 0) == 1)
        rep.append(f"| {label} | {len(up)} | {len(covered)} | {sole} |")
    no_src = sum(1 for d in final_cores if src_count.get(d, 0) == 0)
    rep.append(f"| 自家/历史存量(无上游) | - | {no_src} | {no_src} |")
    (ROOT / "REVIEW-REPORT.md").write_text("\n".join(rep) + "\n")
    print(f"TOTAL new_block={total_new_b} new_allow={total_new_w} fp={total_fp} "
          f"removed={len(removed)} pending={len(pending)} ai_blocked={len(ai_blocked)} "
          f"bands={bands}")
    print(f"blacklist {before_b}->{after_b} whitelist {before_w}->{after_w}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
