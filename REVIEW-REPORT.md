# 每日自动审查报告 2026-12-15

- 黑名单 150020 -> 154466 行，白名单 812 -> 812 行
- 新增拦截 4482，新增放行 0，审查剔除新增误杀形态 900
- 存量自动删除 46 条（驳回清单/黑白冲突/关键裸整域）
- 待人工看可疑 100 条（只报告，未自动删）

| 上游 | 结果 |
|---|---|
| kuner-black | 新增 0，审查剔除 24 |
| kuner-allow | 新增 0，审查剔除 0 |
| hg1 | 新增 0，审查剔除 214 |
| hg2 | 新增 0，审查剔除 0 |
| anti-ad | 新增 550，审查剔除 397 |
| banad-dnslist | 新增 0，审查剔除 65 |
| oisd-small | 新增 3932，审查剔除 200 |

## 自动删除

- `||kskwai.com^` — 审查驳回清单
- `||gskwai.com^` — 审查驳回清单
- `||bytegoofy.com^` — 审查驳回清单
- `||minigame*-normal-lf.zijieapi.com^` — 审查驳回清单
- `||mon11-misc-hl.fqnovel.com^$important` — 审查驳回清单
- `||mon11-misc-lf.fqnovel.com^$important` — 审查驳回清单
- `||mon3-misc-lf.fqnovel.com^$important` — 审查驳回清单
- `||*-luckycat.byteimg.com^` — 审查驳回清单
- `||*-pitaya-tos.pstatp.com^` — 审查驳回清单
- `||*.ecombdimg.com^` — 审查驳回清单
- `||*.pddpic.com^` — 审查驳回清单
- `||3.cn^` — 审查驳回清单
- `||api.gdhczc.com^` — 审查驳回清单
- `||bdxiguaimg.com^` — 审查驳回清单
- `||developer.xiaomi.com^` — 审查驳回清单
- `||flaticon.com^` — 审查驳回清单
- `||grocery-channel-api.meituan.com^` — 审查驳回清单
- `||miniapi.ksapisrv.com` — 审查驳回清单
- `||pingan.com^` — 审查驳回清单
- `||unpkg.com^` — 审查驳回清单
- `||*gslb.qianxun.com^` — 审查驳回清单
- `||*pull.yximgs.com^` — 审查驳回清单
- `||*shifen.com^` — 审查驳回清单
- `||*video.fqnovelvod.com^` — 审查驳回清单
- `||dun.163*` — 审查驳回清单
- `||p*.douyinpic.com^` — 审查驳回清单
- `||uu.163*` — 审查驳回清单
- `||1lan.tv^` — 审查驳回清单
- `||a.market.xiaomi.com^` — 审查驳回清单
- `||bootcdn.net^` — 审查驳回清单
- `||bootcss.com^` — 审查驳回清单
- `||staticfile.org^` — 审查驳回清单
- `*bytedns*` — 审查驳回清单
- `*bytedance*` — 审查驳回清单
- `*zijieapi*` — 审查驳回清单
- `||*novel.byteimg.com^` — 审查驳回清单
- `||*normal.fqnovel.com^` — 审查驳回清单
- `||*lf.fqnovel.com^` — 审查驳回清单
- `||*misc.fqnovel.com^` — 审查驳回清单
- `*ks-cdn*` — 审查驳回清单
- `||i.snssdk.com^$important` — 黑白冲突(白名单优先)
- `||is.snssdk.com^$important` — 黑白冲突(白名单优先)
- `*gifshow.com*` — 审查驳回清单
- `*open*kuaishou*` — 审查驳回清单
- `*kwai*` — 审查驳回清单
- `*kuaishou*` — 审查驳回清单

## 待人工看（按风险分）

- [110] `||recommend_list.baidu.com^` — 位于白名单放行域之下、大厂主域连带
- [105] `||e.kuaishou.com^` — 白名单子域的父域整片连带、大厂主域连带
- [105] `||ab.qq.com^` — 白名单子域的父域整片连带、大厂主域连带
- [105] `||metrics*.data.hicloud.com^` — 位于白名单放行域之下、通配规则
- [105] `||huatuo.qq.com^` — 白名单子域的父域整片连带、大厂主域连带
- [105] `||mdt.qq.com^` — 白名单子域的父域整片连带、大厂主域连带
- [105] `||rqd.qq.com^` — 白名单子域的父域整片连带、大厂主域连带
- [95] `||*applog.fqnovel.com^` — 位于白名单放行域之下、通配规则、业务/图片CDN形态
- [80] `||kwaixiaodian.com^` — 白名单子域的父域整片连带
- [80] `||zonecointernationl.com^` — 白名单子域的父域整片连带
- [80] `||cnzz.com^` — 白名单子域的父域整片连带
- [80] `||demdex.net^` — 白名单子域的父域整片连带
- [80] `||events.data.microsoft.com^` — 白名单子域的父域整片连带
- [80] `||jiguang.cn^` — 白名单子域的父域整片连带
- [80] `||s.360.cn^` — 白名单子域的父域整片连带
- [80] `||se.360.cn^` — 白名单子域的父域整片连带
- [80] `||umeng.co^` — 白名单子域的父域整片连带
- [80] `||umeng.com^` — 白名单子域的父域整片连带
- [80] `||vortex.data.microsoft.com^` — 白名单子域的父域整片连带
- [80] `||wrating.com^` — 白名单子域的父域整片连带
- [80] `||xmmnsl.com^` — 白名单子域的父域整片连带
- [75] `||p3-ad-sign.byteimg.com^$important` — 位于白名单放行域之下、业务/图片CDN形态
- [75] `||p6-ad-sign.byteimg.com^$important` — 位于白名单放行域之下、业务/图片CDN形态
- [75] `||p9-ad-sign.byteimg.com^$important` — 位于白名单放行域之下、业务/图片CDN形态
- [75] `||log3-applog-lf.fqnovel.com^$important` — 位于白名单放行域之下、业务/图片CDN形态
- [75] `||log5-applog-hl.fqnovel.com^$important` — 位于白名单放行域之下、业务/图片CDN形态
- [75] `||log5-applog-lf.fqnovel.com^$important` — 位于白名单放行域之下、业务/图片CDN形态
- [75] `||rtlog3-applog-hl.fqnovel.com^$important` — 位于白名单放行域之下、业务/图片CDN形态
- [75] `||rtlog3-applog-lf.fqnovel.com^$important` — 位于白名单放行域之下、业务/图片CDN形态
- [75] `||rtlog5-applog-hl.fqnovel.com^$important` — 位于白名单放行域之下、业务/图片CDN形态
- [75] `||rtlog5-applog-lf.fqnovel.com^$important` — 位于白名单放行域之下、业务/图片CDN形态
- [65] `||*kpdz.com^` — 通配过宽
- [65] `||*.4393.cc^` — 通配过宽
- [65] `||*.608.com^` — 通配过宽
- [65] `||*.608.vip^` — 通配过宽
- [65] `||*.731.tv^` — 通配过宽
- [65] `||*.9570.me^` — 通配过宽
- [65] `||*.asuj.cn^` — 通配过宽
- [65] `||*.bob.com^` — 通配过宽
- [65] `||*.bt66.tv^` — 通配过宽
- [65] `||*.by6.app^` — 通配过宽
- [65] `||*.gf.app^` — 通配过宽
- [65] `||*.nt.app^` — 通配过宽
- [65] `||*.th.app^` — 通配过宽
- [65] `||*.tz.app^` — 通配过宽
- [65] `||*.w9k.cn^` — 通配过宽
- [65] `||*.xb.app^` — 通配过宽
- [65] `||*.yjzb.tv^` — 通配过宽
- [65] `||*.yl.vip^` — 通配过宽
- [65] `||*.yxzb.tv^` — 通配过宽
- [65] `||000*.com^` — 通配过宽
- [65] `||16h*.com^` — 通配过宽
- [65] `||abtest.*^` — 通配过宽
- [65] `||tobidad.*^` — 通配过宽
- [65] `||x7m1y3.*^` — 通配过宽
- [65] `||*ad*qm*` — 通配过宽
- [65] `||*ad*qumao*` — 通配过宽
- [65] `||*ad*vivo*` — 通配过宽
- [65] `||*ad*wtzw*` — 通配过宽
- [65] `||*mob.com^` — 通配过宽
- [65] `||*tanx.com^` — 通配过宽
- [65] `*gdt*qq*` — 通配过宽
- [65] `*sdk*e*qq*` — 通配过宽
- [65] `*bug*qq*` — 通配过宽
- [65] `*umeng*` — 通配过宽
- [65] `*byte008*` — 通配过宽
- [65] `*snssdk*` — 通配过宽
- [65] `*mssdk*` — 通配过宽
- [65] `*beizi*` — 通配过宽
- [65] `*shuzilm*` — 通配过宽
- [60] `||gms-api.bytedance.com^` — 业务/图片CDN形态、大厂主域连带
- [60] `||mpush-api.aliyun.com^` — 业务/图片CDN形态、大厂主域连带
- [60] `||api-adservices.apple.com^` — 业务/图片CDN形态、大厂主域连带
- [60] `||beacon.qq.com^` — 白名单子域的父域整片连带、大厂主域连带
- [60] `||audid-api.taobao.com^` — 业务/图片CDN形态、大厂主域连带
- [55] `||*.svip-cdn.com^` — 通配规则、业务/图片CDN形态
- [55] `||3300bei2.cdn.*.com^` — 通配规则、业务/图片CDN形态
- [55] `||cdn-*.g52j7.com^` — 通配规则、业务/图片CDN形态
- [55] `||cdn.zhiyileiju.cn/*.jpeg` — 通配规则、业务/图片CDN形态
- [55] `||cdn.zhiyileiju.cn/*.jpg` — 通配规则、业务/图片CDN形态
- [55] `||hk932.cdn.*^` — 通配规则、业务/图片CDN形态
- [55] `||*aio.ecombdimg.com^` — 通配规则、业务/图片CDN形态
- [55] `||*item.ecombdimg.com^` — 通配规则、业务/图片CDN形态
- [55] `js.*2023*.live` — 通配规则、业务/图片CDN形态
- [55] `zbc6hy*.live` — 通配规则、业务/图片CDN形态
- [45] `||*._https.*.*^` — 子串通配易误伤
- [45] `||*drcn*dbankcdn*` — 子串通配易误伤
- [45] `*ams*myqcloud*` — 子串通配易误伤
- [45] `*sdk*toutiao*` — 子串通配易误伤
- [45] `*pglstatp*toutiao*` — 子串通配易误伤
- [45] `*vcs*zijieapi*com*` — 子串通配易误伤
- [45] `*ctobsnssdk*` — 子串通配易误伤
- [45] `*log*snssdk*` — 子串通配易误伤
- [45] `*apmplus*volces*` — 子串通配易误伤
- [45] `*telecome.cn*` — 子串通配易误伤
- [45] `*anythinktech*` — 子串通配易误伤
- [45] `*metricslinks.com*` — 子串通配易误伤
- [45] `*statisticslinks*` — 子串通配易误伤
- [45] `*ecombdapi*` — 子串通配易误伤
- [45] `*yumao.puata*` — 子串通配易误伤
