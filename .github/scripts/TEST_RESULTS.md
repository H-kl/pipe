# convert_to_pmod.py 测试记录

日期：2026-12-26。转换器把 Loon `.lpx`/`.plugin`、Surge `.sgmodule`、
Egern YAML 模块转换成 Pipe `.pmod` 子模块；无法无损转换的条目进入
`--report` JSON 的 `warnings`/`dropped`，`--strict` 时以退出码 3 拒绝
（输出仍写入）。上游脚本只下载嵌入，从不执行。

## 四个真实样本（与手工移植版对比）

| 样本 | 格式 | 结果 |
| --- | --- | --- |
| 红果短剧广告拦截 | Loon 纯规则 | 15 条规则与手工版逐条一致、顺序一致、注释保留；`--strict --ignore-system` 退出 0，无 dropped |
| AWAvenue-Ads-Rule | Surge 纯规则 | 997 条规则与手工版逐条一致、顺序一致；无 warnings/dropped |
| Reddit 去广告 | Surge jq+header | jq 程序原文保留（NSFW 参数拼接）、decrypt/engine hosts 一致、header 开关行转条件条目；与手工版差异：手工版把参数做成开关，通用转换保留文本参数+等值判断，默认行为一致 |
| 贴吧 Lite | Egern 脚本 | 2 条规则与手工版一致；8 条 response_jq、6 个 handler、25 个 settings（24 开关+1 文本）、decrypt hosts 3 个；4 个脚本源码嵌入（settings/json/proto/sign）；1 个 handler 因正则复杂注册 `*://*/*`+正则守卫；settings.js 无字面量 fetch host，connects 可能不全（已 warning） |

## 合成测试

- Surge/Loon/Egern 各一份合成模块，覆盖 metadata、arguments、General、
  Rule（含占位符/逻辑规则/FINAL/PROXY）、URL/Header/Body Rewrite、jq、
  Map Local/Mock、Host、Panel/Widget、Script（http/cron/event/generic/
  rule/dns/schedule/network）、MITM 排除项、Loon Rewrite/Script v2。
- 三份合成输出 dropped 为空（Loon 仅 PROXY 语义 warning）。
- 确定性：同一输入两次转换字节一致（含脚本 id）。
- `--strict`：含未知段的输入退出 3 且仍写出文件。
- `node --check`：四个样本+三份合成输出全部通过。
- `tsc --strict --noImplicitAny false --checkJs`（Pipe 官方 pipe.d.ts）：
  红果/AWAvenue/Reddit/三份合成通过；贴吧输出不通过，原因是上游
  proto.js 打包代码本身的隐式 any（手工版同样如此），非转换器生成代码。
- 运行时 harness（假 Pipe API，非 Pipe 本体）：Surge/Loon/Egern 合成脚本
  的 `$done`/`$argument`/`$httpClient`/`$persistentStore`/`$notification`、
  Egern `ctx.env/storage/http/notify/respond`、cron、正则守卫均按预期工作。

## 未验证

- 未经 Pipe 本体检查（无 `pipe check`、未在 App 内导入验证）。
- 贴吧 protobuf/自动签到未用真实流量验证；上游脚本未运行。
- Egern ctx API 细节（Headers 对象、流式 body、widget DSL）按官方文档
  与贴吧脚本实际用法实现，未逐项对照 Egern 本体行为。

复跑：`python3 .github/scripts/test_convert_to_pmod.py`
（样本对比在样本文件存在时自动执行，合成测试始终执行）。

## YouTube 增强（IBL3ND Egern-YouTube，2026-12-26 修复后）

真实模块暴露的三个缺口已修复：

1. Surge 风格脚本（`$request/$response/$done/$argument`，无 Egern
   default export）自动检测并走 Surge/Loon 兼容层；env 的
   `_compat.$argument` 模板按 Pipe settings 运行时序列化（裸
   `{{{开关}}}` → `true/false`，引号内 `"{{{文本}}}"` → JSON 转义，
   值含引号/反斜杠不破坏 JSON），其他 `_compat.$<global>` 映射为
   对应全局量，剩余 env 以 `__egern_env` 传入。
2. Egern 逻辑规则 `{and: {match: [...], policy}}`（含嵌套 and/or/not、
   条件 flags、多 match 值展开 OR）转 Pipe
   `AND,((DOMAIN-SUFFIX,googlevideo.com),(PROTOCOL,UDP)),REJECT`；
   `PROTOCOL,UDP` 是 Pipe 合法取值（手册 rules.md）。
3. 顶层 `rewrites`：redirect/respond 转 `ctx.http` urls/replies，
   `$1` 捕获组替换 Pipe urls 原生支持；302/307+Location 的 respond
   转 urls 重定向。Pipe 先 urls 后 replies，交错顺序不完全保留
   （已 info warning）。
4. mitm excludes 转 `-redirector*.googlevideo.com` 并排在 decrypt
   hosts 最前，符合 Pipe host list 语法（`-` 排除、首个匹配决定）。

重转结果：`--strict` 退出 0，dropped 为空；19 arguments、2 规则、
5 url_rewrites、4 replies、10 handlers、6 mitm hosts；4 个脚本
（youtube-request/response、YT-CC-ASR-Auto、youtube-chip）均识别为
compat 风格并嵌入。剩余 warning：3 个 handler 正则无法推出 host，
注册 `*://*/*`+正则守卫（youtubei/googlevideo 已在 decrypt hosts）；
其余为 info（max_size 无限→8 MiB、AND 规则需 Redirect traffic
权限、urls/replies 顺序说明、compat 脚本说明）。

新增合成测试 `egern_compat_tests`（同风格 fixture + 假 Pipe API
运行时往返：含引号/反斜杠的文本 setting 经 $argument JSON 往返
无损）。四样本+合成+新测试全部通过，`node --check` 通过。

工作流泛化为 `modules.json` 驱动（红果+YouTube增强），本地模拟：
首跑红果因注释/meta 格式统一提交一版、YouTube 无变化；次跑两者
均无变化不提交；单模块失败不影响其他模块且不写坏文件，失败在
提交后使工作流报错。
