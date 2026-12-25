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
