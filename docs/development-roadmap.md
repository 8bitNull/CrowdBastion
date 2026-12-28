# 开发路线图

> **文档定位**：本文件是 CrowdBastion 唯一的主线开发计划文档，集中记录当前阶段、待办、阻断项与决策点。计划不等于已交付：某项是否完成以对应验收报告、现场证据和关闭条件为准。
>
> **基线提交**：起草基线 `1d909fe`（2026-12-22），整理合入提交 `b066fed`（2026-12-27），发布提交 `809bbd7`（`v0.1.1`，2026-12-27）。
> **生成／更新日期**：2026-12-28（现场验收后）。
> **与历史报告的关系**：本文件只引用、不复制 [验收索引](audit/README.md) 与 [验证记录](verification.md) 中的历史报告正文；历史结论保留各自日期、版本、环境与覆盖边界，后续变化以新报告和本路线图状态为准。验收报告新增后应归档到 `docs/audit/` 并同步索引，再更新本文件状态。

## 状态定义

| 状态 | 含义 |
| --- | --- |
| 已完成 | 已有仓库内可核对交付与验证证据，无后续必需动作 |
| 进行中 | 已有部分实现或历史证据，当前基线仍在推进 |
| 未关闭 | 缺少关闭所需的现场证据或验收轮次，属于当前待办或阻断 |
| 待决策 | 需要项目所有者选择范围、时机或发布动作，未决策前不执行 |

## 阶段与线路总览

| 线路 | 目标 | 当前状态 | 入口 |
| --- | --- | --- | --- |
| A. A-02 现场验收 | 在指定 VPS／公网业务入口关闭 A-02 的 11 项现场验收 | 未关闭（3 项已关闭，含 A-02-07 不适用；6 项部分；2 项未关闭，含 1 项已知阻断） | [A-02 现场验收清单](audit/acceptance-checklist.md) |
| B. 工程化与发布门禁 | 固定版本回归门禁、文档检查与本地交付流程 | 已完成（CI full 已实际验证通过；v0.1.1 已推送并发布） | [CI 工作流](../.github/workflows/ci.yml)、[测试入口](../tests/README.md) |
| C. V2bX 仅观察 | 诊断、离线日志投影、持久观察与仅观察告警；不生产部署 | 进行中（仓库能力已完成，生产试点未关闭） | [V2bX 指南](v2bx-guide.md)、[部署验收](v2bx-deployment-acceptance.md) |
| D. 维护阶段边界 | 只修缺陷与已支持环境兼容，不扩展部署体系 | 进行中（持续约束） | [维护边界](optimization-boundary.md) |

A-01「真实内核／容器链路验收条件不足」已关闭，证据见 [2026-11-07 真实内核与 Docker 链路验证](audit/2026-11-07-kernel-docker-validation.md)；隔离客机通过不等于 A-02 现场验收通过。

## 线路 A：A-02 现场验收（11 项）

逐项关闭条件、最小证据与对应命令的完整定义见 [A-02 现场验收清单](audit/acceptance-checklist.md)；下表只汇总状态与下一步。每项关闭时须新增一份带日期、提交版本、节点范围、命令与原始证据摘要的报告，并保留失败轮次。

| 编号 | 任务 | 当前状态 | 关闭条件或验收标准 | 证据或入口文档 | 下一步动作 |
| --- | --- | --- | --- | --- | --- |
| A-02-01 | 真实 VPS 软件包安装、重复安装与卸载 | 已完成 | 目标发行版／架构真实 VPS 上当前版本完成首次安装、重复安装（不新增账号、不升级已有包、不无故重启）与卸载（无受管包、服务、链和残留）；记录包查询、服务状态、配置指纹与 `--check-clean` 证据 | [清单 A-02-01](audit/acceptance-checklist.md#a-02-01-真实-vps-软件包安装重复安装与卸载)；关闭证据：[2026-12-28 vps216 现场验收](audit/2026-12-28-vps216-field-acceptance.md)；历史隔离证据：[兼容性矩阵](audit/2026-10-12-vps-compatibility.md)、[核心安装定位](audit/2026-10-12-core-install-diagnosis.md) | 无；后续新增平台或版本另行验收 |
| A-02-02 | 生产网站接入与重载 | 未关闭（部分） | 目标生产网站实例完成当前版本接入、重复接入、配置校验与重载：原 WAF／日志钩子保留，master 接受重载且新 worker 稳定；失败时恢复原配置并重新加载 | [清单 A-02-02](audit/acceptance-checklist.md#a-02-02-生产网站接入与重载)；现场记录：[2026-12-28 vps216 现场验收](audit/2026-12-28-vps216-field-acceptance.md)（nginx:alpine 无 Lua，Web Bouncer 请求级接入被拒，AppSec 引擎已配置）；历史证据：[2026-11-01 使用体验](audit/2026-11-01-user-experience.md)、[2026-10-30 VPS 修复与复审](audit/2026-10-30-vps1-cycle-repair.md) | 在带 Lua 的 Web 实例完成请求级接入、AppSec 计数增长与独立拦截证据，并记录配置哈希、PID 与重载日志 |
| A-02-03 | 冷启动／重启恢复 | 已完成 | 测试节点完整冷启动后核心、Firewall Bouncer 与适用网站组件在截止时间内恢复 active/enabled，LAPI 认证正常，有效测试决策重新入核，解封后恢复，不依赖手工补启 | [清单 A-02-03](audit/acceptance-checklist.md#a-02-03-冷启动重启恢复)；关闭证据：[2026-12-28 vps216 现场验收](audit/2026-12-28-vps216-field-acceptance.md)；历史证据：[2026-10-12 修复进度](audit/2026-10-12-vps-repair-progress.md)、[Hub 快照内存修复](audit/2026-10-12-hub-blob-memory-repair.md) | 无；后续硬件或配置变更另行复验 |
| A-02-04 | 公网 IPv4／IPv6 TCP／UDP 允许与阻断对照 | 未关闭（部分） | 目标公网入口按实际 IPv4／IPv6 与 TCP／UDP 路径，用独立测试来源与正常对照来源完成封禁前可达、入核后阻断、续封越期仍阻断、精确删除与自然到期恢复，覆盖 INPUT 与适用 FORWARD／Docker 路径 | [清单 A-02-04](audit/acceptance-checklist.md#a-02-04-公网-ipv4ipv6-tcpudp-允许与阻断对照)；现场记录：[2026-12-28 vps216 现场验收](audit/2026-12-28-vps216-field-acceptance.md)（netns/veth 经真实 INPUT hook 双栈 TCP／UDP 封禁、续封与恢复）；历史隔离证据：[2026-11-07 真实内核与 Docker 链路验证](audit/2026-11-07-kernel-docker-validation.md)、[2026-10-19 Bouncer 实际执行验证](audit/2026-10-19-bouncer-enforcement.md) | 在目标公网入口用独立外部来源执行双栈 TCP／UDP 对照并记录规则快照、连接结果与清理 |
| A-02-05 | 真实访客 IP 与拦截证据关联 | 未关闭（部分） | 目标站点与真实代理链路确认访问日志、Web Bouncer 使用 IP 与真实访客一致；独立测试请求关联到规则／决策、访问日志与 Bouncer 实际拦截，且未到达业务后端；记录管理员 AllowList 旁路影响 | [清单 A-02-05](audit/acceptance-checklist.md#a-02-05-真实访客-ip-与拦截证据关联)；现场记录：[2026-12-28 vps216 现场验收](audit/2026-12-28-vps216-field-acceptance.md)（无 Lua Web Bouncer 与真实 IP 配置，未验证）；历史证据：[2026-11-01 VPS 64 修复](audit/2026-11-01-vps64-repair.md)、[2026-10-30 VPS 修复与复审](audit/2026-10-30-vps1-cycle-repair.md) | 在指定真实 VPS／CDN／反代路径执行真实 IP 核验与独立请求拦截关联 |
| A-02-06 | Telegram 真实送达 | 未关闭（部分） | 已配置真实 Bot 的测试节点上当前基线完成 `--telegram-test` 官方插件回执 `ok`、真实告警送达真实用户、交互按钮／命令得到用户确认、降噪队列与重启恢复可核对 | [清单 A-02-06](audit/acceptance-checklist.md#a-02-06-telegram-真实送达)；现场记录：[2026-12-28 vps216 现场验收](audit/2026-12-28-vps216-field-acceptance.md)（节点未配置 Bot／通知）；历史证据：[2026-10-20 Telegram 更新与真实 API 验收](audit/2026-10-20-telegram-live-upgrade.md)、[2026-10-21 重启限流等待复核](audit/2026-10-21-telegram-restart-backoff-verification.md) | 在真实 Bot 节点完成测试回执、告警送达与交互确认，脱敏记录回执与收件确认 |
| A-02-07 | 官方 Console 注册同步（如适用） | 已完成（不适用） | 若需要 Console，当前版本完成注册并被 Console 接受、`cscli console status` 一致、决策／告警同步且错误 key 与离线处理不破坏现有身份；若不使用，在验收记录标记“不适用”并写明原因 | [清单 A-02-07](audit/acceptance-checklist.md#a-02-07-官方-console-注册同步如适用)；关闭证据：[2026-12-28 vps216 现场验收](audit/2026-12-28-vps216-field-acceptance.md)（用户确认测试节点不使用官方 Console，按“不适用”关闭：测试专用节点、无 Console 管理用途，注册同步能力不适用于该节点）；历史线索：[2026-11-02 VPS 216 只读复查](audit/2026-11-02-vps216-readonly.md) | 无；若该节点后续启用 Console 管理，另行现场验收
| A-02-08 | 真实 LAPI 中心同步 | 未关闭（部分） | 真实中心与真实节点（不同主机／网络）间完成独立 Bouncer 接入；中心增删续封决策同步到节点内核；断连期间按本地到期处理、恢复后重新同步；重启后保持认证；错误密钥拒绝与密钥轮换可核对 | [清单 A-02-08](audit/acceptance-checklist.md#a-02-08-真实-lapi-中心同步)；现场记录：[2026-12-28 vps216 现场验收](audit/2026-12-28-vps216-field-acceptance.md)（仅单机本地 LAPI／Bouncer 认证）；历史隔离证据：[2026-10-12 远端 LAPI 与 Bouncer-only 实际验收](audit/2026-10-12-remote-bouncer-validation.md) | 在指定真实中心与节点间执行跨主机 LAPI 同步、断连恢复与重启验收 |
| A-02-09 | ARM64 默认启动（已知超时阻断） | 未关闭（已知阻断） | 原生 ARM64 测试环境使用当前默认安装与默认 systemd 配置完成重启自启：启动前检查在默认 `TimeoutStartSec` 内完成，核心与 Bouncer active/enabled，LAPI 认证与决策增删同步通过；不得用诊断性 `TimeoutStartSec=300` drop-in 或修改默认超时掩盖 | [清单 A-02-09](audit/acceptance-checklist.md#a-02-09-arm64-默认启动已知超时)；现场记录：[2026-12-28 vps216 现场验收](audit/2026-12-28-vps216-field-acceptance.md)（节点为 x86_64，未验证）；历史证据：[2026-10-12 ARM64 后续诊断](audit/2026-10-12-arm64-followup.md)、[2026-10-12 修复进度](audit/2026-10-12-vps-repair-progress.md) | 取得原生 ARM64 环境后记录默认 unit 的启动耗时与余量；无环境前保持阻断，不改默认超时 |
| A-02-10 | 1 小时／24 小时长时稳定性 | 未关闭 | 可丢弃测试节点上当前基线分别执行独立的 1 小时和 24 小时连续轮次（各自重新安装、重复安装和三次重启，失败计时不拼接）：四条 loopback 转发路径持续正常、每小时决策增删同步成功、内存与 RSS 趋势稳定、无内核 OOM、观察与退出证据完整 | [清单 A-02-10](audit/acceptance-checklist.md#a-02-10-1-小时24-小时长时稳定性)；现场记录：[2026-12-28 vps216 现场验收](audit/2026-12-28-vps216-field-acceptance.md)（未执行长测轮次）；历史证据：[2026-10-12 修复进度](audit/2026-10-12-vps-repair-progress.md)、[2026-10-12 Hub 快照内存修复](audit/2026-10-12-hub-blob-memory-repair.md)；工具见 [中转性能测量](relay-benchmark.md) | 安排独立 1 小时与 24 小时轮次并保留完整串口／日志、逐小时同步与退出证据；120 秒短测不授予长测资格 |
| A-02-11 | 网络／端口策略真实回滚 | 未关闭（部分） | 测试节点实际应用网络 TCP 默认值事务和／或端口策略事务：暂存后 15 分钟定时回退真实触发并恢复原值，手工 `rollback` 恢复未提交变更，提交后定时器取消且配置持久，外部漂移保留并报告，回滚过程 SSH 不中断且业务允许／阻断对照恢复 | [清单 A-02-11](audit/acceptance-checklist.md#a-02-11-网络端口策略真实回滚)；现场记录：[2026-12-28 vps216 现场验收](audit/2026-12-28-vps216-field-acceptance.md)（首轮端口策略暂存／验证／提交成功、网络事务暂存并手工回滚；2026-12-28 补验 15 分钟定时回退与手工回退：端口策略与网络 TCP 各一组，含运行值 45→60→45 与 60 恢复、NAT-22 外部 IPv4 来源对 19001 阻断／恢复与 19002 对照；仍缺外部漂移演练）；历史证据：[2026-11-03 VPS 216 TCP 复审](audit/2026-11-03-vps216-tcp-review.md)；说明见 [网络配置](network-configuration.md)、[端口策略](port-policy.md) | 补做外部漂移演练并记录结果；如需要再补 IPv6／多来源与 SSH 连续性专项记录

## 线路 B：工程化与发布门禁

| 编号 | 任务 | 当前状态 | 关闭条件或验收标准 | 证据或入口文档 | 下一步动作 |
| --- | --- | --- | --- | --- | --- |
| B-01 | 静态与快速回归 CI 门禁 | 已完成 | `static`（Bash 语法、Python 编译、ShellCheck 默认严重级、空白检查、文档相对链接、审计索引）与 `quick` 回归随 push 到 `main` 或 PR 运行，全部为阻塞 job（无 `continue-on-error`） | [CI 工作流](../.github/workflows/ci.yml)、[测试入口](../tests/README.md) | 无；保持门禁与固定依赖清单同步 |
| B-02 | CI `full` 夜间／手动完整门禁 | 已完成 | `full` job 准备 `tests/specialist-deps.json` 全部固定 URL + SHA256 资源（含 Lua Nginx 运行时 9 个 Debian 包），以 `--tier full --require-no-skips` 运行，无 `continue-on-error`；2026-12-27 GitHub Actions run 52123700739 以 `--tier full --require-no-skips` 实跑成功（2026-12-20 报告时尚未在 CI 实际触发，现已有实际通过记录） | [GitHub Actions run 52123700739](https://github.com/8bitNull/CrowdBastion/actions/runs/52123700739)、[2026-12-20 专项依赖补全](audit/2026-12-20-specialist-dependency-completion.md)、[CI 工作流](../.github/workflows/ci.yml)、[上游兼容矩阵](upstream-compatibility.md) | 无；2026-12-27 GitHub Actions run 52123700739 以 `--tier full --require-no-skips` 实跑成功，保持门禁与固定依赖清单同步 |
| B-03 | 文档链接与审计索引检查 | 已完成 | `python3 tools/check-doc-links.py` 与 `python3 tools/check-audit-index.py` 退出 0，并纳入 `static` CI 与回归测试 | [check-doc-links.py](../tools/check-doc-links.py)、[check-audit-index.py](../tools/check-audit-index.py)、[test_doc_links.py](../tests/test_doc_links.py)、[test_audit_index.py](../tests/test_audit_index.py) | 新增文档／报告后运行两条检查并保持索引完整 |
| B-04 | 本地验证与交付流程 | 已完成 | 改动通过 `tools/verify-change.sh` 静态检查、`quick` 回归与基线对比；Bot 会话经 `accept-merge.sh` 验收后合入本地 `main` | [verify-change.sh](../tools/verify-change.sh)、[测试入口](../tests/README.md) | 按项目惯例继续使用；不放宽断言 |
| B-05 | 推送本地 `main` 到远端 | 已完成 | 2026-12-27 已推送至 `origin/main`（`main=809bbd7`）；远端 CI `static`／`quick` 通过，`full` 已实际验证通过 | [GitHub Actions run 52123700739](https://github.com/8bitNull/CrowdBastion/actions/runs/52123700739)、[CI 工作流](../.github/workflows/ci.yml) | 无；后续改动继续按流程推送并观察远端 CI |
| B-06 | `v0.1.0` tag 与 Release 处理 | 已完成 | `v0.1.0` tag 保留在 `72a74fb` 未动；2026-12-27 新增 annotated tag `v0.1.1` 指向 `809bbd7` 并推远端，GitHub Release `v0.1.1` 已创建（https://github.com/8bitNull/CrowdBastion/releases/tag/v0.1.1）；`VERSION` 与 `CHANGELOG.md` 已对应 `0.1.1` | [GitHub Release v0.1.1](https://github.com/8bitNull/CrowdBastion/releases/tag/v0.1.1)、[CHANGELOG.md](../CHANGELOG.md)、`VERSION` | 无；后续版本按此流程新增 tag 与 Release，历史 tag 保持不动 |

## 线路 C：V2bX 仅观察

| 编号 | 任务 | 当前状态 | 关闭条件或验收标准 | 证据或入口文档 | 下一步动作 |
| --- | --- | --- | --- | --- | --- |
| C-01 | V2bX 只读诊断、离线日志核查、持久观察与仅观察告警能力 | 已完成（仓库交付，隔离验收） | 三内核诊断、日志投影、持久观察采样、未安装规则样板与固定版本实验补丁均有隔离验证证据；仅观察场景 `remediation: false`，仅按受管 profiles 与 [V2bX 仅观察规则](../rules/v2bx/README.md) 说明接入时不产生决策；自定义 profiles 忽略 `remediation` 字段仍可能产生决策（见 [V2bX 仅观察规则](../rules/v2bx/README.md) 中 `remediation: false` 的说明） | [V2bX 指南](v2bx-guide.md)、[V2bX 部署验收](v2bx-deployment-acceptance.md)、[结构化事件契约](v2bx-structured-events.md)、[2026-10-13 常驻仅观察告警闭环](audit/2026-10-13-v2bx-observation-alerts.md) | 无仓库内待办；新增能力按维护边界评审 |
| C-02 | V2bX 仅观察生产部署与真实 VPS 验收 | 未关闭 | 按 [V2bX 部署验收](v2bx-deployment-acceptance.md) 在真实落地 VPS 完成诊断、节点与来源路径清单、真实日志核查、维护窗口内仅观察接入与告警闭环；规则样板 `rules/v2bx/` 保持未安装，不启用自动封禁或限速 | [V2bX 部署验收](v2bx-deployment-acceptance.md)、[仅观察规则样板](../rules/v2bx/README.md)、[实验补丁索引](../experimental/README.md)、[V2bX 指南](v2bx-guide.md) | 取得授权测试节点与真实样本后执行试点，新增带日期验收报告 |
| C-03 | V2bX 自动封禁／连接限速 | 待决策 | 需可靠来源归因、误报与重复采集评估及独立需求；当前仅观察定位不含自动处置 | [维护边界](optimization-boundary.md)、[V2bX 指南](v2bx-guide.md) | 保持待决策；未另立需求前不实现自动处置 |

## 线路 D：维护阶段行为边界

| 编号 | 任务 | 当前状态 | 关闭条件或验收标准 | 证据或入口文档 | 下一步动作 |
| --- | --- | --- | --- | --- | --- |
| D-01 | 缺陷修复与已支持环境兼容维护 | 进行中（持续） | 每项改动说明触发条件与行为变化，运行对应回归；涉及 Lua／代理继承／网络时加入真实运行时验证；满足 [维护边界](optimization-boundary.md) 第 4 节维护质量验收线（并发锁、重复执行、变更失败恢复、凭据、下载版本固定、状态码、回归、生产保护） | [维护边界](optimization-boundary.md)、[上游兼容矩阵](upstream-compatibility.md)、[验证记录](verification.md) | 继续只修可复现缺陷、兼容变化与文档／代码一致性 |
| D-02 | 新部署体系／网站架构／信任范围扩展 | 待决策（默认超出当前范围） | 不新增自动安装／管理 LDNMP、NPM 栈，不改造网站镜像，不扩展全自动代理链识别、Docker／面板防火墙管理、Kubernetes、非 systemd 环境或无人值守生产攻击探测；如需扩展须另立需求并增加对应验证 | [维护边界](optimization-boundary.md) 第 1、7 节 | 默认不执行；需求出现时先评审范围与验证方案 |

## 文档与索引归档

| 任务 | 当前状态 | 验收标准 | 入口文档 | 下一步动作 |
| --- | --- | --- | --- | --- |
| 顶层旧审计归档与索引补全 | 已完成（2026-12-27） | 5 篇原 `docs/` 顶层旧审计移入 `docs/audit/`，引用链接已更新；`docs/audit/README.md` 索引全部审计报告；`check-doc-links.py` 与 `check-audit-index.py` 退出 0 | [验收索引](audit/README.md)、[验证记录](verification.md)、[优化边界](optimization-boundary.md) | 新增验收报告放入 `docs/audit/` 并在索引与本路线图登记 |

2026-11-08 至 2026-12-19 期间无新增历史验收报告；2026-12-20 的 [专项依赖补全](audit/2026-12-20-specialist-dependency-completion.md) 已归档并索引。
