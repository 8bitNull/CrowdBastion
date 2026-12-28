# 2026-12-28 vps216 现场验收（A-02 部分关闭）

本轮在可丢弃的测试 VPS `vps216` 上，按 [A-02 现场验收清单](acceptance-checklist.md) 对 `main=7d5028d`（`v0.1.1` 时代快照）执行 A-02 现场验收。**A-02-01 与 A-02-03 关闭条件满足，已关闭；A-02-07 经用户确认按“不适用”关闭（2026-12-28 补记）；A-02-11 已补做 15 分钟定时自动回退与手工回退实证，但缺外部漂移演练，仍记未关闭（部分）；其余各项按实测保持未关闭或部分。** 原始命令输出与日志保存在操作者本地归档，不随仓库分发；本报告只记录脱敏摘要与事实。

## 1. 基本信息

- **日期**：2026-12-28
- **基线提交**：`7d5028d`（`main` 快照，解压到 `/root/CrowdBastion`，无未提交改动；`crowdbastion.sh` 版本 `0.1.1`）
- **版本**：`0.1.1`
- **环境**：测试 VPS `vps216`（公网地址按文档惯例脱敏为 `192.0.2.19`，历史称 vps216，用户确认可丢弃）；Debian 12 bookworm x86_64；内核 `6.18.8-x64v3-xanmod1`；1 vCPU、954 MiB 内存、1.9 GiB swap；磁盘 10 GiB，测试前清理 journal vacuum 释放 907 MiB、删除旧 `/var/backups/crowdsec-1key/hub.*` 约 970 MiB、`docker image prune` 释放 322 MiB，清理后剩余 3.0 GiB；结束时磁盘 73% 已用、2.8 GiB 可用。执行用户 root，直接在生产式主机上执行（非隔离客机）。

## 2. 范围

- **触发条件与行为变化**：A-02 现场验收，无产品代码改动；只验证当前仓库版本在真实 VPS 上的安装／重复安装／卸载、网站重载、重启恢复、双栈流量对照、AppSec、Telegram、Console、LAPI 中心同步、ARM64、长测及网络／端口策略回滚。
- **覆盖内容**：逐项 A-02-01 至 A-02-11（见第 4 节结果表）。
- **明确未覆盖的边界**：无原生 ARM64 主机、无第二台真实中心／节点、未配置 Telegram Bot 与 Console（测试节点定位为不使用官方 Console）、未执行 1 小时／24 小时长测、A-02-04 未用公网独立来源做双栈流量对照、A-02-11 未做外部漂移演练与 IPv6／多来源对照、未更换带 Lua 的 Nginx 镜像。

## 3. 执行命令

```bash
# 现场主机 /root/CrowdBastion（v0.1.1，main=7d5028d）
bash crowdbastion.sh --uninstall
bash crowdbastion.sh --check-clean
bash crowdbastion.sh --install-core
bash crowdbastion.sh --install-core          # 重复安装
bash crowdbastion.sh --uninstall
bash crowdbastion.sh --install-core          # 第二次全新安装

# A-02-02
nginx -t && nginx -s reload                  # Docker nginx:alpine，host 网络
bash crowdbastion.sh --install-appsec
bash crowdbastion.sh --install-web-bouncer   # 工具如实拒绝：镜像无 Lua

# A-02-03
cscli decisions add --ip 198.51.100.88 --duration 2h --reason a02-03-reboot-test
systemctl reboot
cscli decisions delete --ip 198.51.100.88

# A-02-04：两对 network namespace + veth 经真实 INPUT hook（端口 19001-19004）
cscli decisions add --ip 198.19.252.2 --duration 45s
cscli decisions add --ip fd7b:cb19:252:1::2 --duration 45s
# 续封 3m 后于 02:27:15 复测，再按 IP 删除决策

# A-02-05
bash crowdbastion.sh --diagnose-real-ip
cscli console status

# A-02-11
bash crowdbastion.sh --port-policy-plan
bash crowdbastion.sh --port-policy-apply
bash crowdbastion.sh --port-policy-verify
bash crowdbastion.sh --port-policy-commit
bash crowdbastion.sh --port-policy-rollback     # 已提交事务被拒（设计如此）
bash crowdbastion.sh --network-plan
bash crowdbastion.sh --network-apply
bash crowdbastion.sh --network-rollback

# A-02-11 补验（2026-12-28 后续补做）
bash crowdbastion.sh --port-policy-plan
bash crowdbastion.sh --port-policy-apply         # 暂存后等待 15 分钟定时回退；另做一组手工 rollback
bash crowdbastion.sh --port-policy-rollback
bash crowdbastion.sh --network-plan
bash crowdbastion.sh --network-apply             # 制造运行值变化并等待 15 分钟定时回退
bash crowdbastion.sh --network-rollback

# 仓库文档检查
python3 tools/check-doc-links.py
python3 tools/check-audit-index.py
git diff --check
```

## 4. 结果

| 项目 | 命令／入口 | 结果 | 说明 |
| --- | --- | --- | --- |
| A-02-01 真实 VPS 软件包安装、重复安装与卸载 | `--uninstall` → `--install-core` → 重复 `--install-core` → `--uninstall` → `--install-core` | **已关闭** | 旧部署卸载 exit 0，`crowdsec` 1.8.2 与 `crowdsec-firewall-bouncer-nftables` 0.0.38 被 purge，`/etc/crowdsec`、`/var/lib/crowdsec` 删除，`--check-clean` 无残留；首次 `--install-core` 成功：CrowdSec 1.8.3、`crowdsec-firewall-bouncer-iptables` 0.0.38、mode iptables、Bouncer `cs-firewall-bouncer-1798423382` validated、服务 active/enabled、双栈 INPUT/FORWARD/DOCKER 链配置成功；重复 `--install-core` 明确输出“发现本地核心，保留现有软件源及核心版本/已有核心安装，保留软件源及现有版本”，软件包跳过安装／升级，Bouncer 与 Machine 账号数不变，`config.yaml` 与 `bouncer.yaml` SHA256 不变，core PID 与启动时间不变（“配置未变化，跳过核心重启”；“启动配置未变化，跳过重启”）；再次 `--uninstall` exit 0，无包／无目录／无 `CROWDSEC` 链，`--check-clean` 无残留；第二次 `--install-core` 重新安装成功，当前 `crowdsec` 1.8.3 + `crowdsec-firewall-bouncer-iptables` 0.0.38 active/enabled，Bouncer `cs-firewall-bouncer-1798423707` validated |
| A-02-02 生产网站接入与重载 | `nginx -t`、`nginx -s reload`、`--install-appsec`、`--install-web-bouncer` | 部分／未关闭 | Docker `nginx:alpine`（host 网络）`nginx -t` 通过，`nginx -s reload` 成功（error.log 有 signal process started，master 存活，共 2 次重载均成功）；外网域名 `down-us1.354555.xyz` HTTP 301 → HTTPS 200（经 `--resolve`；公网 DNS 只有 AAAA 记录，IPv4 直连不可达）；`--install-appsec` 已配置 AppSec 引擎，`127.0.0.1:7422` 监听，collections `appsec-virtual-patching`/`appsec-generic-rules` 启用，appsec-configs `appsec-default`/`generic-rules`/`virtual-patching` enabled；但 Web Bouncer 请求级接入被工具如实拒绝：`nginx:alpine` 镜像无 Lua，输出“缺少 CrowdSec Web Bouncer 请求处理调用；仅配置 AppSec 引擎不会增加网站请求计数”，未更换镜像、未改站点配置；请求级拦截／AppSec 计数增长未验证 |
| A-02-03 冷启动／重启恢复 | `cscli decisions add` → `systemctl reboot` | **已关闭** | 写入测试决策 `198.51.100.88`（2h，reason `a02-03-reboot-test`），同步后 ipset `crowdsec-blacklists-0` 成员 timeout 7187；真实 `systemctl reboot`（boot_id `17edb233-…` → `9049fc3f-…`），约 65 秒后 SSH 恢复，uptime 1 min；`crowdsec` active/enabled MainPID=1189 18:20:24 NRestarts=0；`firewall-bouncer` active/enabled MainPID=1248 18:20:31 NRestarts=0；ipset 成员仍在（timeout 7081），`cscli decisions list` 含 1 条；iptables `CROWDSEC_CHAIN` 含 `crowdsec-blacklists-0` DROP，ip6tables `CROWDSEC_CHAIN` 存在；外网 HTTP 301 / HTTPS 200，docker nginx/gost/openlist 均运行；测试后删除该决策（ipset 归零） |
| A-02-04 公网 IPv4／IPv6 TCP／UDP 允许与阻断对照 | 两个 network namespace + veth 经真实 INPUT hook（端口 19001-19004） | 部分／未关闭 | 测试源 `198.19.252.2` / `fd7b:cb19:252:1::2`，对照源 `198.19.252.6` / `fd7b:cb19:252:2::2`；封禁前 4 项测试源均 ok、对照 4 项 ok；`cscli` 添加 2 条 45s 决策后（同步约 14s）测试源 v4-tcp/v4-udp/v6-tcp/v6-udp 全部 TimeoutError，对照 4 项仍 ok；原 45s 到期前续封为 3m，02:27:15（加决策 02:26:13 后 62 秒，已超过原 45s 窗口）测试源仍全部 TimeoutError、对照 ok；按 IP `cscli decisions delete` 两条后再同步，4 项全恢复 ok；边界：netns/veth 不是公网物理路径，未做公网独立来源对照，NAT-22 无 IPv6 出站；测试后 netns/veth/echo 进程已清理 |
| A-02-05 真实访客 IP 与拦截证据关联 | `--diagnose-real-ip` | 未关闭 | 该机 nginx 为 `nginx:alpine` 无 Lua Web Bouncer，也未登记真实 IP 配置；`--diagnose-real-ip` 仅输出容器行，无法关联真实访客 IP 与 Bouncer 实际拦截，真实访客 IP 关联未验证 |
| A-02-06 Telegram 真实送达 | — | 未关闭 | 测试节点未配置 Telegram Bot／通知（`/etc/crowdsec/notifications` 无 HTTP 启用，profiles 未启用 notifications，无 `crowdbastion-notify.json`），未做真实送达 |
| A-02-07 官方 Console 注册同步（如适用） | `cscli console status` | **已关闭（不适用）** | 用户已确认：测试节点不使用官方 Console，按验收清单“明确决定不使用 Console”记为“不适用”并关闭；原因：测试专用节点，无 Console 管理用途；Console 注册同步能力不适用于该节点。此前 `cscli console status` 显示未登记（Console connection 空），仅作现场记录 |
| A-02-08 真实 LAPI 中心同步 | — | 未关闭 | 只有单机本地 LAPI／Bouncer 认证（Bouncer validated），无第二台真实中心／节点跨主机 LAPI 同步验证，未完成 |
| A-02-09 ARM64 默认启动 | — | 未关闭（已知阻断） | 本节点 x86_64，不是原生 ARM64，未验证 |
| A-02-10 1 小时／24 小时长时稳定性 | — | 未关闭 | 未执行 1h／24h 长测轮次 |
| A-02-11 网络／端口策略真实回滚 | `--port-policy-*`、`--network-*` | 未关闭（部分） | 2026-12-28 已补做 15 分钟定时自动回退与手工回退实证（端口策略 + 网络 TCP 各一组，含值变化 45→60→45 与 60 恢复；详见第 4.1 节）。端口策略：暂存成功（事务 `8b5deb6767ff4907b8a36e5f3df42358`，deadline 04:09:15Z，change timer 已建），NAT-22 作为外部 IPv4 来源直连 216.238.52.230:19001 被阻断（TimeoutError）、对照端口 19002 返回 ok、SSH 正常；04:09:37Z 定时器自动回退：timer 消失、事务 `rolled_back`、CBP 规则 0、scope 回到 public、19001 恢复 ok；另做手工 rollback 未提交事务成功（CBP 规则 4→0，事务 `rolled_back`）。网络 TCP：设 `tcp_fin_timeout=45` 后 `--network-apply` 成功运行值 60、托管文件生成，期限后自动回退恢复 45 且托管文件删除、事务 `rolled_back`；手工 `--network-rollback` 同样恢复 45 并删除托管文件。**仍缺外部漂移演练**（且未做 IPv6 或独立多来源对照、未做外部漂移演练与 SSH 连续性专项记录）；外部流量对照仅以 NAT-22 作为 IPv4 外部来源完成；19001 为临时测试服务，测后已停止清理。原 2026-12-28 首轮记录（保留）：端口策略：`/var/lib/crowdbastion/port-policy.json`（0600）topology direct，ingress eth0 tcp/19001 mode local → `--port-policy-plan` state=ready effect_count=8；`--port-policy-apply` 暂存成功（事务 `bb02c24bbe58484ba2f5e3f7ce738ab5`，deadline +15min，`crowdbastion-change-*.timer` 已建）；规则 iptables INPUT/ip6tables/DOCKER-USER 对 eth0 tcp/19001 跳 `CBP_0b964ff470e0d0e8aaad`（该链 `-j DROP`）；`--port-policy-verify` 通过；`--port-policy-commit` 提交成功，回退定时器取消，规则保留；已提交事务手工 `--port-policy-rollback` 被拒（设计如此）。隔离 netns 经 veth 不命中 `-i eth0` 规则（实测仍通），未做真实公网入口外部流量对照；随后将 profile 改为 public 提交，释放了 19001 的 CBP 规则（`iptables -S` 中 `CBP_` 数量为 0）。网络 TCP：`/var/lib/crowdbastion/network.json`（0600）loader systemd，keys `tcp_fin_timeout`、`tcp_tw_reuse`，sources 含 `/etc/sysctl.d/99-zz-crowdbastion-anytls.conf`、`99-bbr-ultimate.conf`、`99-network-optimize.conf`；`--network-plan` state=ready，默认值来自 local-kernel-transient-netns；`--network-apply` 暂存成功（事务 `9be74683b7e04b1c8afe84b36dac8c28`，timer 已建，托管文件 `/etc/sysctl.d/99-zz-crowdbastion-network.conf` 生成），因运行值与目标值相同（60/2）无值变化；`--network-rollback` 成功（托管文件移除、timer 取消）；未等待 15 分钟自动回退实际触发，无值变化／外部流量对照，保持部分 |
| 文档与索引检查 | `python3 tools/check-doc-links.py`、`python3 tools/check-audit-index.py`、`git diff --check` | 0 问题 | 本轮仅新增报告与更新 3 个索引／状态文档 |

**结束状态**：`crowdsec` 1.8.3 + `crowdsec-firewall-bouncer-iptables` 0.0.38 active/enabled；ipset 黑名单条目 0；测试决策已删除；netns 无；端口策略 CBP 规则 0；外网 HTTP 301 / HTTPS 200；磁盘 73%（2.8 GiB 空闲）。

### 4.1 2026-12-28 补验：定时回退与手工回退（A-02-11）

补验环境相同：节点 vps216（216.238.52.230），Debian 12 x86_64，`main=7d5028d`（`v0.1.1` 快照），时间均为 2026-12-28 UTC。

**端口策略 · 真实公网外部来源 + 15 分钟自动回退**

- 03:54:14Z `--port-policy-plan` state=ready（ingress eth0 tcp/19001 mode local，effect_count=8）；03:54:16Z `--port-policy-apply` 暂存成功，事务 `8b5deb6767ff4907b8a36e5f3df42358`，deadline `1798430955` = 04:09:15Z，change 回退 timer 已建。
- 应用后从 NAT-22 直连 `216.238.52.230` 做外部探测：19001 TCP 连接 TimeoutError（被阻断）；对照端口 19002（无策略）返回 ok；SSH 53322 正常；`iptables -vnL INPUT` 显示 `CBP_0b964...` 规则命中 3 包。
- 04:09:37Z（期限后约 22 秒）检查：change timer 消失；该事务 state=`rolled_back`；iptables 中 `CBP_` 规则数 0；`--port-policy-status` scope 回到 `public`（上一条已提交 profile）；外部探测 19001 恢复 ok；crowdsec／bouncer 仍 active。

**端口策略 · 手工 rollback 未提交事务**

- 04:27:01Z apply 暂存 → CBP 规则 4 条 → `--port-policy-rollback` 成功 → CBP 规则 0 → 事务 `rolled_back`。

**网络 TCP · 值变化 + 手工 rollback**

- 将运行值 `tcp_fin_timeout` 置为 45（非默认）→ `network.json` 选该键（loader systemd，sources 含 `/etc/sysctl.d/99-zz-crowdbastion-anytls.conf`、`99-bbr-ultimate.conf`、`99-network-optimize.conf`）→ `--network-plan` state=ready，change 45→60。
- `--network-apply` 成功：运行值 60，托管文件 `/etc/sysctl.d/99-zz-crowdbastion-network.conf` 生成（state=managed）。
- `--network-rollback` 成功：运行值恢复 45，托管文件删除，state=absent。

**网络 TCP · 值变化 + 15 分钟自动回退**

- 04:10:40Z 再次设 45 并 `--network-apply` 暂存，事务 `34f379cc76a2487d90487d6def6505e5`，deadline `1798431942` = 04:25:42Z；运行值 60，托管文件存在。
- 04:20:50Z 期限内：timer 剩 4m48s，运行值 60。
- 04:26:31Z（期限后约 49 秒）：运行值自动恢复 45；托管文件不存在；change- 定时器 0；事务 state=`rolled_back`；owned=absent。随后 sysctl 恢复 60（与原 anytls 配置一致）。

**最终清理核对 04:27:26Z**

- `tcp_fin_timeout=60`、`tcp_tw_reuse=2`；netns 0；echo 进程 0；CBP 规则 0；change 定时器 0；托管文件不存在；crowdsec + firewall-bouncer active；决策 0；磁盘 73%；外网 HTTP 301 / HTTPS 200。

**补验边界与结论**

- 端口策略的真实外部流量对照是用 NAT-22 作为外部来源直连 `216.238.52.230:19001` 完成（IPv4）；未做 IPv6 或独立多来源对照，未做外部漂移演练与 SSH 连续性专项记录（SSH 全程可用）。该 19001 是临时测试服务，测后已停止并清理（最终无 `cb_echo` 进程）。
- 关闭条件自查：15 分钟定时回退真实触发（端口策略、网络 TCP 两组均触发并恢复）✓；手工 rollback 恢复未提交变更 ✓；提交后定时器取消且配置持久（首轮端口策略提交验证）✓；回滚过程 SSH 不中断（SSH 全程可用，但无专项连续性记录）△；业务外部客户端允许／阻断对照恢复（19001 阻断→恢复、19002 对照）✓；**外部漂移被保留并明确报告：未做 ✗**。故 A-02-11 仍记**未关闭（部分）**，缺项为外部漂移演练；不把本次补验夸大为已关闭。

## 5. 失败轮次保留

- **A-02-02 Web Bouncer 请求级接入被拒（非缺陷）**：`--install-web-bouncer` 在 `nginx:alpine` 镜像上如实拒绝并输出“缺少 CrowdSec Web Bouncer 请求处理调用；仅配置 AppSec 引擎不会增加网站请求计数”。未更换镜像、未改站点配置；AppSec 引擎已配置但请求级拦截与计数增长未验证，保持部分。原始输出在本地归档。
- **A-02-11 已提交事务手工回滚被拒（设计如此）**：`--port-policy-rollback` 对已提交事务返回拒绝，符合“提交后不可手工回滚”的设计；该行为本身不是失败，但定时回退未实际等待触发，故不构成完整回滚演练。
- **其他项无失败轮次，但均缺少关闭所需现场证据**（见第 6 节）。

## 6. 未覆盖边界与后续

- **A-02-02**：需要带 Lua 的 Web 服务实例（或更换为受支持的 Nginx／OpenResty 镜像）完成请求级接入、AppSec 计数增长与独立外部请求拦截证据。
- **A-02-04**：netns/veth 不构成公网物理路径对照，需用独立公网测试源与对照源覆盖真实入口（含 NAT-22 IPv6 出站限制说明）。
- **A-02-05**：需在有 Web Bouncer 与真实 IP 配置的站点完成真实访客 IP 关联与拦截证据。
- **A-02-06**：需配置真实 Telegram Bot 与通知并取得真实用户收件确认。
- **A-02-07**：用户已确认测试节点不使用官方 Console，按“不适用”关闭（测试专用节点，无 Console 管理用途；Console 注册同步能力不适用于该节点）。
- **A-02-08**：需第二台真实主机作为中心或节点完成跨主机 LAPI 同步、断连恢复与重启验证。
- **A-02-09**：需原生 ARM64 环境；x86_64 结果不能替代。
- **A-02-10**：需安排独立 1 小时与 24 小时长测轮次。
- **A-02-11**：15 分钟定时回退（端口策略与网络 TCP 两组）、手工回滚、值变化 45→60→45 与 60 恢复已于 2026-12-28 补验（见第 4.1 节）；仍缺外部漂移演练，另未做 IPv6／独立多来源对照与 SSH 连续性专项记录，保持未关闭（部分）。
- **A-02-01、A-02-03**：已关闭；关闭证据见第 4 节对应行，原始日志保存在本地归档。
- **A-02-07**：已关闭（不适用），用户确认原因见第 4 节对应行。

## 7. 索引更新

- [x] 已在 `docs/audit/README.md` 追加本报告条目（只新增，不改写已有条目），并更新顶部“最新验收报告”。
- [x] 已运行 `python3 tools/check-audit-index.py` 并返回 0。
- [x] 已运行 `python3 tools/check-doc-links.py` 并返回 0（涉及文档改动）。
- [x] 已同步 `docs/development-roadmap.md` 与 `docs/audit/acceptance-checklist.md` 状态。
