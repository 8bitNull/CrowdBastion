# CrowdBastion 使用说明

[返回 README](../readme.md)

本说明对应仓库 `main` 分支，覆盖网站防护、本地中转精简模式和远端 Bouncer-only。安装前先选节点职责，再使用对应入口；完整验证范围见 [VPS 兼容性矩阵](audit/2026-10-12-vps-compatibility.md)。

## 目录

- [选择部署方式](#选择部署方式)
- [代理协议使用导航](#代理协议使用导航)
- [准备环境与下载](#准备环境与下载)
- [网站服务器](#网站服务器)
- [本地中转精简节点](#本地中转精简节点)
- [远端 Bouncer-only 节点](#远端-bouncer-only-节点)
- [安装后的验证](#安装后的验证)
- [修复后的状态反馈](#修复后的状态反馈)
- [检查返回 2 怎么办](#检查返回-2-怎么办)
- [如何收集问题信息](#如何收集问题信息)
- [日常维护与更新](#日常维护与更新)
- [备份与失败恢复](#备份与失败恢复)
- [移除与卸载](#移除与卸载)
- [常见问题](#常见问题)

## 选择部署方式

| 场景 | 入口 | 本机运行组件 | 需要另行准备 |
| --- | --- | --- | --- |
| 网站日志检测与 IP 阻断 | `--install-core` | CrowdSec、Firewall Bouncer | 实际访问日志与合适的规则集合 |
| 网站在线请求检查 | 网站核心安装后进入菜单 `4 → 1 → 2` | CrowdSec AppSec、兼容的 Web Bouncer | Nginx/OpenResty 或受支持容器布局、逐网站验证 |
| 中转 VPS 自己检测 SSH 攻击 | `--install-relay` | CrowdSec、Firewall Bouncer、系统/SSH 采集 | 本机认证日志或标准 SSH journal |
| 中转 VPS 只执行中心决策 | `--install-relay-bouncer` | Firewall Bouncer | 已就绪的中心 LAPI、独立账号和可信通信路径 |

智能首页先安装系统/SSH 基础，再按选定网站接入日志；不会用基础安装替所有网站自动接入采集。新增网站日志接入前要核验真实访客来源，避免把 CDN 或反向代理出口当成访客。仅日志模式的来源诊断提供配置、样本和外部正常请求对照指引，不会自动标记核验通过；证据不足时保留待人工核验，也不强制安装在线请求组件。上述 CLI 网站安装入口保留原有完整安装范围。

对于性能一般、线路优化的 gost/realm 节点，可优先评估独立中心加 Bouncer 的部署方式，将日志处理放到中心；需要本地独立 SSH 检测时选择本地精简模式。更多 CPU/RAM 可以承载更多日志和规则，但不能补足被转发/NAT 隐藏的源 IP，也不能解决上游带宽耗尽。

512 MiB 本地核心已有短时客机通过证据，256 MiB Bouncer-only 也有早期短时模拟；两者都不是长期容量保证。本轮连续 1 小时/24 小时验收、独立恢复和原生 ARM64 默认启动仍未完成，目前没有本轮新增试用放行组合。生产节点按自身业务量、内存余量、真实流量路径和最新[修复进度](audit/2026-10-12-vps-repair-progress.md)评估。

### 防火墙后端与续封检查

使用 `--firewall-check` 只读检查开机恢复任务、Docker 启动顺序和双栈链；`--firewall-maintenance` 提供启动修复与分阶段迁移。适用条件、回退及验收步骤见[防火墙维护](firewall-maintenance.md)。

首次本地／远端 Firewall Bouncer 安装默认使用 iptables/ipset。系统的 iptables 可以使用 nf_tables 兼容层，这与 Bouncer 的 `mode: nftables` 是不同实现。已确认 0.0.36、0.0.38 的 nftables 后端存在续封缺陷：LAPI 决策仍有效时，内核封禁条目可能在原截止时间消失，见[第二台 VPS 修复实测](audit/2026-10-19-second-vps-remediation.md)。其他 nftables 版本只标为尚未验证，不推断修复状态。

脚本检查基础配置和 `.local` 合并后的后端，诊断优先识别运行中 Bouncer 的二进制；修改前还检查 systemd 有效 `ExecStart` 指向的磁盘程序，避免重启后启用已知缺陷版本。任一程序命中已确认缺陷时，核心重装、Bouncer 安装／配置和连接修复会在相关修改前停止；无法确认的版本明确标为尚未验证，已有后端不会自动迁移。需要迁移的节点先备份配置、规则及有效决策，准备控制台和管理员来源保护，再安排切换和验收。

### 智能首页与防护目标

无参数启动先进行有时间预算的只读识别，不立即安装或要求填写用途问卷。已有组件即使不在保存目标内也继续检查；配置存在、服务运行、接入完成和实际验证分别展示，未知或空闲日志不误报为成功或故障。

首页 `1` 为当前推荐任务，`2` 为日常管理，`3` 调整防护目标，`4` 为高级工具。目标采用系统与登录安全、网站、代理/中转检查、接收已有中心结果等业务表达。本机检测与只接收中心结果不能混成同一部署方案；V2bX 观察可组合，其他代理程序不自动视作 V2bX。

首页 `3` 保存目标和网站检查范围，本身不安装组件。记录位于 `/var/lib/crowdbastion/user-flow.json`，版本 1、0600，保存目标、实例选择、暂缓项与最近尝试；不保存密钥、原始日志或可执行命令。适用的旧用途会在确认后同步到 `node-roles.json` v1；旧用途损坏仍可从 `4 → 7` 重设，权限、归属或链接异常先人工处理。修改高级用途导致新旧范围不一致时，新流程要求重新确认目标。

首页 `1` 的任务页为：`1` 开始/明确重试，`2` 查看详情，`3` 查看全部待办并恢复暂缓项，`4` 暂时不处理，`5` 重新检查，`0` 返回。任务按未完成变更、执行前提、已有故障、目标所需部署、实际验证排序。取消、失败或返回 0 不直接标记完成；复查证据决定下一步，失败不会自动重放。退出后再次启动重新检查；相关配置或证据变化时，旧暂缓记录不掩盖新问题。

网站目标需选择实际运行实例。一个 Nginx/OpenResty 实例可能影响其中多个域名；一个实例通过不代表其他实例通过。网站日志目标会核对选定实例的实际访问日志读取/解析与已启用的 HTTP 规则，SSH 日志成功不能代替网站证据。日志接入仅使用选定实例有效配置明确引用的路径，不根据共享挂载目录猜测其他实例日志。在线请求检查继续按引擎、bridge 私有连接（适用时）、拦截组件、真实 IP 与辅助请求测试推进；只选择日志检测不强装请求引擎。bridge 网关须自行准备，登记不创建转发、不改变镜像或网络。访客 IP 通过现有正常请求关联验证器核对，不能凭信任配置文件存在标记通过。

日常管理 `2 → 1` 为封禁与放行，`2 → 2` 为通知，`2 → 3` 为规则维护，`2 → 4/5` 为维护副本查看/同步，`2 → 6` 为备份说明。远端节点按已有连接记录分发，不在本机执行中心 cscli 管理。仅保存远端目标不会卸载已有本地核心。

高级管理保留原内部 1–8，例如网站安装仍为 `4 → 1 → 1`，专项修复仍为 `4 → 4`；新增 `4 → 9` 本次详情、`4 → 10` 待办、`4 → 11` 协议导航。原用途向导和专项检查作为兼容工具保留，不再构成竞争的首页流程。`4 → 8` 的旧检查页仍提供详情、重查和脱敏导出。

配置修改沿用现有备份和管理锁；基础安装和远端连接先在锁外收集输入、展示范围并确认，再取得锁复核；EOF 或拒绝远端计划不会提前安装依赖。现有网站和防火墙专项工具保留各自预检、输入与恢复步骤。只有已加载且明确停止/失败、配置及后端检查通过的服务，才提供确认后尝试启动；V2bX 仅排查。

同时发现本地核心和远端登记时，需要确认本次维护范围；范围按配置绑定，两类部署仍保留只读检查，不自动迁移。已有 24 小时内且配置匹配的入口验收按其范围展示，其他入口仍需验证。网站内置请求测试只完成所选实例的辅助测试，地址必须匹配该实例的有效域名；通过后保存有限结果，仍需关联外部请求、真实 IP 和具体规则日志完成实际验收。代理适用说明也可完成“已查看”，不因此宣称程序已实际验证。

暂缓记录按相关组件、选定实例及相关检查绑定。无关通知、其他实例或额外检查结果不会清除该项暂缓；相关配置或证据变化时重新提示。暂缓部署冲突或未提交事务不会解除实际修改的前提。

防火墙迁移或暂存变更未结束时，提交/回退入口优先；退出不代表提交，也不取消原自动回退机制。防火墙维护仍可从 `4 → 4 → 5 → 5` 或 `--firewall-maintenance` 进入。

CLI `--status`、`--status-details`、`--status-json` 保留既有用途范围、输出及退出码，不引入新问卷；`--status-json` 仅新增可选只增字段 `product_version`、`acceptance_summary`（版本仍为 1，既有字段语义不变）；未保存旧用途时仍使用原默认检查范围。新首页单独根据业务目标与部署事实解析范围。

| 检查结论 | 对普通用户的含义 |
| --- | --- |
| 运行检查通过，实际拦截待验证 | 已取得适用运行项的通过证据，本次未发现需要修复的问题；继续按推荐方法验证外部连接是否被拦截 |
| 发现问题，需要处理 | 已确认故障，先处理展示的问题；例如防火墙服务停止时推荐查看该服务日志 |
| 部署尚未完成 | 当前用途所需的配置或组件缺失，按推荐入口补齐 |
| 检查未完成，暂时无法判断 | 必需状态无法读取或证据不足；空闲日志也可能没有解析样本，先看详情再决定处理方式 |

可选 AppSec／WebUI 未部署不会出现在短总结中；已部署组件的故障仍会检查。V2bX 独立观察不要求本地 CrowdSec 或未安装的 Firewall Bouncer；已经安装的防火墙组件若缺配置，仍会提示。当前只读运行检查保留实际拦截待验证，服务、来源集合规则或累计计数不能代替业务验收。

叶子操作后保留一次阅读暂停；返回子菜单、返回首页和无效选项不再要求额外回车。

| 保存用途 | 整体检查的重点 |
| --- | --- |
| 网站 | 核心服务、LAPI、网站日志、AppSec 和已部署组件 |
| 本地中转 | 核心服务、LAPI、系统／SSH 来源 reads/parsed、IPv4/IPv6 封禁规则引用；未部署网站时 AppSec 不适用 |
| 远端执行 | 托管远端 Bouncer 状态及本机防火墙规则；不要求本地核心或查询本地 LAPI／SSH 采集 |
| V2bX 落地 | V2bX 配置、连接来源与封禁位置；已有本地核心同时检查系统防护，未部署核心也可独立诊断 |

组合用途覆盖相关检查。若发现本工具已部署的网站／AppSec 配置，即使没有选择网站，仍提示并核查这些组件，避免掩盖故障。系统日志读取和解析成功只证明采集链路；攻击检测及实际业务阻断仍需分别验证。检查结果有异常时退出码 `1` 优先于尚未验证的 `2`。

## 代理协议使用导航

不确定新增协议从哪里使用时，从首页 **`4 → 11`** 进入。也可从检查与修复 `4 → 4 → 10` 或安装/调整页 `8` 进入；V2bX 专项菜单第 `5` 项直接打开协议选择。高级管理内部编号和 CLI 命令不变，新首页编号以本文为准。

1. 选择程序：V2bX、V2Node，或其他/不确定。V2Node 是程序名，其实际仓库与版本仍待核验。
2. 选择协议：AnyTLS、VMess、VLESS、Shadowsocks/2022、Trojan、Hysteria 1/2 或 TUIC。
3. 按实际配置选择外层传输和直连/共享中转拓扑。不确定时选择“不确定”；仅确认 TLS 不能确定 VMess/VLESS 使用 TCP。
4. 查看本次只读指导，再按需检查短时环境、TCP 配置归属或选定入口端口。TCP 与端口管理中的应用仍单独确认、持锁并保留回退流程。

选择只用于本次查询，不保存用途/业务配置，也不替换已设置的 `NODE_*` 环境变量。任一步 `0` 或 Ctrl+D 返回，不触发安装、调参或封禁。独立代理程序无需选择“V2bX 落地”用途；可直接进入首页 `4 → 11`，无需先保存防护目标。现有 roles v1 及 V2bX 健康检查语义保留。

导航的“适用指导”不等于专项日志检测、实际运行验证或吞吐验收。QUIC 拥塞控制属于程序实现；内核 TCP BBR 不设置 QUIC 控制器。完整能力边界与官方来源见[协议资料](protocol-capabilities.md)。自动化查询仍用原 `--protocol-status` 和 `NODE_PROGRAM/NODE_PROTOCOL/NODE_TRANSPORT`；该命令不新增交互，声明画像仍返回 `2` 表示运行未验证。

## 准备环境与下载

需要 systemd Linux、root 权限、Bash、预先安装的 Python 3、可访问的官方软件源。Python 3 用于安全管理锁；缺少时所有需锁的修改入口在创建锁及业务修改前停止，即使是首次安装也不绕过。核心安装覆盖 Debian/Ubuntu 和 CentOS/RHEL/AlmaLinux/Rocky/Fedora 分支；实际支持范围以矩阵中的系统版本和测试模式为准。受限容器、LXC/OpenVZ 的防火墙权限需另行检查。

安装前保存现有 CrowdSec/防火墙配置，确认管理员公网来源 IP，准备 VPS 控制台或其他可用恢复入口。已有 gost、realm、NAT 规则继续由其原工具管理。

```bash
git clone --branch main https://github.com/8bitNull/CrowdBastion.git
cd CrowdBastion
bash crowdbastion.sh --help
sudo bash crowdbastion.sh
```

始终保留完整 `lib/`，不要只下载一个 `.sh` 文件。命令行每次只指定一个操作；安装和配置参数仍有交互输入。菜单输入 `0` 返回，`Ctrl+D` 或输入结束退出；取消确认不会执行删除、注销或卸载。

已有 `crowdsec-1key` 检出可直接更新远程地址并升级，无需重装或改动安装路径；具体步骤见 [更名与升级](project-rename.md)。旧脚本入口仍可使用，需同时保留它指向的 `crowdbastion.sh`。

Python 3 必须在首次修改操作之前手动准备；PyYAML 是配置编辑依赖，安装入口可补齐。按系统选择一组准备命令：

```bash
# Debian / Ubuntu
sudo apt-get update
sudo apt-get install -y python3 python3-yaml

# RHEL 系列：另选这一组，不需执行上面的 apt 命令
sudo dnf install -y python3 python3-pyyaml

# 检查 root 实际使用的 Python
sudo python3 -c 'import yaml; print(yaml.__version__)'
```

WebUI 另需 Docker/Compose；定时更新另需运行中的 cron/crond。容器镜像、规则和核心软件包仍需下载。

## 可选环境、端口与 TCP 检查

菜单 `4 → 4` 保留原有 1–5 项，新增 `6` 短时环境压力、`7` TCP 配置归属与可选恢复、`8` 选定入口端口策略、`9` 程序／协议／传输声明。TCP／端口子菜单均为 `1` 状态、`2` 只读计划、`3` 确认后暂存、`4` 核验、`5` 重新核验并提交、`6` 回退。准备私有 JSON 后才可计划应用；默认安装不自动执行这两类策略。

`sudo bash crowdbastion.sh --environment-status` 输出完整采样 JSON：默认三个快照、两个 0.25 秒窗口，连续窗口压力才拒绝，单次尖峰另记；PSI 缺失不是自动失败。稳定／持续压力／未知分别返回 `0/1/2`，锁内变更门禁对压力或未知返回 `75`。菜单和修改门禁用同一次采样的短结论，不把历史 PSI 平均当作当前压力，也不保证后续耗时或终止内核 D 状态。

[端口策略](port-policy.md)列明 JSON 格式、管理 TCP 端口保护、源端口不限和 host/Docker 边界；[网络配置](network-configuration.md)列明 loader/别名和支持的 TCP 项；[协议能力](protocol-capabilities.md)提供声明示例、官方资料和未知版本边界。先从独立客户端验收暂存结果，再在 15 分钟内提交；本地核验不能代替实际阻断与吞吐测量。

## 网站服务器

### 安装核心并检查日志

```bash
sudo bash crowdbastion.sh --install-core
sudo bash crowdbastion.sh --status
sudo bash crowdbastion.sh --check-logs
```

基础安装对应菜单 `4 → 1 → 1`；安装后从首页 `1` 检查，日志专项检查在 `4 → 4 → 2 → 1`。安装时按提示核对管理员来源 IP。菜单 `4 → 2 → 1` 按网站类型选择规则；需要 Web 日志检测集合时使用 `--install-waf`。检查实际访问日志是否读取，日志中客户端 IP 是否正确；新增站点后可使用 `--repair-logs` 按实际配置和挂载补齐采集。

### 接入 AppSec 与 Web Bouncer

菜单 `4 → 1 → 2` 分别提供 AppSec 配置、首次 Web Bouncer 安装、状态、主动验证、故障策略和停用。新装本工具托管的容器 Web Bouncer 时，AppSec 和 LAPI 故障均返回 403；故障期间正常访客也可能被拒绝。旧安装重新接入会升级受管模块并保留原有策略，可用 `--appsec-policy` 分别设置两项故障策略。命令行步骤为：

```bash
sudo bash crowdbastion.sh --install-appsec
# 尚无 Web Bouncer 时，在 AppSec 监听就绪后安装
sudo bash crowdbastion.sh --install-web-bouncer
sudo bash crowdbastion.sh --appsec-status
sudo bash crowdbastion.sh --verify-appsec
```

AppSec 集合、监听、Web Bouncer 接入和实际请求验证是不同步骤。按提示选择实际部署方式、容器和站点；不要只凭监听 7422 或服务 active 判断网站已有 WAF。

1Panel、科技lion LDNMP、NPM 和宿主机 Nginx/OpenResty 的适配前提见 [AppSec 接入与环境适配](appsec-guide.md#web-bouncer-与环境适配)。原生容器首次安装使用实际持久化挂载；Docker bridge 需要先准备私有 LAPI/AppSec 网关，再用 `--configure-docker-endpoints` 登记，登记入口不会自动创建网络或暴露公网端口。

故障策略修改和已有托管模块升级还需要[可读取的 master 重载日志](appsec-guide.md#正文与故障策略)：主配置直接设置绝对路径普通文件 `error_log ... notice;` 并提前正常加载。只有 stderr 管道、syslog 或无法确认本次重载记录时，工具返回未确认并恢复本次修改。

### 核对真实客户端 IP

存在 CDN、反向代理或多层容器时，进入菜单 `4 → 1 → 3` 或 `4 → 4 → 2 → 3`，先选择 Docker/宿主机，再做只读诊断、修复、正常请求核验或撤销。用受控的正常页面请求关联访问日志 IP 与 Web Bouncer 使用的 IP。只信任明确的代理来源，不把所有来源的 X-Forwarded-For 都视为可信。

`--admin-allowlist` 管理中央管理员 AllowList，**会使该来源跳过 AppSec**；不要把 CDN 或共享代理网段当作管理员 IP 加入。

## 本地中转精简节点

适用于本机需要独立系统/SSH 检测的 gost、realm、socat、Nginx Stream 或 NAT 节点。

```bash
sudo bash crowdbastion.sh --install-relay
sudo bash crowdbastion.sh --relay-status
sudo bash crowdbastion.sh --relay-path
sudo cscli metrics
```

安装入口是菜单 `4 → 1 → 5`；诊断入口是 `4 → 4 → 3 → 1` 和 `4 → 4 → 3 → 2`。安装补齐 linux、sshd、whitelist-good-actors，优先复用 `/var/log/auth.log`、`/var/log/secure` 或标准 SSH journal。自定义 SSH unit/日志需人工核对，使用 metrics 确认日志真的被读取与解析。

安装成功后会自动检查中转服务与防火墙，终端中可选择进入 `--verify-relay`（菜单 `4 → 4 → 3 → 3`）引导验收。需要独立测试来源与正常对照设备；完整准备与四步流程见 [中转入口引导验收](relay-mode.md#中转入口引导验收)。

此入口保留已有 Web/AppSec 组件，重复安装不会自动把完整版“瘦身”。纯中转缺少系统采集时重新执行 `--install-relay`；菜单 `4 → 2 → 4` 可按已保存的本地中转用途补齐系统/SSH 规则，CLI `--reset-baseline` 仍是网站基础集合入口。

在 `--relay-path` 中声明节点角色、用户态/NAT/bridge 路径和 TCP/UDP 入口端口。宿主机 gost/realm 通常检查 INPUT，内核 DNAT/路由转发检查 FORWARD，Docker bridge 需核对实际钩子和跳转顺序。多跳入口看到的来源可能只有上游节点；封禁该来源会影响其所有用户。详见 [中转模式](relay-mode.md)。

检查开机防火墙恢复任务是否与 Docker、Firewall Bouncer 冲突：`iptables-restore` / `ip6tables-restore` 默认会清空所恢复表中的现有规则。旧快照若由无启动顺序约束的 `@reboot` 任务加载，可能删除刚建立的 CrowdSec 和 Docker 跳转。应备份并核对快照与任务归属，再停用过期任务，或将必要的基础规则恢复安排在动态防火墙服务之前；不要保存动态封禁集的引用后直接在开机时恢复。修复示例与隔离复现见 [VPS 追加复审](audit/2026-10-30-vps3-rereview.md)。

## 远端 Bouncer-only 节点

### 中心先创建节点账号

在已就绪的中心 CrowdSec 上，为每个中转节点创建不同账号：

```bash
# 仅在中心执行；返回的密钥保存到安全位置
sudo cscli bouncers add relay-a
```

中心 LAPI 应可经可信私网/WireGuard 到达，或通过证书有效的 HTTPS 提供访问。限制中心入口来源，确认中转到中心的连通性；不直接把明文 HTTP LAPI 开放到公网。中心监听、TLS 和日志转发须自行准备，具体边界见 [中心运维说明](remote-bouncer-operations.md)。

### 中转节点接入

```bash
# 仅在中转执行：URL 和密钥按提示交互输入
sudo bash crowdbastion.sh --install-relay-bouncer
sudo bash crowdbastion.sh --relay-bouncer-status
```

对应菜单 `4 → 1 → 6 → 1` 和 `4 → 1 → 6 → 3`。输入中心实际 LAPI URL（例如私网 `http://10.20.0.1:8080/`）和刚创建的 Bouncer 密钥。密钥隐藏输入，不放进命令行参数。首次无 Bouncer 的安装使用校验后的官方 0.0.36 发布包；已有基础配置时复用原安装和防火墙后端，非托管 `.local` 覆盖或归属冲突会拒绝自动修改。

接入不会安装本地 CrowdSec，也不会自动停用已有核心。本地核心产生的决策不会自动转发给中心。若要中心识别中转 SSH 攻击，另行配置可信日志集中采集，并确认中心解析到原始攻击来源 IP。

首次接入成功后自动检查中转防火墙，随后可选择进入 `--verify-relay`；测试决策命令明确只在检测中心执行。向导不会访问中心或调用本地 cscli。

### 更换中心或密钥

先在中心创建新账号，然后在对应中转执行：

```bash
sudo bash crowdbastion.sh --configure-relay-bouncer
sudo bash crowdbastion.sh --relay-bouncer-status
```

确认真实同步和业务验证正常后，再在中心撤销旧账号。`--relay-bouncer-status` 不发起认证请求，状态正常不等于 URL/密钥已完成实际认证和业务阻断验证。中心账号也可用 `sudo cscli bouncers list` 检查拉取记录。

## 安装后的验证

中转节点可先运行 `sudo bash crowdbastion.sh --verify-relay`，按提示完成正常连接、短时封禁、独立来源对照和恢复。结果分为本次入口通过（人工确认）、未通过与未完成，支持范围见 [验收说明](relay-mode.md#中转入口引导验收)。静态运行检查仍保留实际拦截待验证。

对于本地核心，检查配置、服务和解析结果：

```bash
sudo crowdsec -t
sudo systemctl is-active crowdsec crowdsec-firewall-bouncer
sudo cscli metrics
sudo cscli alerts list
sudo cscli decisions list
```

远端 Bouncer-only 节点只检查自身 Bouncer；核心、metrics、alerts、decisions 在中心查询。日志解析计数、服务状态、决策存在和业务阻断分别核验。

在自己控制的测试环境，用独立测试来源和正常来源对照：正常 TCP/UDP 可达，封禁测试来源后其新连接失败，正常来源仍可达，解封后恢复。选择目标入口，分别核查实际启用的 IPv4/IPv6、INPUT/FORWARD 路径；避免用管理员 SSH 来源、共享出口或上游中转做封禁试验。实验结束删除测试决策。实验示例中的 TEST-NET 地址不能替代真实可控客户端。

另做续封对照：先设置短时封禁，在到期前延长该测试来源的封禁；越过原截止时间后，确认决策仍有效、内核条目仍存在且测试来源的新连接仍被阻止，独立正常来源始终可达。分别验证删除决策和自然到期后恢复，只清理自己创建的测试决策；按业务覆盖启用的 IPv4/IPv6 和 TCP/UDP。服务 active、集合存在或累计命中数均不能替代这组时间与流量对照。

本地节点在 LAPI 上操作决策；远端节点在其中心操作。仅创建一个测试 IP 决策并查看集合，不等于已验证真实流量阻断。已有长连接和 conntrack 可能继续通行，应使用新会话测试。

| 命令/情况 | 如何解读 |
| --- | --- |
| `--status` 返回 `1` | 发现异常，按输出检查具体链路 |
| `--status` 返回 `2` | 存在尚未验证项目，不能当作全链路通过 |
| `--relay-status` / `--relay-path` 返回 `2` | 只取得静态/路径证据，还需真实业务验证；是这些入口的预期边界 |
| `--verify-relay` 返回 `0` / `1` / `2` | 本次入口人工验收通过 / 已确认连接对照失败 / 未完成或缺少证据，不代表其他入口也通过 |
| `--relay-bouncer-status` 返回 `0` | 托管配置与服务检查通过，未验证远端认证/业务阻断 |
| 修改操作返回 `75` | 另一管理操作持锁，等其正常结束后重试 |
| 安装/配置命令其他非零退出 | 本次操作未成功，保留诊断并检查恢复状态 |

日志路径、低解析率和代理信任的详细排查见[日志、防火墙与真实 IP 参考](detection-guide.md)。

## 修复后的状态反馈

交互检查显示当前阶段；选择推荐操作并成功修改配置或启动服务后，会自动进行一次只读复查。取消、仅查看说明或执行失败会保留本页和错误原因，仍可选 `3` 手动重查。`2` 查看技术详情，终端具备 `less` 时分页；`4` 导出权限为 `0600` 的脱敏报告。导出隐藏常见凭据（含带空格的 API Key 和 Cookie 字段）、IP 和 URL，分享前仍须核对域名、路径及业务信息；目标目录须已存在、归当前运行用户所有，且上级目录不能由其他用户替换，已有文件不会覆盖。

首页先检查并推荐一步，专项工具集中在高级管理，日常维护在首页 `2`。已有部署不会因未选择新目标而自动重装。安装核心或本地中转前，脚本先校验管理员 IP，再预览已有组件、软件包、配置、服务及防火墙影响，明确确认后才开始安装。管理员地址的中央 AllowList 也会旁路 AppSec；仅确认自己的实际管理来源。

## 检查返回 2 怎么办

`2` 不是脚本故障，通常表示“部署／证据不全”或“运行通过但实际拦截待验证”。先看结论和推荐下一步，再按用途区分：

- `--status`、`--status-details`、`--status-json` 返回 `2`：若结论为“运行检查通过，实际拦截待验证”，按 `--status` 输出的下一步做外部拦截验证；若为“部署尚未完成”或“检查未完成，暂时无法判断”，查看详情并补齐缺失组件或读取条件，空日志先产生正常访问后再查。
- `--relay-status`、`--relay-status-details`、`--relay-path` 返回 `2`：只取得静态或路径证据，仍需独立来源对照完成真实业务验证（`--verify-relay` / `--verify-relay-lifecycle`，`0` 表示人工确认通过，`1` 确认失败，`2` 未完成）。
- `--diagnose-v2bx`、`--diagnose-v2bx-details` 返回 `2`：V2bX 专用攻击检测与外部连接拦截尚未验证；本检查只核对配置、运行证据和本地 Bouncer。
- 只有 `summary.status`（或进程退出码）为 `1` 才表示已确认故障或读取失败；`0` 表示本次适用的运行检查与防护验证均已通过。

不要为了让检查变绿而跳过外部对照或删除保护；每次只读检查都不会修改服务或规则。

## 如何收集问题信息

需要排查或反馈时，先保持只读，记录节点负责模式、系统发行版／架构、执行的命令及退出码，再提供脱敏后的证据：

```bash
# 简短结论（返回 0/1/2 与结论对应）
sudo bash crowdbastion.sh --status

# 完整只读技术详情（如需留存可重定向到私有文件）
sudo bash crowdbastion.sh --status-details

# 结构化结论（版本 1；可选只增字段 product_version、acceptance_summary）
sudo bash crowdbastion.sh --status-json

# 中转节点 / V2bX 节点对应详情入口
sudo bash crowdbastion.sh --relay-status-details
sudo bash crowdbastion.sh --diagnose-v2bx-details
```

交互检查页选择 `2` 可查看捕获的详情，选择 `4` 可导出权限为 `0600` 的脱敏报告（隐藏常见凭据、IP 与 URL；分享前仍需人工核对）。命令行详情可能包含主机名、路径和原始服务输出，分享前请先脱敏。

常用日志位置（只读，按权限加 `sudo`）：

- 检测服务：`journalctl -u crowdsec -n 50 --no-pager`，或核心日志 `/var/log/crowdsec.log`
- 防火墙封禁服务：`journalctl -u crowdsec-firewall-bouncer -n 50 --no-pager`
- 落地节点服务：`journalctl -u V2bX.service -n 50 --no-pager`（可用 `V2BX_UNIT` 覆盖）
- 自动更新 Hub：`/var/log/crowdsec-1key-update.log`；配置修改备份位于 `/var/backups/crowdsec-1key/change.*`（0700，含凭据文件 0600，不要整体上传）

更多只读工具：`--check-logs` 检查新增日志、漏采与重复采集；`--appsec-status` 查看网站请求检测日志、监听与运行状态；`--relay-bouncer-status` 核对远端中心连接；`--runtime-status` 比较源码与 cron 维护副本；`--check-clean` 检查残留。`--status-json` 的 `acceptance_summary` 只说明当前 A-02 现场验收基线开放，不代表本次检查通过。

## 日常维护与更新

```bash
# 按节点模式选择状态入口
sudo bash crowdbastion.sh --status

# 本地核心或中心：手动更新 Hub
sudo bash crowdbastion.sh --update-hub

# 本地核心或中心：配置每天 03:30 的 Hub 更新
sudo bash crowdbastion.sh --enable-cron
```

仅 Bouncer 的节点不运行本地 Hub 更新。定时任务使用服务器时区，需 cron/crond 正常运行；日志在 `/var/log/crowdsec-1key-update.log`，保留 8 份轮转。更新 Hub 不等于更新 CrowdSec 软件包；CAPI 社区决策由引擎同步。

更新本工具源码前先结束修改操作，再在未自行修改源码的检出目录执行：

```bash
git fetch origin
git switch main
git pull --ff-only origin main
bash crowdbastion.sh --help
```

有本地源码改动时先保存并审阅冲突，不覆盖自己的修改。`--enable-cron` 会把脚本及依赖复制到 `/usr/local/lib/crowdsec-1key/current`；只更新仓库不会自动更新已有 cron 使用的副本。

```bash
# 比较当前源码与维护副本的内容指纹
sudo bash crowdbastion.sh --runtime-status

# 预览并确认同步，保留 cron 原文和原执行时间
sudo bash crowdbastion.sh --sync-runtime
```

首次尚未启用定时任务时使用 `--enable-cron`。后续通过首页 `2 → 4/5` 或上述命令查看、同步；同步不安装软件包、不拉取源码，也不重设计划。托管副本内容不完整时可用 `--sync-runtime` 重新同步；若 cron 已被注释或指向其他命令，则会拒绝同步并提示核对，避免误以为后续任务已更新。

可选 TG 交互机器人从 `sudo bash crowdbastion.sh --custom-bot` 管理。已部署时先选 `4` 比较代码指纹，再选 `5` 预览并确认保留配置更新；运行中的机器人短暂停止后重启，原停用服务保持停用。该更新包含机器人及其随附主脚本，与 cron 的 `--sync-runtime` 分开。新版 TG 状态读取与终端相同的按用途检查，修改操作与终端共用维护锁；详见[机器人更新及恢复说明](2026-10-13-custom-telegram-bot.md#代码版本检查与更新2026-11-01)。

其他可选操作：菜单 `4 → 5 → 1` 部署 WebUI；`4 → 5 → 3` 管理 Telegram，首次默认即时通知，也可选择官方批量通知。`--telegram-test` 会发送真实测试消息，API 接受只说明服务接收成功。菜单 `4 → 4 → 5 → 3` / `--optimize` 先诊断，默认不选择任何修复，再汇总确认；不要把它当作无条件“一键提速”。WAL 通过 `--enable-wal` 在明确数据库为本地磁盘后启用。

WebUI 接入条件、Telegram 即时/批量通知、API 回执和维护事务细节见[管理与维护参考](management-guide.md)。完整参数见[命令行参考](cli-reference.md)。

## 备份与失败恢复

已有防火墙部署可使用 `sudo bash crowdbastion.sh --repair-existing`，或防火墙维护菜单第 `7` 项。入口先只读检查，再显示范围并确认；逐项询问是否停用明确识别的 root `@reboot iptables-restore` / `ip6tables-restore` 旧快照任务。未识别任务、规则恢复服务和读取失败会阻断自动修复，需人工核对。不会删除快照、自动切换后端或重启 Docker/VPS。

修复保留自定义链，补齐双栈 INPUT、FORWARD 和适用的 DOCKER-USER，设置 Docker 启动顺序，沿用维护锁、私有备份与配置失败恢复；重启 Bouncer 后最多等待 30 秒核对决策同步。短于 15 秒即将到期的决策不纳入入核快照；存在自定义决策过滤或认证方式尚未支持时报告未确认。普通状态检查不等待、不修改，遗漏可能显示“等待同步”，需重新检查；公网真实拦截仍需独立验收。

旧 cron 每次修改分别保存备份，失败时按逆序恢复；若期间被外部修改，拒绝覆盖并要求核对。该入口提供当前进程内失败恢复，不等于带独立定时器的后端迁移恢复，也不宣称已完成重启演练。

普通配置修改备份位于 `/var/backups/crowdsec-1key/change.*`；Hub 事务快照位于 `hub.*`。目录权限 700，含凭据文件权限 600。不要将完整配置、密钥或备份上传到公开仓库。

新快照 format 3 把文件内容分块保存在 `files/`，`transaction.json` 记录元数据和校验值。**保留或迁移快照时复制整个目录**。旧 format 2 可以恢复，但其内嵌内容读取仍需更多内存。快照不包含运行中的 SQLite 数据库及 WAL，不能代替数据库专门备份。

配置校验失败不会重启核心；启动/加载失败会尝试恢复原配置和服务。快照损坏、权限异常或外部写入冲突会拒绝恢复，需保留现场核对。安装的系统软件包和依赖不属于文件事务完整回滚范围。

确需手动恢复 Hub 时，先结束其他管理操作，确认目标快照及冲突提示，再按实际目录替换下面路径：

```bash
sudo python3 lib/crowdsec_maintenance.py restore /var/backups/crowdsec-1key/hub.实际目录 && \
sudo crowdsec -t && \
sudo systemctl reload crowdsec && \
sudo bash crowdbastion.sh --status
```

本步骤只适用于本地核心或中心。恢复失败时不要删除保护文件或数据库来绕过检查；先检查工具输出和日志。

## 移除与卸载

远端中转撤销接入：

```bash
sudo bash crowdbastion.sh --remove-relay-bouncer
```

这会停用 Bouncer 并移除托管远端覆盖，保留基础配置、软件包、二进制和 standalone unit，不会自动启动原本地配置。中心旧账号需管理员另行撤销。随后直接执行本地核心安装可能被迁移保护拒绝，须先人工核对保留的 unit、二进制、配置和包归属，具体见 [迁移边界](relay-mode.md#远端与本地核心之间的迁移边界)。

本地核心卸载前，先按提示撤销仍接入的 Web Bouncer 并验证网站，然后执行：

```bash
sudo bash crowdbastion.sh --uninstall
sudo bash crowdbastion.sh --check-clean
```

卸载必须明确确认，会停止服务、移除检测到的软件包及 CrowdSec 数据；防火墙无法检查或仍有受管理资源时会中止/保留现场。备份、系统日志、软件源和其他容器不自动删除。只需停用 AppSec 时使用 `--disable-appsec`；撤销本工具的原生容器 Web Bouncer 使用 `--remove-web-bouncer`。

## 常见问题

| 现象 | 排查步骤 |
| --- | --- |
| 找不到 `lib/` 或辅助模块 | 下载并保留同一分支的完整仓库；不要混用旧单文件脚本 |
| 已安装 PyYAML 仍报缺少依赖 | 用 `sudo python3 -c 'import yaml'` 检查实际解释器，核对自定义 Python/虚拟环境 |
| Firewall Bouncer active，但不能确认阻断 | 检查实际 LAPI、账号拉取、链/集合引用、入口路径，并做独立客户端对照 |
| 远端 URL/密钥无效 | 检查私网/HTTPS 连通与证书、中心账号；用 configure 入口重新输入，保留其他节点账号 |
| 移除远端后本地安装被拒绝 | 核对保留 standalone unit 和配置，按迁移边界人工处理；不要直接删除归属保护 |
| metrics 没有 SSH 解析 | 确认真实认证日志/SSH unit、标签和新事件；远端 Bouncer-only 需另配中心采集 |
| 更新失败或回滚提示冲突 | 检查更新日志与完整快照，暂停外部并行写入，保留现场 |
| ARM64 核心启动超时 | 先查看 unit 和启动日志；TCG 曾出现默认超时，原生验证尚缺，不直接套用诊断延时 |
| 线路良好但 VPS 被大流量打满 | 需要上游限流或清洗；本工具的 IP 决策阻断不能恢复已耗尽的上游带宽 |

只读查看服务日志：本地核心用 `journalctl -u crowdsec -n 50 --no-pager`；Bouncer 用 `journalctl -u crowdsec-firewall-bouncer -n 50 --no-pager`，按权限加 `sudo`。反馈时说明系统/架构、内存、节点模式、命令、退出码、来源路径和脱敏日志。

更多参考：[中转模式](relay-mode.md)、[中心运维](remote-bouncer-operations.md)、[性能测量](relay-benchmark.md)、[验证记录](verification.md)、[修复进度](audit/2026-10-12-vps-repair-progress.md)。
