#!/usr/bin/env bash
# CrowdBastion：基于 CrowdSec 的服务器防护与运维管理工具。
# 配置修改使用同目录 lib/crowdsec_config.py；完整说明见 readme.md。
set -o pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
MANAGER_FILE="${BASH_SOURCE[0]}"
CONFIG_HELPER="${SCRIPT_DIR}/lib/crowdsec_config.py"
CS_DIR="/etc/crowdsec"
CS_DATA_DIR="/var/lib/crowdsec"
SYSTEMD_UNIT_DIR="/etc/systemd/system"
SSH_AUTH_LOG="/var/log/auth.log"
SSH_SECURE_LOG="/var/log/secure"
NODE_ROLES_FILE="/var/lib/crowdbastion/node-roles.json"
USER_FLOW_FILE="/var/lib/crowdbastion/user-flow.json"
RELAY_ACCEPTANCE_FILE="/var/lib/crowdbastion/relay-acceptance.json"
V2BX_OBSERVER_INSTALLED_CONFIG="/usr/local/lib/crowdsec-v2bx-observer/config.json"
V2BX_OBSERVER_LIB_DIR="/usr/local/lib/crowdsec-v2bx-observer"
V2BX_OBSERVER_STATE_DIR="/var/lib/crowdsec-v2bx-observer"
V2BX_ALERTS_LIB_DIR="/usr/local/lib/crowdsec-v2bx-alerts"
V2BX_ALERTS_STATE_DIR="/var/lib/crowdsec-v2bx-alerts"
NODE_ROLES=''
WEBUI_DIR="/opt/crowdsec-web-ui"
CRON_FILE="/etc/cron.d/crowdsec-autoupdate"
# 保留旧版运行标识，以复用已有配置、服务、锁、备份及托管资源。
HUB_RUNNER_DIR="/opt/crowdsec-1key-maintenance"
HUB_LOCK_FILE="/run/lock/crowdsec-1key-hub.lock"
HUB_LOG_FILE="/var/log/crowdsec-1key-hub.log"
# shellcheck source=lib/hub_maintenance.sh
source "${SCRIPT_DIR}/lib/hub_maintenance.sh"
# lib 函数在调用时才解析 UPDATE_LOG/UPDATE_LOGROTATE_FILE 等常量；常量定义见下方。
TG_NOTIF_FILE="${CS_DIR}/notifications/crowdsec-1key-telegram.yaml"
CUSTOM_BOT_SCRIPT="/usr/local/lib/crowdsec-1key-bot/crowdsec_bot.py"
CUSTOM_BOT_CONFIG="${CS_DIR}/crowdsec-1key-bot.json"
CUSTOM_BOT_UNIT="/etc/systemd/system/crowdsec-1key-bot.service"
CUSTOM_BOT_STATE="/var/lib/crowdsec-1key-bot"
CUSTOM_BOT_LEGACY="/usr/local/bin/crowdsec_bot.py"
CUSTOM_BOT_CRON_DIR="/etc/cron.d"
# shellcheck source=lib/custom_bot.sh
source "${SCRIPT_DIR}/lib/custom_bot.sh"
NOTIFY_CODE="/usr/local/lib/crowdbastion-notify"
NOTIFY_CONFIG="${CS_DIR}/crowdbastion-notify.json"
NOTIFY_UNIT="/etc/systemd/system/crowdbastion-notify.service"
NOTIFY_STATE="/var/lib/crowdbastion-notify"
# shellcheck source=lib/notify.sh
source "${SCRIPT_DIR}/lib/notify.sh"
PROFILES_FILE="${CS_DIR}/profiles.yaml"
# shellcheck source=lib/telegram.sh
source "${SCRIPT_DIR}/lib/telegram.sh"
APPSEC_FILE="${CS_DIR}/acquis.d/crowdsec-1key-appsec.yaml"
APPSEC_LINKS="${CS_DIR}/crowdsec-1key-appsec-links.yaml"
APPSEC_DOCKER_LINKS="${CS_DIR}/crowdsec-1key-appsec-docker-links.yaml"
WEB_INSTALLS="${CS_DIR}/crowdsec-1key-web-installs.json"
REALIP_STATE="${CS_DIR}/crowdsec-1key-real-ip.json"
IP_VERIFICATIONS="${CS_DIR}/crowdsec-1key-ip-verifications.json"
DOCKER_ENDPOINTS="${CS_DIR}/crowdsec-1key-docker-endpoints.json"
MAINTENANCE_LOCK='/run/lock/crowdsec-1key.lock'
MAINTENANCE_RUNTIME='/usr/local/lib/crowdsec-1key'
UPDATE_BACKUPS='/var/backups/crowdsec-1key'
UPDATE_LOG='/var/log/crowdsec-1key-update.log'
UPDATE_LOGROTATE_FILE='/etc/logrotate.d/crowdsec-1key'
CORE_RULES_CHANGED=false
source "${SCRIPT_DIR}/lib/maintenance.sh"
# shellcheck source=lib/webui.sh
source "${SCRIPT_DIR}/lib/webui.sh"
source "${SCRIPT_DIR}/lib/port_policy.sh"
source "${SCRIPT_DIR}/lib/network.sh"
# shellcheck source=lib/native_web_bouncer.sh
source "${SCRIPT_DIR}/lib/nginx_reload.sh"
source "${SCRIPT_DIR}/lib/native_web_bouncer.sh"
# shellcheck source=lib/host_web_bouncer.sh
source "${SCRIPT_DIR}/lib/host_web_bouncer.sh"
# shellcheck source=lib/real_ip.sh
source "${SCRIPT_DIR}/lib/real_ip.sh"
source "${SCRIPT_DIR}/lib/private_transport.sh"
# shellcheck source=lib/appsec_audit.sh
source "${SCRIPT_DIR}/lib/appsec_audit.sh"
# shellcheck source=lib/relay.sh
source "${SCRIPT_DIR}/lib/relay.sh"
# shellcheck source=lib/v2bx.sh
source "${SCRIPT_DIR}/lib/v2bx.sh"
# shellcheck source=lib/install_core.sh
source "${SCRIPT_DIR}/lib/install_core.sh"
# shellcheck source=lib/uninstall.sh
source "${SCRIPT_DIR}/lib/uninstall.sh"
# shellcheck source=lib/protocol_guidance.sh
source "${SCRIPT_DIR}/lib/protocol_guidance.sh"
# shellcheck source=lib/remote_bouncer.sh
source "${SCRIPT_DIR}/lib/remote_bouncer.sh"
# shellcheck source=lib/health_summary.sh
source "${SCRIPT_DIR}/lib/health_summary.sh"
# shellcheck source=lib/node_guidance.sh
source "${SCRIPT_DIR}/lib/node_guidance.sh"
# shellcheck source=lib/user_experience.sh
source "${SCRIPT_DIR}/lib/user_experience.sh"
# shellcheck source=lib/user_flow.sh
source "${SCRIPT_DIR}/lib/user_flow.sh"
FIREWALL_MIGRATION_STATE='/var/lib/crowdbastion/firewall-migration'
FIREWALL_DROPIN='/etc/systemd/system/crowdsec-firewall-bouncer.service.d/20-crowdbastion-docker-order.conf'
# shellcheck source=lib/firewall.sh
source "${SCRIPT_DIR}/lib/firewall.sh"
REMOTE_BINARY="/usr/local/bin/crowdsec-firewall-bouncer"
REMOTE_UNIT="/etc/systemd/system/crowdsec-firewall-bouncer.service"
LOG_REPAIR_FILE="${CS_DIR}/acquis.d/crowdsec-1key-log-repair.yaml"
LOG_REPAIR_STAGE=''
LOG_REPAIR_COUNT=0
LOG_PRESET_FILE=''
WEBUI_IMAGE="ghcr.io/theduffman85/crowdsec-web-ui:latest"
BACKUP_PATHS=()
BACKUP_COPIES=()

log_info() { printf '[INFO] %s\n' "$*"; }
log_succ() { printf '[SUCCESS] %s\n' "$*"; }
log_warn() { printf '[WARN] %s\n' "$*" >&2; }
log_err() { printf '[ERROR] %s\n' "$*" >&2; }

pause() {
    if [[ -t 0 ]]; then
        read -r -p '按回车键继续...' _ || true
    fi
    return 0
}

prompt() {
    local _prompt_name="$1" _prompt_message="$2"
    read -r -p "$_prompt_message" "${_prompt_name?}"
}

confirm() {
    local answer
    prompt answer "$1 [y/N]: " && [[ "$answer" =~ ^[yY]$ ]]
}

require_commands() {
    local cmd
    for cmd in "$@"; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            log_err "缺少命令 ${cmd}，请先安装所需组件。"
            return 1
        fi
    done
}

check_root() {
    if [[ $EUID -ne 0 ]]; then
        log_err '该操作需要 root 权限，请使用 sudo bash crowdbastion.sh。'
        return 1
    fi
}

detect_os() {
    OS_ID=linux
    if [[ -f /etc/os-release ]]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        OS_ID="${ID:-linux}"
    fi
}

require_yaml() {
    require_commands python3 || return 1
    if [[ ! -f "$CONFIG_HELPER" ]]; then
        log_err '缺少 lib/crowdsec_config.py，请下载完整仓库后运行。'
        return 1
    fi
    if ! python3 -c 'import yaml' 2>/dev/null; then
        log_err '需要 PyYAML：Debian/Ubuntu 安装 python3-yaml；RHEL 系列安装 python3-pyyaml。'
        case "${OS_ID:-linux}" in
            debian|ubuntu)
                log_info '安装命令：sudo apt-get update && sudo apt-get install -y python3-yaml' ;;
            centos|rhel|almalinux|rocky|fedora)
                if command -v dnf >/dev/null 2>&1; then
                    log_info '安装命令：sudo dnf install -y python3-pyyaml'
                else
                    log_info '安装命令：sudo yum install -y python3-pyyaml'
                fi ;;
        esac
        log_info "当前 Python：$(command -v python3)；安装后请验证：sudo python3 -c 'import yaml; print(yaml.__version__)'"
        return 1
    fi
}

yaml_tool() {
    require_yaml || return 1
    python3 "$CONFIG_HELPER" "$@"
}

require_core() {
    require_commands crowdsec cscli systemctl || return 1
    if [[ ! -f "${CS_DIR}/config.yaml" ]]; then
        if node_has_role relay || { node_has_role node && ! node_has_role web; }; then
            log_err '请先通过首页 [3] 设置目标后，按 [1] 推荐任务或 --install-relay 安装本机系统/SSH 基础防护。'
        else
            log_err '请先通过首页 [3] 设置目标后，按 [1] 推荐任务或 --install-core 安装 CrowdSec 核心。'
        fi
        return 1
    fi
}

begin_config_change() {
    local backup path i=0
    BACKUP_PATHS=()
    BACKUP_COPIES=()
    mkdir -p /var/backups/crowdsec-1key || return 1
    backup=$(mktemp -d /var/backups/crowdsec-1key/change.XXXXXXXX) || return 1
    chmod 700 "$backup" || return 1
    for path in "$@"; do
        BACKUP_PATHS+=("$path")
        BACKUP_COPIES+=("${backup}/${i}")
        if [[ -e "$path" || -L "$path" ]]; then
            cp -a -- "$path" "${backup}/${i}" || return 1
        else
            touch "${backup}/${i}.absent" || return 1
        fi
        ((i+=1))
    done
    log_info "修改前备份: ${backup}"
    if [[ -n "$HUB_TX_BACKUP" ]]; then HUB_TX_CONFIG=true; fi
    # shellcheck disable=SC2031 # dynamically scoped by the caller, not exported from a subshell
    if [[ "$CORE_CONFIG_TRACKING" == true ]]; then CORE_CONFIG_PENDING=true; fi
}

restore_config_change() {
    local i
    for i in "${!BACKUP_PATHS[@]}"; do
        if [[ -f "${BACKUP_COPIES[$i]}.absent" ]]; then
            rm -f -- "${BACKUP_PATHS[$i]}" || return 1
        elif [[ -L "${BACKUP_COPIES[$i]}" || -L "${BACKUP_PATHS[$i]}" ]]; then
            cp -a -T --remove-destination -- "${BACKUP_COPIES[$i]}" "${BACKUP_PATHS[$i]}" || return 1
        else
            cp -a -- "${BACKUP_COPIES[$i]}" "${BACKUP_PATHS[$i]}" || return 1
        fi
    done
    CORE_CONFIG_PENDING=false
    log_warn '已恢复本次修改前的配置。'
}

restore_core_change() {
    local restored=true
    restore_config_change || restored=false
    hub_abort no-load || restored=false
    if [[ "$restored" != true ]]; then log_err '配置或 Hub 恢复不完整，未自动重新加载核心。'; return 1; fi
    if ! crowdsec -t || ! systemctl restart crowdsec || ! systemctl is-active --quiet crowdsec; then
        log_err '原配置加载失败，请手工核验核心服务。'
        return 1
    fi
}

apply_core_config() {
    local operation="${1:-restart}"
    if ! crowdsec -t; then
        log_err 'CrowdSec 配置校验失败，未重启服务。'
        restore_config_change
        hub_abort no-load
        return 1
    fi
    if ! config_change_needed && systemctl is-active --quiet crowdsec; then
        hub_finalize || { hub_abort no-load; return 1; }
        CORE_CONFIG_PENDING=false
        log_info '配置未变化，跳过核心重启。'
        return 0
    fi
    CORE_CONFIG_LOADING="$operation"
    if ! systemctl "$operation" crowdsec || ! systemctl is-active --quiet crowdsec; then
        log_err 'CrowdSec 服务未正常启动，正在回滚配置。'
        restore_core_change || true
        return 1
    fi
    if ! hub_finalize; then
        restore_core_change || true
        return 1
    fi
    CORE_RULES_CHANGED=false
    CORE_CONFIG_LOADING=''
    CORE_CONFIG_PENDING=false
    health_note_change
}

install_packages() {
    local requested missing=()
    for requested in "$@"; do
        case "${OS_ID}" in
            debian|ubuntu)
                [[ "$(dpkg-query -W -f='${Status}' "$requested" 2>/dev/null)" == 'install ok installed' ]] || missing+=("$requested") ;;
            centos|rhel|almalinux|rocky|fedora)
                rpm -q "$requested" >/dev/null 2>&1 || missing+=("$requested") ;;
            *) log_err "未支持的系统: ${OS_ID}"; return 1 ;;
        esac
    done
    if ((${#missing[@]} == 0)); then log_info '所需软件包已安装，跳过安装/升级。'; return 0; fi
    case "${OS_ID}" in
        # apt may allocate a PTY for postinst even without an interactive
        # caller. Bouncer 0.0.36 aborts color setup on monochrome terminals.
        debian|ubuntu) NO_COLOR=1 apt-get install -y --no-upgrade "${missing[@]}" ;;
        centos|rhel|almalinux|rocky|fedora)
            if command -v dnf >/dev/null 2>&1; then dnf install -y "${missing[@]}"; else yum install -y "${missing[@]}"; fi ;;
        *) log_err "未支持的系统: ${OS_ID}"; return 1 ;;
    esac
}

install_bouncer_package() {
    local config="${CS_DIR}/bouncers/crowdsec-firewall-bouncer.yaml" mode=''
    if [[ -f "$config" ]]; then
        mode=$(yaml_tool bouncer-mode "$config") || return 1
        python3 "${SCRIPT_DIR}/lib/crowdsec_firewall.py" guard "$config" || return 1
        case "$mode" in
            nftables) install_packages nftables crowdsec-firewall-bouncer-nftables; return $? ;;
            iptables|ipset) install_packages iptables ipset crowdsec-firewall-bouncer-iptables; return $? ;;
            *) log_err '已有 Bouncer 的 mode 无效，未自动更换防火墙后端。'; return 1 ;;
        esac
    fi
    log_info '新装使用 iptables/ipset，规避已确认的 nftables 续封缺陷；iptables 可使用 nf_tables 兼容层。'
    install_packages iptables ipset crowdsec-firewall-bouncer-iptables
}

check_firewall_backend() {
    require_yaml || return 1
    python3 "${SCRIPT_DIR}/lib/crowdsec_firewall.py" audit "${CS_DIR}/bouncers/crowdsec-firewall-bouncer.yaml"
}

detect_admin_ip() {
    CURRENT_IP=''
    if [[ -n "${SSH_CLIENT:-}" ]]; then
        CURRENT_IP="${SSH_CLIENT%% *}"
    elif [[ -n "${SSH_CONNECTION:-}" ]]; then
        CURRENT_IP="${SSH_CONNECTION%% *}"
    fi
}

configure_log_acquis() {
    local target="${1:-}"
    if [[ -z "$target" ]]; then target=$(yaml_tool log-acquis-file "$CS_DIR") || return 1; fi
    mkdir -p "$(dirname "$target")" || return 1
    cat > "$target" <<'EOF'
filenames:
  # HTTP 日志；stream-access.log 使用不同格式，不能标记为 nginx HTTP。
  - /opt/1panel/apps/openresty/openresty/log/access.log
  - /opt/1panel/apps/openresty/openresty/log/error.log
  - /opt/1panel/www/sites/*/log/access.log
  - /opt/1panel/www/sites/*/log/error.log
  # 部分安装将 /opt/1panel/1panel/www 挂载到容器 /www。
  - /opt/1panel/1panel/www/sites/*/log/access.log
  - /opt/1panel/1panel/www/sites/*/log/error.log
  # 兼容旧版或其他部署布局。
  - /opt/1panel/apps/openresty/openresty/logs/access.log
  - /opt/1panel/apps/openresty/openresty/logs/error.log
  - /opt/1panel/apps/openresty/openresty/data/sites/*/log/access.log
  - /opt/1panel/apps/openresty/openresty/data/sites/*/log/error.log
  - /home/web/log/nginx/*.log
  - /home/web/log/nginx/*/*.log
  - /var/log/nginx/*.log
labels:
  type: nginx
---
filenames:
  # 科技lion NPM 的默认挂载目录已确认；其他目录仅为候选。
  # 只采集官方 HTTP 日志，排除 stream-* 与 fallback_stream_*。
  - /home/docker/npm/data/logs/*host*_access.log
  - /home/docker/npm/data/logs/*host*_error.log
  - /home/docker/npm/data/logs/fallback_http_access.log
  - /home/docker/npm/data/logs/fallback_http_error.log
  - /home/docker/npm/data/logs/letsencrypt-requests_access.log
  - /home/docker/npm/data/logs/letsencrypt-requests_error.log
  - /opt/npm/data/logs/*host*_access.log
  - /opt/npm/data/logs/*host*_error.log
  - /opt/npm/data/logs/fallback_http_access.log
  - /opt/npm/data/logs/fallback_http_error.log
  - /opt/npm/data/logs/letsencrypt-requests_access.log
  - /opt/npm/data/logs/letsencrypt-requests_error.log
  - /opt/nginx-proxy-manager/data/logs/*host*_access.log
  - /opt/nginx-proxy-manager/data/logs/*host*_error.log
  - /opt/nginx-proxy-manager/data/logs/fallback_http_access.log
  - /opt/nginx-proxy-manager/data/logs/fallback_http_error.log
  - /opt/nginx-proxy-manager/data/logs/letsencrypt-requests_access.log
  - /opt/nginx-proxy-manager/data/logs/letsencrypt-requests_error.log
  - /data/logs/*host*_access.log
  - /data/logs/*host*_error.log
  - /data/logs/fallback_http_access.log
  - /data/logs/fallback_http_error.log
  - /data/logs/letsencrypt-requests_access.log
  - /data/logs/letsencrypt-requests_error.log
  - /var/log/nginx-proxy-manager/*host*_access.log
  - /var/log/nginx-proxy-manager/*host*_error.log
  - /var/log/nginx-proxy-manager/fallback_http_access.log
  - /var/log/nginx-proxy-manager/fallback_http_error.log
  - /var/log/nginx-proxy-manager/letsencrypt-requests_access.log
  - /var/log/nginx-proxy-manager/letsencrypt-requests_error.log
labels:
  type: nginx-proxy-manager
---
filenames:
  - /var/log/auth.log
  - /var/log/secure
labels:
  type: syslog
EOF
    log_info "已配置常见日志路径: ${target}；请用 cscli metrics 核实实际采集。"
}

show_help() {
    cat <<'EOF'
CrowdBastion — 基于 CrowdSec 的服务器防护与运维管理工具
用法：sudo bash crowdbastion.sh [操作]
兼容入口：install-crowdsec-1panel.sh；已有服务和配置沿用旧版运行标识。
不带参数进入交互菜单。命令行保留交互确认，失败返回非零状态。
修改操作需要预先安装 Python3，以安全取得管理锁；缺少时停止，不自动绕过锁安装。
首页：1 当前推荐任务；2 日常管理；3 调整防护目标；4 高级工具与检查详情。
高级管理保留安装、规则、专项排查、通知、卸载与用途设置入口。
高级管理 4 → 检查与修复 4：6 环境压力；7 TCP 配置；8 端口策略；9 协议画像。
高级工具 4 → 11：代理协议使用导航；交互选择程序、协议、传输与拓扑，无需设置环境变量。
兼容用途引导 8 或检查与修复 10 也可进入；高级管理内部编号和 CLI 保持兼容。
启动先只读识别已有部署；保存目标不安装组件。按证据推荐一步，执行后复查，退出可续办。

常用入口（查看详情可用终端滚动或分页）：
  sudo bash crowdbastion.sh --status           查看当前防护和下一步
  sudo bash crowdbastion.sh --status-details   查看完整检查证据
  sudo bash crowdbastion.sh --repair-existing  修复已有部署（逐项确认）
  sudo bash crowdbastion.sh --runtime-status   检查源码与维护副本是否一致
  首页 2：封禁、通知、规则与维护副本；高级 4 → 9/10：本次详情与待办。

安装和网站接入：
  --install-core       安装检测服务和防火墙防护
  --install-appsec     配置网站请求检测，接入已有的网站拦截组件
  --install-web-bouncer 为 Docker 或宿主机网站安装拦截组件
  --configure-docker-endpoints  设置容器访问检测服务的私有地址（需事先准备）
  --appsec-status      查看网站请求检测的日志、监听和运行状态
  --verify-appsec      确认后发送测试请求，验证网站请求检测是否生效
  --appsec-policy      设置正文及 AppSec/LAPI 故障策略（核对模块能力）
  --disable-appsec     停用本工具的网站请求检测
  --remove-web-bouncer  移除本工具安装的容器网站拦截组件，保留原有网站防护

中转节点和远端检测中心：
  --install-relay      为纯中转节点安装系统和 SSH 检测、防火墙防护
  --relay-status       检查中转节点的防火墙封禁规则，显示简短结论
  --relay-status-details 显示中转检查的技术详情
  --relay-path         检查连接来源、转发路径和防护位置
  --verify-relay       引导验收中转入口拦截（外部结果人工确认，本机只读）
  --verify-relay-lifecycle  引导验收续封、精确删除和自然到期（本机只读）
  --install-relay-bouncer   安装防火墙防护并连接远端检测中心
  --configure-relay-bouncer 修改远端检测中心地址和连接密钥
  --relay-bouncer-status    查看远端检测中心连接和防护状态
  --remove-relay-bouncer    移除远端连接配置并停用防护（保留软件包）

代理协议指导（只读；不等同程序安装或专项日志检测）：
  --protocol-status   只读协议/传输声明画像（NODE_PROGRAM/NODE_PROTOCOL/NODE_TRANSPORT）
  菜单交互选择 AnyTLS、VMess、VLESS、Shadowsocks/2022、Trojan、Hysteria 1/2、TUIC。
  V2Node 是候选程序，实际仓库/版本仍需核验；TLS 安全层不能单独确定 TCP 传输。

V2bX 落地节点专项：检查、记录日志和异常告警：
  --diagnose-v2bx      检查 V2bX 配置、日志、连接来源，显示简短结论
  --diagnose-v2bx-details 显示落地检查的技术详情
  --v2bx-log-check     检查本机运行日志，隐去敏感信息并报告核验状态
  --v2bx-observe       保存脱敏日志样本（单次采集，不安装常驻服务）
  --install-v2bx-observer 开启持续日志记录（需私有 JSON 配置文件）
  --v2bx-observer-status 查看持续日志记录的服务和采集状态
  --disable-v2bx-observer 停止持续日志记录，保留配置和已有数据
  --enable-v2bx-alerts   开启异常告警（需持续日志记录正常，不自动封禁）
  --v2bx-alerts-status   查看异常告警接入、决策隔离和发布状态
  --disable-v2bx-alerts  停用异常告警，保留已有记录

访客真实 IP 和管理员放行：
  --diagnose-real-ip   上游不确定时只读检查配置、挂载日志及外部请求核对指引
  --repair-real-ip     按可信 CDN/代理和 Header 修复 Docker Nginx/OpenResty/NPM 真实 IP
  --verify-real-ip     关联正常页面请求、访问日志和 Web Bouncer 实际使用的 IP
  --restore-real-ip    撤销本工具的真实 IP 配置并恢复原内容
  --diagnose-host-real-ip  只读诊断宿主机代理信任与日志
  --repair-host-real-ip    修复宿主机 Nginx/OpenResty 真实 IP（需已加载标准 HTTP conf.d）
  --verify-host-real-ip    核验宿主机正常请求的日志与官方 Web Bouncer IP
  --restore-host-real-ip   撤销本工具的宿主机真实 IP 配置
  --admin-allowlist    管理管理员 IP 放行名单（同时跳过网站请求检测）
  --self-report-status 排查服务器自身 IP 被封禁的问题

检测规则、运行检查和修复：
  --install-waf        安装 Web 日志检测规则（不等同于 AppSec）
  --update-hub         更新检测规则（更新失败时恢复备份）
  --enable-cron        每天 03:30 自动更新检测规则
  --runtime-status     比较当前源码与定时任务维护副本
  --environment-status 只读短时采样宿主机 I/O 与内存压力，输出 JSON
  --network-status     只读检查 sysctl 归属、加载顺序、运行值与维护副本
  --network-plan       只读规划私有 JSON 中选定的 TCP 内核默认值
  --network-apply      确认后暂存选定 TCP 配置，15 分钟未提交自动回退
  --network-verify     核验配置和本机服务/API；实际中转吞吐另行验收
  --network-commit     重新核验并提交网络配置
  --network-rollback   回退未提交网络配置，保留外部漂移
  --port-policy-plan   只读规划私有 JSON 中明确选定的端口策略
  --port-policy-status 查看端口策略范围、规则与事务状态
  --port-policy-apply  确认后暂存端口策略，15 分钟未提交自动回退
  --port-policy-verify 独立核验已暂存规则（外部流量仍需验收）
  --port-policy-commit 重新核验并提交端口策略
  --port-policy-rollback 回退未提交策略，保留发生漂移的外部修改
  --sync-runtime       同步维护副本，保留 cron 原执行时间
  --relay-acceptance   查看上次中转验收的范围、时间与配置变化提示
  --prepare-v2bx-observer 交互生成并校验私有持续记录配置
  --reset-baseline     补齐基础检测规则，保留自定义规则和网站请求检测
  --reset-56           兼容旧名称，功能同 --reset-baseline，不保证场景数量
  --uninstall-waf      确认后移除已知的网站和防火墙日志规则
  --status             按已保存用途只读检查，显示简短结论与一个下一步
  --status-details     显示整体检查结论与完整技术详情
  --status-json        同源只读检查，输出版本化 JSON（不含原始诊断）
  --check-logs         只读检查新增日志、漏采和重复采集
  --repair-logs        按实际网站配置补齐漏采的访问日志
  --firewall-check     只读检查开机规则覆盖、Docker 顺序和双栈链
  --repair-existing    检查并修复已有防火墙部署（逐项确认、备份和复查）
  --firewall-maintenance 防火墙启动修复与分阶段迁移（带自动回退）
  --repair-bouncer     修复防火墙与检测服务的连接地址
  --optimize           检查基础配置，选择需要修复的项目并确认后应用
  --enable-wal         改善数据库写入（需确认数据库使用本地磁盘）

管理面板和通知：
  --install-webui      安装或更新网页管理面板
  --reset-webui-credentials 检查或更换管理面板登录凭据
  --clean-redundant    查看节点，选择不再使用的节点并注销（不自动批量删除）
  --telegram           Telegram 管理菜单
  --telegram-test      发送官方插件测试消息并核对 Telegram API 回执
  --telegram-smart     启用/更新分级降噪通知（需先配置 TG）
  --telegram-smart-status  查看分级通知队列与健康检查状态
  --telegram-smart-disable 恢复启用分级前的通知模式
  --custom-bot         可选交互机器人管理（官方通知保持独立）

卸载、清理和帮助：
  --check-clean        只读残留检查
  --deep-clean/--purge 确认后卸载并清理数据
  --uninstall          确认后卸载并清理数据
  --help/-h            帮助（不需要 root）
EOF
}

main_operation() {
    if [[ $# -gt 1 ]]; then log_err '每次只能指定一个操作。'; return 1; fi
    case "${1:-}" in --help|-h) show_help; return 0 ;; esac
    check_root || return 1
    detect_os
    case "${1:-}" in
        '') show_main_menu ;;
        --install-core) install_crowdsec_core ;;
        --install-relay) install_crowdsec_core relay ;;
        --install-relay-bouncer) remote_bouncer_change install ;;
        --configure-relay-bouncer) remote_bouncer_change configure ;;
        --relay-bouncer-status) remote_bouncer_status ;;
        --remove-relay-bouncer) remote_bouncer_change remove ;;
        --relay-status) check_relay_status ;;
        --relay-status-details) check_relay_status details ;;
        --relay-path) check_relay_path ;;
        --verify-relay) verify_relay ;;
        --verify-relay-lifecycle) verify_relay '' lifecycle ;;
        --protocol-status) protocol_status ;;
        --diagnose-v2bx) diagnose_v2bx ;;
        --diagnose-v2bx-details) diagnose_v2bx details ;;
        --v2bx-log-check) check_v2bx_logs ;;
        --v2bx-observe) observe_v2bx_logs ;;
        --install-v2bx-observer) v2bx_observer_service install ;;
        --v2bx-observer-status) v2bx_observer_service status ;;
        --disable-v2bx-observer) v2bx_observer_service disable ;;
        --enable-v2bx-alerts) v2bx_alert_service enable ;;
        --v2bx-alerts-status) v2bx_alert_service status ;;
        --disable-v2bx-alerts) v2bx_alert_service disable ;;
        --install-webui) deploy_web_ui ;;
        --reset-webui-credentials) reset_webui_credentials ;;
        --install-waf) install_web_rules ;;
        --install-appsec) setup_appsec '' ;;
        --install-web-bouncer) install_web_bouncer ;;
        --remove-web-bouncer) remove_docker_web_bouncer ;;
        --appsec-status) check_appsec_status ;;
        --verify-appsec) verify_appsec ;;
        --verify-real-ip) verify_real_ip_request ;;
        --appsec-policy) configure_appsec_policy ;;
        --disable-appsec) disable_appsec ;;
        --clean-redundant) check_and_clean_redundant_instances ;;
        --firewall-check) check_firewall_runtime ;;
        --repair-existing) repair_existing_deployment ;;
        --firewall-maintenance) manage_firewall_maintenance ;;
        --repair-bouncer) repair_firewall_bouncer ;;
        --admin-allowlist) manage_admin_allowlist ;;
        --self-report-status) diagnose_self_report ;;
        --repair-logs) repair_log_acquis ;;
        --repair-real-ip) repair_cloudflare_real_ip ;;
        --diagnose-real-ip) repair_cloudflare_real_ip diagnose ;;
        --restore-real-ip) repair_cloudflare_real_ip remove ;;
        --repair-host-real-ip) repair_cloudflare_real_ip apply host ;;
        --diagnose-host-real-ip) repair_cloudflare_real_ip diagnose host ;;
        --verify-host-real-ip) verify_real_ip_request host ;;
        --restore-host-real-ip) repair_cloudflare_real_ip remove host ;;
        --configure-docker-endpoints) configure_docker_endpoints ;;
        --reset-baseline|--reset-56) reset_waf_to_core_baseline ;;
        --uninstall-waf) uninstall_all_waf_extensions ;;
        --check-clean) audit_crowdsec_residuals ;;
        --deep-clean|--purge|--uninstall) deep_purge_residuals ;;
        --enable-cron) enable_auto_update ;;
        --runtime-status) show_maintenance_runtime_status ;;
        --environment-status) environment_tool ;;
        --network-status) network_action status ;;
        --network-plan) network_action plan ;;
        --network-apply) network_action apply ;;
        --network-verify) network_action verify ;;
        --network-commit) network_action commit ;;
        --network-rollback) network_action rollback ;;
        --port-policy-plan) port_policy_action plan ;;
        --port-policy-status) port_policy_action status ;;
        --port-policy-apply) port_policy_action apply ;;
        --port-policy-verify) port_policy_action verify ;;
        --port-policy-commit) port_policy_action commit ;;
        --port-policy-rollback) port_policy_action rollback ;;
        --sync-runtime) sync_maintenance_runtime ;;
        --relay-acceptance) show_relay_acceptance ;;
        --prepare-v2bx-observer) generate_v2bx_observer_config ;;
        --update-hub) update_hub_logged ;;
        --check-logs) check_log_inventory ;;
        --telegram) manage_telegram ;;
        --telegram-test) test_telegram_notification ;;
        --telegram-smart) enable_smart_notifications ;;
        --telegram-smart-status) notify_tool status "$CS_DIR" ;;
        --telegram-smart-disable) disable_smart_notifications ;;
        --custom-bot) manage_custom_bot ;;
        --optimize) smart_audit_and_optimize ;;
        --enable-wal) enable_sqlite_wal ;;
        --status) check_health_status ;;
        --status-json) check_health_status json ;;
        --status-details) check_health_status details ;;
        *) log_err "未知参数: $1"; show_help; return 1 ;;
    esac
}

main() {
    if [[ $# -gt 1 ]]; then log_err '每次只能指定一个操作。'; return 1; fi
    case "${1:-}" in
        ''|--help|-h|--protocol-status|--network-status|--network-plan|--port-policy-plan|--port-policy-status|--runtime-status|--environment-status|--relay-acceptance|--firewall-check|--status|--status-json|--status-details|--relay-status-details|--diagnose-v2bx-details|--relay-status|--relay-bouncer-status|--relay-path|--verify-relay|--verify-relay-lifecycle|--diagnose-v2bx|--v2bx-log-check|--v2bx-observe|--v2bx-observer-status|--v2bx-alerts-status|--appsec-status|--check-logs|--diagnose-real-ip|--diagnose-host-real-ip|--check-clean|--update-hub|--telegram-smart-status) main_operation "$@" ;;
        *) locked_operation main_operation "$@" ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
