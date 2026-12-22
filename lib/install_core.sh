#!/usr/bin/env bash
# Core installation workflow; only sourced by the main script.

install_crowdsec_core() (
    local profile="${1:-web}" acquisition_paths=()
    local prepared_plan="${2:-}" preparation="${3:-}"
    case "$profile" in web|relay) ;; *) log_err '未知安装模式。'; return 1 ;; esac
    remote_bouncer_local_core_guard || return 1
    if [[ -f "${CS_DIR}/bouncers/crowdsec-firewall-bouncer.yaml" ]]; then
        require_yaml || return 1
        python3 "${SCRIPT_DIR}/lib/crowdsec_firewall.py" guard "${CS_DIR}/bouncers/crowdsec-firewall-bouncer.yaml" || return 1
    fi
    # shellcheck disable=SC2034 # dynamically scoped manager transaction callbacks
    CORE_CONFIG_TRACKING=true
    # shellcheck disable=SC2034 # dynamically scoped manager transaction callbacks
    CORE_CONFIG_PENDING=false
    trap hub_workflow_exit EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    case "${OS_ID}" in
        debian|ubuntu|centos|rhel|almalinux|rocky|fedora) ;;
        *) log_err "当前系统不在安装支持范围: ${OS_ID}"; return 1 ;;
    esac
    require_commands systemctl || return 1
    if [[ "$preparation" == apply ]]; then
        [[ "${MAINTENANCE_LOCK_HELD:-}" == true ]] || return 75
        # shellcheck disable=SC2030 # install_crowdsec_core is a subshell function; CURRENT_IP is intentionally scoped to it
        CURRENT_IP=$(flow_tool core-plan-read "$prepared_plan" "$profile") || return 1
    else
        detect_admin_ip
        if [[ -z "$CURRENT_IP" ]]; then
            prompt CURRENT_IP '管理员公网 IP（留空仅放行内网；Ctrl+D 取消）: ' || return 1
        fi
    fi
    # Validate the address with the standard library before any dependency install.
    if [[ -n "$CURRENT_IP" ]] && ! python3 -c 'import ipaddress,sys; ipaddress.ip_address(sys.argv[1])' "$CURRENT_IP" 2>/dev/null; then
        log_err '管理员 IP 无效，尚未安装或修改配置。'
        return 1
    fi
    local fresh=true
    if command -v crowdsec >/dev/null 2>&1 && [[ -f "${CS_DIR}/config.yaml" ]]; then fresh=false; fi
    if [[ "$preparation" != apply ]]; then
    printf '\n本次变更预览\n系统：%s / %s；安装用途：%s\n' "$OS_ID" "$(uname -m)" "$profile"
    if [[ "$fresh" == true ]]; then
        printf '已有部署：未发现完整的本地核心；将配置官方软件源并安装 CrowdSec。\n'
    else
        printf '已有部署：发现本地核心，保留现有软件源及核心版本，补齐缺少的组件。\n'
    fi
    printf '软件包：系统依赖、CrowdSec、Firewall Bouncer；已有后端沿用，新装使用 iptables/ipset。\n'
    printf '配置：补齐 %s 规则与采集、管理员放行、Prometheus 指标；配置修改前备份到 %s。\n' "$profile" "$UPDATE_BACKUPS"
    printf '服务：启用并按配置变化重启 CrowdSec，启动防火墙 Bouncer；管理员放行来源：%s。\n' "${CURRENT_IP:-未指定公网 IP，仅放行内网}"
    printf '防火墙 Bouncer 将写入封禁规则；管理员 AllowList 同时旁路 AppSec，请确认来源准确。\n软件包和软件源不提供整体事务回滚；实际流量阻断需另行验收。\n'
    confirm '按上述范围继续安装或补齐配置？' || { log_info '已取消安装，未安装软件包或修改防护配置。'; return 0; }
    fi
    if [[ "$preparation" == prepare ]]; then
        flow_tool core-plan "$prepared_plan" "$profile" "${CURRENT_IP:-}"
        return $?
    fi
    [[ "$OS_ID" =~ ^(debian|ubuntu)$ && "$fresh" == true ]] && { apt-get update || return 1; }
    case "$OS_ID" in
        debian|ubuntu) install_packages curl ca-certificates python3 python3-yaml || return 1 ;;
        *) install_packages curl ca-certificates python3 python3-pyyaml || return 1 ;;
    esac
    require_yaml || return 1
    if [[ -n "$CURRENT_IP" ]] && ! yaml_tool ip "$CURRENT_IP"; then
        log_err '管理员 IP 无效，尚未安装 CrowdSec。'
        return 1
    fi
    if [[ "$fresh" == true ]]; then
        local installer
        installer=$(mktemp) || return 1
        # 安装脚本内容由上游更新，不固定哈希；仅允许官方 HTTPS 下载并禁止跳转降级。
        if ! curl -fLsS --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 120 https://install.crowdsec.net -o "$installer" || ! bash "$installer"; then
            rm -f "$installer"
            log_err '官方软件源配置失败。'
            return 1
        fi
        rm -f "$installer"
    else
        log_info '已有核心安装，保留软件源及现有版本。'
    fi
    install_packages crowdsec || return 1
    install_bouncer_package || return 1
    require_core || return 1
    if [[ "$profile" == relay ]]; then
        log_info '纯中转节点精简模式：仅补齐系统/SSH 规则与采集；已有 Web/AppSec 配置保留。'
        install_collections crowdsecurity/linux crowdsecurity/sshd crowdsecurity/whitelist-good-actors || return $?
        prepare_relay_logs "$SSH_AUTH_LOG" "$SSH_SECURE_LOG" || return 1
        acquisition_paths=("$LOG_REPAIR_FILE")
    else
        install_collections crowdsecurity/linux crowdsecurity/sshd crowdsecurity/nginx crowdsecurity/nginx-proxy-manager crowdsecurity/http-cve crowdsecurity/base-http-scenarios crowdsecurity/whitelist-good-actors || return $?
        prepare_log_repair || return 1
        acquisition_paths=("$LOG_REPAIR_FILE" "$LOG_PRESET_FILE")
    fi
    begin_config_change "${CS_DIR}/parsers/s02-enrich/99-admin-whitelist.yaml" "${acquisition_paths[@]}" "${CS_DIR}/config.yaml" "${CS_DIR}/config.yaml.local" || { cleanup_log_repair; return 1; }
    if ! yaml_tool whitelist "${CS_DIR}/parsers/s02-enrich/99-admin-whitelist.yaml" "$CURRENT_IP" || ! apply_staged_log_repair || ! enable_prometheus_metrics || ! systemctl enable crowdsec || ! apply_core_config; then
        restore_config_change
        cleanup_log_repair
        return 1
    fi
    cleanup_log_repair
    systemctl enable --now crowdsec-firewall-bouncer || return 1
    if [[ "$(yaml_tool bouncer-mode "${CS_DIR}/bouncers/crowdsec-firewall-bouncer.yaml")" == iptables ]]; then
        repair_firewall_startup || return 1
    fi
    if ! systemctl is-active --quiet crowdsec-firewall-bouncer; then
        log_err 'Firewall Bouncer 未运行，请查看 journalctl -u crowdsec-firewall-bouncer。'
        return 1
    fi
    log_succ 'CrowdSec 和 Firewall Bouncer 服务已启动。'
    log_info '请用首页 [1] 检查日志采集和 Bouncer 注册；Docker 转发流量需要对应防火墙链。'
    if [[ "$profile" == relay ]]; then
        log_info '请用 cscli metrics 核验 SSH 日志读取与解析；自定义 SSH unit/日志路径需人工核对。'
        log_info '使用 --relay-status 检查 INPUT/FORWARD 和 IPv4/IPv6 规则；实际中转业务阻断尚未验证。'
        log_info '此模式不提供 gost/realm 专用行为检测、连接限速或带宽型 DDoS 清洗。'
        relay_after_install local
    fi
)

