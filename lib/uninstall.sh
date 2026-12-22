#!/usr/bin/env bash
# Read-only residual audit, purge workflow and uninstall menu; only sourced by the main script.

# The observation ledger is deliberately retained. Require explicit service
# shutdown before removing the core that consumes its published events.
v2bx_purge_preflight() {
    local service info line loaded active enabled
    for service in crowdsec-v2bx-alerts crowdsec-v2bx-observer; do
        loaded='' active='' enabled=''
        info=$(systemctl show --property=LoadState --property=ActiveState --property=UnitFileState "$service.service") || {
            log_err "无法读取 ${service} 状态，未卸载核心。"; return 1;
        }
        while IFS= read -r line; do
            case "$line" in
                LoadState=*) loaded=${line#LoadState=} ;;
                ActiveState=*) active=${line#ActiveState=} ;;
                UnitFileState=*) enabled=${line#UnitFileState=} ;;
            esac
        done <<< "$info"
        if [[ "$loaded" == not-found && "$active" == inactive && -z "$enabled" &&
            ! -e "${SYSTEMD_UNIT_DIR}/${service}.service" && ! -L "${SYSTEMD_UNIT_DIR}/${service}.service" ]]; then continue; fi
        if [[ "$loaded" == loaded && ( "$active" == inactive || "$active" == failed ) && "$enabled" == disabled ]]; then continue; fi
        log_err "${service} 尚未停用或状态无法确认；请先 --disable-v2bx-alerts，再 --disable-v2bx-observer，随后重试卸载。"
        return 1
    done
}

audit_crowdsec_residuals() {
    local found=false path service
    log_info '残留检查（只读，不自动清理）：'
    for path in "$CS_DIR" "$CS_DATA_DIR" "$WEBUI_DIR" "$CRON_FILE" "$MAINTENANCE_RUNTIME" \
        "$V2BX_OBSERVER_LIB_DIR" "$V2BX_OBSERVER_STATE_DIR" \
        "$V2BX_ALERTS_LIB_DIR" "$V2BX_ALERTS_STATE_DIR" \
        "${SYSTEMD_UNIT_DIR}/crowdsec-v2bx-observer.service" "${SYSTEMD_UNIT_DIR}/crowdsec-v2bx-alerts.service"; do
        if [[ -e "$path" ]]; then printf '存在: %s\n' "$path"; found=true; fi
    done
    for service in crowdsec crowdsec-firewall-bouncer crowdsec-v2bx-alerts crowdsec-v2bx-observer; do
        if systemctl is-active --quiet "$service" 2>/dev/null; then printf '服务活跃: %s\n' "$service"; found=true; fi
    done
    if command -v pgrep >/dev/null 2>&1; then
        pgrep -a -x crowdsec && found=true
        pgrep -a -x crowdsec-firewall-bouncer && found=true
    fi
    if command -v cscli >/dev/null 2>&1; then log_info 'cscli 仍在 PATH 中。'; found=true; fi
    if command -v docker >/dev/null 2>&1; then docker ps -a --filter 'name=^/crowdsec-web-ui$' --format '{{.Names}} {{.Status}}'; fi
    local firewall_result
    firewall_status; firewall_result=$?
    [[ "$firewall_result" == 0 ]] && found=true
    [[ "$firewall_result" == 2 ]] && return 2
    if [[ "$found" == true ]]; then log_warn '检测到安装组件或残留；需要卸载时请选择明确的卸载入口。'; return 1; fi
    log_info '上述检查未发现残留；自定义服务、规则和软件源需按实际部署另行核验。'
}

deep_purge_residuals() {
    confirm '永久删除 CrowdSec 核心、数据、Bouncer 与本工具 WebUI？' || return 0
    require_commands systemctl python3 || return 1
    case "$OS_ID" in
        debian|ubuntu) require_commands dpkg-query apt-get || return 1 ;;
        centos|rhel|almalinux|rocky|fedora)
            require_commands rpm || return 1
            command -v dnf >/dev/null 2>&1 || require_commands yum || return 1 ;;
        *) log_err '未知系统，未停止服务或修改安装。'; return 1 ;;
    esac
    require_yaml || return 1
    local firewall_result FIREWALL_SPEC_CACHE
    # shellcheck disable=SC2034 # firewall_status reads this dynamically scoped cache
    FIREWALL_SPEC_CACHE=$(python3 "${SCRIPT_DIR}/lib/crowdsec_safety.py" firewall-spec "${CS_DIR}/bouncers/crowdsec-firewall-bouncer.yaml") || return 1
    firewall_status >/dev/null 2>&1; firewall_result=$?
    if [[ "$firewall_result" == 2 ]]; then log_err '无法确定防火墙状态，停止卸载。'; return 1; fi
    local real_ip_installs
    real_ip_installs=$(real_ip_tool list "$REALIP_STATE") || return 1
    if [[ -n "$real_ip_installs" ]]; then
        log_err '仍有本工具的真实 IP 配置；请先 --restore-real-ip（Docker）或 --restore-host-real-ip（宿主机）撤销网站配置，再卸载核心。'
        return 1
    fi
    local native_installs
    native_installs=$(web_tool list "$WEB_INSTALLS") || return 1
    if [[ -n "$native_installs" ]]; then
        log_err '仍有本工具的原生 Web Bouncer 安装/待清理记录；请先 --remove-web-bouncer 恢复网站配置，再卸载核心。'
        return 1
    fi
    if [[ -f "$APPSEC_DOCKER_LINKS" ]]; then
        log_err '仍有本工具记录的容器 Web Bouncer 接入。请先停用 AppSec 接入并移除容器内 Web Bouncer，再卸载核心。'
        return 1
    fi
    local web_config
    for web_config in "${CS_DIR}/bouncers/crowdsec-nginx-bouncer.conf" "${CS_DIR}/bouncers/crowdsec-openresty-bouncer.conf"; do
        if [[ -f "$web_config" ]]; then
            log_err "仍有 Web Bouncer 集成 ${web_config}。请先按上游文档移除 Nginx/OpenResty 集成并验证网站，再卸载核心。"
            return 1
        fi
    done
    v2bx_purge_preflight || return 1
    local packages=() package package_status query_status
    case "$OS_ID" in
        debian|ubuntu)
            for package in crowdsec crowdsec-firewall-bouncer crowdsec-firewall-bouncer-nftables crowdsec-firewall-bouncer-iptables; do
                package_status=$(dpkg-query -W -f='${Status}' "$package" 2>/dev/null); query_status=$?
                [[ "$query_status" -le 1 ]] || { log_err '软件包查询失败，未停止服务。'; return 1; }
                [[ "$package_status" == 'install ok installed' ]] && packages+=("$package")
            done ;;
        *)
            for package in crowdsec crowdsec-firewall-bouncer crowdsec-firewall-bouncer-nftables crowdsec-firewall-bouncer-iptables; do
                rpm -q "$package" >/dev/null 2>&1; query_status=$?
                [[ "$query_status" -le 1 ]] || { log_err '软件包查询失败，未停止服务。'; return 1; }
                [[ "$query_status" == 0 ]] && packages+=("$package")
            done ;;
    esac
    for package in "${packages[@]}"; do
        if [[ "$package" == crowdsec-firewall-bouncer* && ! -s "${CS_DIR}/bouncers/crowdsec-firewall-bouncer.yaml" && ! -s "${CS_DIR}/bouncers/crowdsec-firewall-bouncer.yaml.local" ]]; then
            log_err 'Bouncer 软件包存在但配置不可读取，无法核对自定义防火墙资源；未停止服务。'
            return 1
        fi
    done
    purge_smart_notifications || return 1
    purge_custom_bot || return 1
    local service
    for service in crowdsec-firewall-bouncer crowdsec; do
        if systemctl is-active --quiet "$service" 2>/dev/null; then systemctl stop "$service" || return 1; fi
        systemctl disable "$service" 2>/dev/null || true
    done
    # Never use pkill -f: it can match this script and unrelated maintenance processes.
    if webui_owned && command -v docker >/dev/null 2>&1 && docker container inspect crowdsec-web-ui >/dev/null 2>&1; then
        docker rm -f crowdsec-web-ui || return 1
    fi
    # Read custom table names while package-owned configuration still exists.
    firewall_status >/dev/null 2>&1; firewall_result=$?
    if [[ "$firewall_result" != 1 ]]; then
        log_err '服务停止后仍有防火墙资源。请根据 Bouncer 配置人工释放；未删除软件包、配置或数据。'
        return 1
    fi
    if ((${#packages[@]})); then
        case "$OS_ID" in
            debian|ubuntu) apt-get purge -y "${packages[@]}" || return 1 ;;
            *) if command -v dnf >/dev/null 2>&1; then dnf remove -y "${packages[@]}" || return 1; else yum remove -y "${packages[@]}" || return 1; fi ;;
        esac
    fi
    # The official service removes managed chains on shutdown; verify before deleting data.
    firewall_status >/dev/null 2>&1; firewall_result=$?
    if [[ "$firewall_result" != 1 ]]; then
        log_err '默认防火墙资源仍存在。请根据原 Bouncer 配置人工释放，配置和数据已保留。'
        return 1
    fi
    rm -rf -- "${CS_DIR:?}" "${CS_DATA_DIR:?}" || return 1
    if webui_owned; then rm -rf -- "${WEBUI_DIR:?}" || return 1; fi
    rm -f -- "$CRON_FILE" || return 1
    if [[ -f "${MAINTENANCE_RUNTIME}/.crowdsec-1key-managed" ]]; then rm -rf -- "${MAINTENANCE_RUNTIME:?}" || return 1; fi
    if [[ -f "$HUB_RUNNER_DIR/.crowdsec-1key-owned" ]]; then rm -rf -- "${HUB_RUNNER_DIR:?}" || return 1; fi
    systemctl daemon-reload || return 1
    log_succ '已卸载检测到的软件包并清理数据。备份、系统日志和软件源保留供恢复/排查。'
    log_info '若已注册 Console，请在控制台移除离线实例。'
}

uninstall_crowdsec_all() { deep_purge_residuals; }

manage_uninstall_center() {
    local choice
    while true; do
        printf '\n卸载与清理\n1. 卸载 CrowdSec 并清理本工具数据（需要确认）\n2. 检查是否有残留\n保留备份、系统日志和软件源；网站接入须先撤销，恢复步骤见 README。\n0. 返回\n'
        prompt choice '请选择 [0-2]: ' || return 0
        case "$choice" in
            1) uninstall_crowdsec_all ;;
            2) audit_crowdsec_residuals ;;
            0) return 0 ;;
            *) log_warn '无效选项。'; continue ;;
        esac
        pause
    done
}
