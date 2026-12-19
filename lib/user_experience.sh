#!/usr/bin/env bash
# Shared interaction helpers. Status labels never assert traffic protection.
ux_tool() { python3 "${SCRIPT_DIR}/lib/crowdbastion_ux.py" "$@"; }

ux_config_fingerprint() { ux_tool fingerprint "$CS_DIR" 2>/dev/null; }

ux_service_label() {
    local state status=0
    state=$(systemctl is-active "$1" 2>/dev/null) || status=$?
    case "$status:$state" in
        0:active) printf '已配置，服务运行；实际防护待验证' ;;
        3:inactive|3:failed) printf '已配置，服务未运行；实际防护待验证' ;;
        *) printf '已配置，服务状态待检查' ;;
    esac
}

guided_step_state() {
    case "$1" in
        web|relay)
            if [[ -f "${CS_DIR}/config.yaml" ]]; then ux_service_label crowdsec
            else printf '待安装'; fi ;;
        remote)
            if [[ -f "${CS_DIR}/bouncers/crowdsec-firewall-bouncer.yaml.remote.json" ]]; then ux_service_label crowdsec-firewall-bouncer
            else printf '待连接'; fi ;;
        website)
            if [[ -f "$APPSEC_FILE" ]]; then printf '发现引擎配置，网站接入及请求待验证'
            else printf '待配置'; fi ;;
        realip)
            if [[ -f "$REALIP_STATE" ]]; then printf '发现托管配置，真实请求待验证'
            else printf '待核对代理信任和真实请求'; fi ;;
        relaypath) printf '待核对路径；各入口、协议、地址族需单独验收' ;;
        node)
            if [[ -f "$V2BX_OBSERVER_INSTALLED_CONFIG" ]]; then ux_service_label crowdsec-v2bx-observer
            else printf '配置与日志待检查；持续记录可选'; fi ;;
    esac
}

ux_operation_feedback() {
    local before="$1" status="$2" after
    after=$(ux_config_fingerprint) || after=''
    if [[ "$status" != 0 ]]; then
        printf '\n本步骤未完成，请处理上方原因后重试；当前配置和服务以重新检查为准。\n'
    elif [[ -n "$before" && -n "$after" && "$before" != "$after" ]]; then
        printf '\n检测到配置变化；请继续验证配置、服务和实际请求，选择 9 可检查当前防护。\n'
    elif [[ -n "$before" && -n "$after" ]]; then
        printf '\n未检测到配置变化；返回或取消不会标记完成。请按上方检查结果继续，实际防护仍需验证。\n'
    else
        printf '\n操作已返回，未能比较配置变化；请按上方结果继续检查。\n'
    fi
}

show_maintenance_runtime_status() {
    ux_tool runtime "$MANAGER_FILE" "${MAINTENANCE_RUNTIME}/current/manager.sh"
}

sync_maintenance_runtime() {
    local status=0
    show_maintenance_runtime_status || status=$?
    [[ "$status" != 1 ]] || return 1
    [[ -f "$CRON_FILE" && ! -L "$CRON_FILE" ]] || { log_warn '尚未启用定时更新，请先使用 --enable-cron。'; return 1; }
    ux_tool runtime-cron "$CRON_FILE" "${MAINTENANCE_RUNTIME}/current/manager.sh" || {
        log_warn '定时任务未指向托管维护副本或已被注释，未同步；请先核对 cron 配置。'
        return 1
    }
    log_info '将当前脚本及 lib 同步到定时任务使用的副本；cron 文件和原执行时间保留。'
    confirm '现在同步维护副本？' || { log_info '已取消同步。'; return 0; }
    install_maintenance_runtime || return 1
    show_maintenance_runtime_status || return 1
    log_succ '维护副本已同步；定时任务配置未改动。'
}

show_relay_acceptance() {
    ux_tool acceptance "$RELAY_ACCEPTANCE_FILE" "$CS_DIR" || log_warn '历史验收记录无法读取；请重新验收。'
}

show_health_details() {
    if [[ -t 0 && -t 1 && "${TERM:-dumb}" != dumb ]] && command -v less >/dev/null 2>&1; then
        # Do not execute arbitrary PAGER/LESSOPEN commands as root.
        LESSSECURE=1 LESSOPEN='' LESSCLOSE='' less -F -X -- "$1"
    else
        cat -- "$1"
    fi
}

export_health_details() {
    local destination
    prompt destination '脱敏报告绝对路径（目录须已存在；不覆盖文件；留空取消）: ' || return 0
    [[ -n "$destination" ]] || return 0
    [[ "$destination" == /* ]] || { log_warn '请输入绝对路径。'; return 1; }
    ux_tool export "$1" "$destination" || return 1
    log_succ "脱敏报告已保存：${destination}（0600）。分享前请人工核对域名、路径和业务信息。"
}

health_note_change() {
    if [[ -n "${CROWDBASTION_HEALTH_CHANGED:-}" ]]; then
        : > "$CROWDBASTION_HEALTH_CHANGED" || log_warn '无法记录服务变化，请手动重新检查。'
    fi
    return 0
}

health_stage() {
    [[ -n "${CROWDBASTION_PROGRESS_FD:-}" ]] || return 0
    printf '正在检查：%s…\n' "$1" >&"$CROWDBASTION_PROGRESS_FD"
}

generate_v2bx_observer_config() {
    local core filename zone='' networks='' destination
    printf '\n生成持续日志记录配置 — 输入 q 或 Ctrl+D 取消\n不会修改内核日志设置；请先准备独立的本机日志文件。\n'
    prompt core '内核 xray/sing/hysteria2: ' || return 0
    [[ "$core" != q && -n "$core" ]] || return 0
    prompt filename '独立日志文件绝对路径: ' || return 0
    [[ "$filename" != q && -n "$filename" ]] || return 0
    if [[ "$core" == xray ]]; then
        prompt zone '日志实际时区（例如 +08:00，不确定请取消）: ' || return 0
        [[ "$zone" != q && -n "$zone" ]] || return 0
    fi
    prompt networks '实际中转出口 CIDR，逗号分隔（无中转留空）: ' || return 0
    [[ "$networks" != q ]] || return 0
    prompt destination '保存配置的绝对路径（已有目录，不覆盖文件）: ' || return 0
    [[ "$destination" != q && -n "$destination" ]] || return 0
    [[ "$destination" == /* ]] || { log_warn '配置路径必须为绝对路径。'; return 1; }
    local args=("$destination" "$core" "$filename" "$zone" "$networks" "${V2BX_UNIT:-V2bX.service}")
    require_yaml || return 1
    printf '\n校验及预览：\n'
    ux_tool observer-preview "${args[@]}" || return 1
    confirm '仅保存上述配置（0600），服务启动需另选开始记录？' || { log_info '已取消保存配置。'; return 0; }
    # The parent shell remembers the generated path; only the write takes the lock.
    locked_operation ux_tool observer-write "${args[@]}" >/dev/null || return 1
    # Read by the caller's observer menu after returning from this function.
    # shellcheck disable=SC2034
    V2BX_OBSERVER_CONFIG="$destination"
    log_succ "配置已保存并校验：${destination}。持续记录菜单选 1 即可使用。"
}

manage_quick_actions() {
    local choice
    while true; do
        printf '\n当前位置：首页 → 常用操作 — %s\n1. 防火墙检查与修复\n2. 中转入口验证\n3. V2bX 落地管理\n4. 网站与真实 IP 检查\n5. 通知管理\n6. 查看维护副本版本\n7. 同步维护副本（保留执行时间）\n8. 查看上次中转验收\n9. 代理协议使用导航（AnyTLS/QUIC 等）\n0. 返回首页\n' "$(node_role_label)"
        prompt choice '请选择 [0-9]: ' || return 0
        case "$choice" in
            1) locked_operation manage_firewall_maintenance ;;
            2) verify_relay ;;
            3) manage_v2bx_node ;;
            4) locked_operation manage_real_ip ;;
            5) locked_operation manage_telegram ;;
            6) show_maintenance_runtime_status ;;
            7) locked_operation sync_maintenance_runtime ;;
            8) show_relay_acceptance ;;
            9) manage_proxy_guidance ;;
            0) return 0 ;;
            *) log_warn '无效选项。' ;;
        esac
    done
}

manage_installation() {
    local choice
    while true; do
        printf '\n安装与接入\n1. 安装检测服务和防火墙防护（网站模式）\n2. 为网站接入防护\n3. 检查或修正访客真实 IP\n4. 设置容器连接检测服务的私有地址\n5. 为纯中转节点安装基础防护\n6. 连接远端检测中心\n0. 返回\n'
        prompt choice '请选择 [0-6]: ' || return 0
        case "$choice" in
            1) install_crowdsec_core ;;
            2) manage_website_protection; continue ;;
            3) manage_real_ip; continue ;;
            4) configure_docker_endpoints ;;
            5) install_crowdsec_core relay ;;
            6) manage_remote_bouncer; continue ;;
            0) return 0 ;;
            *) log_warn '无效选项。'; continue ;;
        esac
        pause
    done
}

show_website_withdrawal_help() {
    cat <<'EOF'

网站停用、移除与卸载顺序（本页只提供说明）
1. 撤销本工具真实 IP 配置：Docker 用 --restore-real-ip；宿主机用 --restore-host-real-ip。
2. 网站防护接入第 6 项停用本工具 AppSec 请求检测，恢复记录过的接入。
3. 容器使用第 7 项移除本工具安装的 Web Bouncer；已有外部组件按其安装方式移除。
4. 宿主机 Web Bouncer 需按上游文档撤销 Nginx/OpenResty 集成；当前没有自动移除入口。
5. 核对配置、重载和正常网站访问后，再从高级管理的卸载与清理移除核心。
每一步都应核对实际结果；停用请求检测不会自动卸载所有网站组件。
EOF
}

manage_website_protection() {
    local choice
    while true; do
        printf '\n网站防护接入\n1. 配置网站请求检测并接入网站\n2. 安装网站拦截组件（需先配置请求检测）\n3. 查看网站请求检测状态\n4. 发送测试请求验证网站防护（需要确认）\n5. 设置请求正文检查和检测故障时的处理方式\n6. 停用本工具的网站请求检测\n7. 移除本工具安装的容器网站拦截组件\n8. Docker bridge：登记已准备好的私有连接地址（安装拦截组件前；host 网络可跳过）\n0. 返回\n'
        printf '9. 查看停用、移除与卸载顺序\n'
        prompt choice '请选择 [0-9]: ' || return 0
        case "$choice" in
            1) setup_appsec '' ;;
            2) install_web_bouncer ;;
            3) check_appsec_status ;;
            4) verify_appsec ;;
            5) configure_appsec_policy ;;
            6) disable_appsec ;;
            7) remove_docker_web_bouncer ;;
            8) configure_docker_endpoints ;;
            9) show_website_withdrawal_help ;;
            0) return 0 ;;
            *) log_warn '无效选项。'; continue ;;
        esac
        pause
    done
}

manage_real_ip() {
    local target choice label
    local runtime=()
    while true; do
        printf '\n检查访客真实 IP — 选择网站运行位置\n1. Docker Nginx/OpenResty/NPM\n2. 宿主机 Nginx/OpenResty\n0. 返回\n'
        prompt target '请选择 [0-2]: ' || return 0
        case "$target" in
            1) runtime=(); label=Docker ;;
            2) runtime=(host); label=宿主机 ;;
            0) return 0 ;;
            *) log_warn '无效选项。'; continue ;;
        esac
        while true; do
            printf '\n%s 真实 IP\n1. 检查代理路径和访客真实 IP\n2. 按已确认可信的 CDN 或代理修正配置\n3. 通过正常访问核对日志和拦截组件识别的 IP\n4. 撤销本工具真实 IP 配置\n0. 返回目标选择\n' "$label"
            prompt choice '请选择 [0-4]: ' || return 0
            case "$choice" in
                1) repair_cloudflare_real_ip diagnose "${runtime[@]}" ;;
                2) locked_operation repair_cloudflare_real_ip apply "${runtime[@]}" ;;
                3) locked_operation verify_real_ip_request "${runtime[@]}" ;;
                4) locked_operation repair_cloudflare_real_ip remove "${runtime[@]}" ;;
                0) break ;;
                *) log_warn '无效选项。'; continue ;;
            esac
            pause
        done
    done
}

manage_diagnostics() {
    local choice
    while true; do
        printf '\n检查与修复\n1. 检查整体运行情况\n2. 排查网站问题\n3. 检查中转节点\n4. 管理 V2bX 落地节点\n5. 修复基础配置\n6. 短时环境压力检查\n7. 可选 TCP 配置与归属检查\n8. 选定入口端口策略\n9. 查看已声明的程序、协议与传输画像\n10. 代理协议使用导航（交互选择，无需环境变量）\n0. 返回\n'
        prompt choice '请选择 [0-10]: ' || return 0
        case "$choice" in
            1) interactive_health_check; continue ;;
            2) manage_website_diagnostics; continue ;;
            3) manage_relay_diagnostics; continue ;;
            4) manage_v2bx_node; continue ;;
            5) manage_basic_repairs; continue ;;
            6) environment_tool --human ;;
            7) manage_network_configuration; continue ;;
            8) manage_port_policy; continue ;;
            9) protocol_status ;;
            10) manage_proxy_guidance; continue ;;
            0) return 0 ;;
            *) log_warn '无效选项。'; continue ;;
        esac
        pause
    done
}

manage_website_diagnostics() {
    local choice
    while true; do
        printf '\n排查网站问题\n1. 检查网站日志是否正常采集\n2. 查看网站防护运行情况\n3. 检查或修正访客真实 IP\n4. 补齐漏采的网站日志\n0. 返回\n'
        prompt choice '请选择 [0-4]: ' || return 0
        case "$choice" in
            1) check_log_inventory ;;
            2) check_appsec_status ;;
            3) manage_real_ip; continue ;;
            4) locked_operation repair_log_acquis ;;
            0) return 0 ;;
            *) log_warn '无效选项。'; continue ;;
        esac
        pause
    done
}

manage_relay_diagnostics() {
    local choice
    while true; do
        printf '\n检查中转节点\n1. 查看中转防护运行情况\n2. 检查连接来源和转发路径\n3. 引导验证中转入口拦截\n4. 验证续封、删除和自然到期\n0. 返回\n'
        prompt choice '请选择 [0-4]: ' || return 0
        case "$choice" in
            1) check_relay_status ;;
            2) check_relay_path ;;
            3) verify_relay ;;
            4) verify_relay '' lifecycle ;;
            0) return 0 ;;
            *) log_warn '无效选项。'; continue ;;
        esac
        pause
    done
}

manage_basic_repairs() {
    local choice
    while true; do
        printf '\n修复基础配置\n1. 排查服务器自身 IP 被封禁的问题\n2. 修复防火墙与检测服务的连接\n3. 检查后选择需要修复的项目\n4. 改善日志数据库写入（需使用本地磁盘）\n5. 防火墙启动检查、修复与迁移\n6. 可选 TCP 配置与归属检查\n7. 选定入口端口策略\n0. 返回\n'
        prompt choice '请选择 [0-7]: ' || return 0
        case "$choice" in
            1) diagnose_self_report ;;
            2) locked_operation repair_firewall_bouncer ;;
            3) locked_operation smart_audit_and_optimize ;;
            4) locked_operation enable_sqlite_wal ;;
            5) locked_operation manage_firewall_maintenance ;;
            6) manage_network_configuration; continue ;;
            7) manage_port_policy; continue ;;
            0) return 0 ;;
            *) log_warn '无效选项。'; continue ;;
        esac
        pause
    done
}

manage_integrations() {
    local choice
    while true; do
        printf '\n控制台与通知\n1. 网页管理面板\n2. 绑定 CrowdSec 在线控制台\n3. Telegram 通知\n0. 返回\n'
        prompt choice '请选择 [0-3]: ' || return 0
        case "$choice" in
            1) manage_web_ui; continue ;;
            2) bind_crowdsec_console ;;
            3) manage_telegram; continue ;;
            0) return 0 ;;
            *) log_warn '无效选项。'; continue ;;
        esac
        pause
    done
}

show_main_menu() {
    flow_run
}

manage_advanced() {
    local choice
    while true; do
        if load_node_roles; then
            printf '\n高级管理 — 节点用途：%s\n' "$(node_role_label)"
        else
            log_warn '用途配置不可用，请选择 [7] 重新设置；现有专项操作仍可使用。'
        fi
        printf '1. 安装与接入\n2. 检测规则\n3. IP 封禁与放行\n4. 检查与修复\n5. 控制台与通知\n6. 卸载与清理\n7. 设置节点用途\n8. 按用途检查并选择下一步\n0. 返回首页\n'
        printf '9. 查看本次检查详情\n10. 查看待办与恢复暂缓项\n11. 代理协议使用导航\n'
        prompt choice '请选择 [0-11]（Ctrl+D 退出）: ' || return 0
        case "$choice" in
            1) locked_operation manage_installation; continue ;;
            2) locked_operation manage_waf_rules; continue ;;
            3) locked_operation manage_firewall_ops; continue ;;
            4) manage_diagnostics; continue ;;
            5) locked_operation manage_integrations; continue ;;
            6) locked_operation manage_uninstall_center; continue ;;
            7) locked_operation select_node_roles ;;
            8) interactive_health_check ;;
            9)
                # shellcheck disable=SC2031 # FLOW_WORK is dynamically scoped from the flow_run subshell via flow_advanced
                if [[ -n "${FLOW_WORK:-}" ]]; then flow_details "$FLOW_WORK/snapshot" "$FLOW_WORK"; else interactive_health_check; fi ;;
            10)
                # shellcheck disable=SC2031 # FLOW_WORK is dynamically scoped from the flow_run subshell via flow_advanced
                if [[ -n "${FLOW_WORK:-}" ]]; then flow_task_list "$FLOW_WORK/snapshot"; else log_info '请从智能首页查看待办。'; fi ;;
            11) manage_proxy_guidance ;;
            0) return 0 ;;
            *) log_warn '无效选项，请输入菜单编号。' ;;
        esac
    done
}
