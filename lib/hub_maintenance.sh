#!/usr/bin/env bash
# One Hub transaction lifecycle for updates, removals and deferred installs.
HUB_TX_BACKUP=''
HUB_TX_FD=''
HUB_TX_ACTION=''
HUB_TX_AFTER=false
HUB_TX_CONFIG=false
CORE_CONFIG_LOADING=''
CORE_CONFIG_TRACKING=false
CORE_CONFIG_PENDING=false

hub_release() {
    if [[ -n "$HUB_TX_FD" ]]; then exec {HUB_TX_FD}>&-; fi
    HUB_TX_FD=''
    HUB_TX_BACKUP=''
    HUB_TX_ACTION=''
    HUB_TX_AFTER=false
    HUB_TX_CONFIG=false
    CORE_CONFIG_LOADING=''
    # Shared with the installation/configuration workflows.
    # shellcheck disable=SC2034
    CORE_RULES_CHANGED=false
}

hub_event() {
    local log="${UPDATE_LOG:-${HUB_LOG_FILE:-}}"
    [[ -n "$log" ]] || { log_err '未配置更新日志路径，无法记录 Hub 事件。'; return 1; }
    mkdir -p -- "$(dirname "$log")" || return 1
    (umask 077; touch "$log") && chmod 600 "$log" || return 1
    printf '%s action=%s %s\n' "$(date -u +%FT%TZ)" "$HUB_TX_ACTION" "$*" >> "$log"
}

hub_begin() {
    require_core && require_yaml && require_commands flock || return 1
    if [[ -n "$HUB_TX_BACKUP" ]]; then
        [[ "$HUB_TX_ACTION" == install && "$1" == install ]] && return 0
        log_err '已有尚未提交的 Hub 事务，未开始其他维护。'
        return 75
    fi
    HUB_TX_ACTION="$1"
    CORE_CONFIG_LOADING=''
    change_lock_tool lock-prepare --lock-path "$HUB_LOCK_FILE" || return $?
    exec {HUB_TX_FD}<>"$HUB_LOCK_FILE" || return 1
    local lock_result=0
    change_lock_tool lock-check --lock-path "$HUB_LOCK_FILE" --fd "$HUB_TX_FD" || lock_result=$?
    if [[ "$lock_result" != 0 ]]; then
        hub_event 'outcome=busy' || true
        hub_release
        log_warn '已有 Hub 维护任务，跳过本次操作。'
        return "$lock_result"
    fi
    if [[ "$1" != install ]] && ! systemctl is-active --quiet crowdsec; then
        hub_release
        log_err '核心未运行，未执行 Hub 维护。'
        return 1
    fi
    if ! crowdsec -t; then hub_release; return 1; fi
    mkdir -p "$UPDATE_BACKUPS" || { hub_release; return 1; }
    HUB_TX_BACKUP=$(mktemp -d "${UPDATE_BACKUPS}/hub.XXXXXXXX") || { hub_release; return 1; }
    if ! chmod 700 "$HUB_TX_BACKUP" || ! maintenance_tool snapshot "${CS_DIR}/config.yaml" "$HUB_TX_BACKUP"; then
        hub_event 'outcome=snapshot-failed' || true
        log_err "Hub 快照失败，未修改规则；保留诊断目录：${HUB_TX_BACKUP}"
        hub_release
        return 1
    fi
    HUB_TX_AFTER=false
    if ! hub_event "outcome=started snapshot=${HUB_TX_BACKUP}"; then hub_release; return 1; fi
    log_info "Hub ${HUB_TX_ACTION} 开始；规则备份：${HUB_TX_BACKUP}"
}

hub_record_after() {
    [[ -n "$HUB_TX_BACKUP" ]] || return 0
    maintenance_tool after "$HUB_TX_BACKUP" || return 1
    HUB_TX_AFTER=true
}

hub_workflow_exit() {
    local result=$? operation="${CORE_CONFIG_LOADING:-}" config_restored=true hub_restored=true
    trap - EXIT INT TERM
    if [[ -n "$HUB_TX_BACKUP" || "$CORE_CONFIG_PENDING" == true ]]; then
        if [[ "$HUB_TX_CONFIG" == true || "$CORE_CONFIG_PENDING" == true ]]; then
            restore_config_change || { config_restored=false; log_err '配置恢复失败，请核对修改前备份。'; }
        fi
        # Restore disk before loading it, including interruptions during service loading.
        hub_abort no-load || hub_restored=false
        if [[ "$hub_restored" == true && "$config_restored" == true && -n "$operation" ]]; then
            if ! crowdsec -t || ! systemctl "$operation" crowdsec || ! systemctl is-active --quiet crowdsec; then
                log_err 'Hub 与配置已尝试恢复，但核心加载失败，请手工核验。'
            fi
        fi
    fi
    if [[ "$CORE_CONFIG_TRACKING" == true ]]; then cleanup_log_repair; fi
    exit "$result"
}

hub_abort() {
    [[ -n "$HUB_TX_BACKUP" ]] || return 0
    local backup="$HUB_TX_BACKUP" result=0
    # Preserve the captured post-mutation state; do not absorb later external changes.
    if [[ "$HUB_TX_AFTER" != true ]] && ! hub_record_after; then
        result=1
    elif ! maintenance_tool restore "$backup"; then
        result=1
    elif ! crowdsec -t; then
        result=1
    elif [[ "${1:-reload}" != no-load ]]; then
        if ! systemctl reload crowdsec || ! systemctl is-active --quiet crowdsec; then result=1; fi
    fi
    if [[ "$result" == 0 ]]; then
        hub_event "outcome=failure rollback=restored snapshot=${backup}" || true
        log_warn "Hub 操作失败，原规则和下载数据已恢复：${backup}"
    else
        hub_event "outcome=failure rollback=failed snapshot=${backup}" || true
        log_err "Hub 回滚未完成或检测到外部修改，请使用 ${backup} 手动核对恢复。"
    fi
    hub_release
    return "$result"
}

hub_finalize() {
    [[ -n "$HUB_TX_BACKUP" ]] || return 0
    local backup="$HUB_TX_BACKUP"
    touch "$backup/.successful" || return 1
    hub_event "outcome=success snapshot=${backup}" || { rm -f "$backup/.successful"; return 1; }
    # Loading has succeeded: mark configuration committed before releasing Hub
    # state and running interruptible snapshot cleanup. Inventory-only installs
    # can finalize earlier, while configuration still awaits its final load.
    if [[ -n "$CORE_CONFIG_LOADING" ]]; then CORE_CONFIG_PENDING=false; fi
    hub_release
    maintenance_tool prune-snapshots "$UPDATE_BACKUPS" || log_warn '旧成功快照清理失败，请检查备份目录。'
}

hub_commit() {
    local comparison=0
    crowdsec -t || { hub_abort no-load; return 1; }
    maintenance_tool changed "$HUB_TX_BACKUP" || comparison=$?
    if [[ "$comparison" == 0 ]]; then
        if ! systemctl reload crowdsec || ! systemctl is-active --quiet crowdsec; then hub_abort; return 1; fi
    elif [[ "$comparison" == 1 ]]; then
        log_info 'Hub 内容未变化，跳过重载。'
    else
        hub_abort
        return 1
    fi
    hub_finalize || { hub_abort; return 1; }
}

hub_maintenance() (
    local action="${1:-}" result=0
    case "$action" in update) ;; remove) [[ $# -gt 1 ]] || return 1 ;; *) log_err '不支持的 Hub 操作。'; return 1 ;; esac
    shift
    maintenance_lock_acquire || return $?
    if declare -F firewall_migration_pending >/dev/null && firewall_migration_pending; then
        log_warn '防火墙迁移尚未结束，跳过 Hub 维护。'; return 75
    fi
    trap 'hub_abort || true' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    hub_begin "$action" || return $?
    case "$action" in
        update) cscli hub update && cscli hub upgrade || result=$? ;;
        remove) cscli collections remove "$@" || result=$? ;;
    esac
    hub_record_after || return 1
    [[ "$result" == 0 ]] || return "$result"
    hub_commit
)

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    HUB_ENTRY_ROOT=$(cd -- "$(dirname -- "$0")/.." && pwd)
    if [[ -f "$HUB_ENTRY_ROOT/manager.sh" ]]; then
        # shellcheck source=/dev/null
        source "$HUB_ENTRY_ROOT/manager.sh"
    else
        # shellcheck source=/dev/null
        source "$HUB_ENTRY_ROOT/crowdbastion.sh"
    fi
    case "${1:-update}" in
        update) main --update-hub ;;
        remove) check_root && hub_maintenance "$@" ;;
        *) log_err '用法：hub_maintenance.sh [update | remove 集合...]'; exit 1 ;;
    esac
fi

manage_waf_rules() {
    load_node_roles || return 1
    if [[ -e "${CS_DIR}/bouncers/crowdsec-firewall-bouncer.yaml.remote.json" ]] || { node_has_role remote && [[ ! -e "${CS_DIR}/config.yaml" && ! -L "${CS_DIR}/config.yaml" ]]; }; then
        log_info '远端执行节点的检测规则应在检测中心维护；本机不添加、更新或删除检测规则。'
        return 0
    fi
    require_core || return 1
    local choice
    while true; do
        printf '\n检测规则\n1. 添加检测规则\n2. 查看已安装的规则\n3. 更新检测规则\n4. 补齐基础检测规则\n5. 删除不再使用的规则\n0. 返回\n'
        prompt choice '请选择 [0-5]: ' || return 0
        case "$choice" in
            1) manage_rule_installation; continue ;;
            2) cscli collections list ;;
            3) manage_rule_updates; continue ;;
            4) reset_waf_to_core_baseline purpose ;;
            5) manage_rule_removal; continue ;;
            0) return 0 ;;
            *) log_warn '无效选项。'; continue ;;
        esac
        pause
    done
}

manage_rule_installation() {
    local choice
    while true; do
        printf '\n添加检测规则\n1. 网站访问日志\n2. WordPress 网站日志\n3. 防火墙日志（需已开启日志记录）\n0. 返回\n'
        prompt choice '请选择 [0-3]: ' || return 0
        case "$choice" in
            1) install_web_rules ;;
            2) install_collections crowdsecurity/wordpress && reload_core_rules ;;
            3) install_collections crowdsecurity/iptables && reload_core_rules ;;
            0) return 0 ;;
            *) log_warn '无效选项。'; continue ;;
        esac
        pause
    done
}

manage_rule_updates() {
    local choice
    while true; do
        printf '\n更新检测规则\n1. 现在更新\n2. 设置自动更新\n0. 返回\n'
        prompt choice '请选择 [0-2]: ' || return 0
        case "$choice" in
            1) update_hub_logged ;;
            2) manage_auto_update; continue ;;
            0) return 0 ;;
            *) log_warn '无效选项。'; continue ;;
        esac
        pause
    done
}

manage_rule_removal() {
    local choice
    while true; do
        printf '\n删除检测规则\n1. 选择要删除的规则\n2. 移除已知的网站和防火墙日志规则\n0. 返回\n'
        prompt choice '请选择 [0-2]: ' || return 0
        case "$choice" in
            1) uninstall_specific_waf_collection ;;
            2) uninstall_all_waf_extensions ;;
            0) return 0 ;;
            *) log_warn '无效选项。'; continue ;;
        esac
        pause
    done
}

enable_auto_update() {
    require_core || return 1
    local minute="${1:-30}" hour="${2:-3}"
    if [[ ! "$minute" =~ ^[0-9]{1,2}$ || ! "$hour" =~ ^[0-9]{1,2}$ ]] || ! ((10#$minute <= 59 && 10#$hour <= 23)); then log_err '分钟应为 0–59，小时应为 0–23。'; return 1; fi
    local cron_service
    cron_service=cron
    [[ "$OS_ID" =~ ^(centos|rhel|almalinux|rocky|fedora)$ ]] && cron_service=crond
    systemctl is-active --quiet "$cron_service" || { log_err "${cron_service} 服务未运行，请先启用。"; return 1; }
    mkdir -p "$(dirname "$CRON_FILE")" || return 1
    local rotation="$UPDATE_LOGROTATE_FILE"
    begin_config_change "$CRON_FILE" "$rotation" || return 1
    install_maintenance_runtime || return 1
    local runner="${MAINTENANCE_RUNTIME}/current/manager.sh"
    if ! printf '# CrowdSec Hub 更新；服务器时区，使用锁、备份和失败回滚。\nSHELL=/bin/bash\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n%s %s * * * root /bin/bash %s --update-hub >/dev/null 2>&1\n' "$((10#$minute))" "$((10#$hour))" "$runner" > "$CRON_FILE"; then restore_config_change; return 1; fi
    if ! chmod 644 "$CRON_FILE"; then restore_config_change; return 1; fi
    if [[ -d "$(dirname "$rotation")" ]]; then
        if ! printf '%s {\n    weekly\n    rotate 8\n    maxsize 5M\n    missingok\n    notifempty\n    compress\n    copytruncate\n    create 0600 root root\n}\n' "$UPDATE_LOG" > "$rotation" || ! chmod 644 "$rotation"; then restore_config_change; return 1; fi
    fi
    log_succ "已设置每天 ${hour}:${minute} 更新 Hub 规则。"
}

manage_auto_update() {
    require_core || return 1
    local choice minute hour
    while true; do
        printf '\n检测规则自动更新（按服务器时间）\n1. 每天 03:30\n2. 自定义时间\n3. 关闭\n4. 查看任务\n0. 返回\n'
        prompt choice '请选择 [0-4]: ' || return 0
        case "$choice" in
            1) enable_auto_update ;;
            2)
                prompt minute '分钟 [30]: ' && prompt hour '小时 [3]: ' || return 0
                enable_auto_update "${minute:-30}" "${hour:-3}" ;;
            3) rm -f "$CRON_FILE" && log_succ '定时更新已关闭。' ;;
            4) if [[ -f "$CRON_FILE" ]]; then cat "$CRON_FILE"; else log_info '尚未启用。'; fi ;;
            0) return 0 ;;
            *) log_warn '无效选项。'; continue ;;
        esac
        pause
    done
}

install_collections() {
    local inventory temporary missing result=0 comparison=0
    hub_begin install || return $?
    temporary=$(mktemp) || { hub_abort no-load; return 1; }
    if ! cscli collections list -o json > "$temporary" || ! inventory=$(maintenance_tool collections-missing "$temporary" "$@"); then
        rm -f -- "$temporary"
        hub_abort no-load
        return 1
    fi
    rm -f -- "$temporary"
    if [[ -z "$inventory" ]]; then
        log_info '所需规则集合已启用，跳过重复安装。'
        # A previous install in this same transaction still needs final loading.
        if [[ "$HUB_TX_AFTER" != true ]]; then
            if ! hub_record_after || ! hub_finalize; then hub_abort no-load; return 1; fi
        fi
        return 0
    fi
    local requested=()
    while IFS= read -r missing; do [[ -n "$missing" ]] && requested+=("$missing"); done <<< "$inventory"
    HUB_TX_AFTER=false
    cscli hub update && cscli collections install "${requested[@]}" || result=$?
    if ! hub_record_after; then hub_abort no-load; return 1; fi
    if [[ "$result" != 0 ]]; then hub_abort no-load; return "$result"; fi
    maintenance_tool changed "$HUB_TX_BACKUP" || comparison=$?
    # Shared with the installation/configuration workflows.
    # shellcheck disable=SC2034
    if [[ "$comparison" == 0 ]]; then CORE_RULES_CHANGED=true
    elif [[ "$comparison" != 1 ]]; then hub_abort no-load; return 1; fi
}

install_web_rules() (
    trap hub_workflow_exit EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    install_collections crowdsecurity/nginx crowdsecurity/nginx-proxy-manager crowdsecurity/http-cve crowdsecurity/base-http-scenarios crowdsecurity/whitelist-good-actors || return $?
    reload_core_rules || return 1
    log_succ 'Web 日志检测规则已安装并加载。在线请求检查需另外配置 AppSec。'
)

get_registered_machines() {
    require_commands python3 cscli || return 1
    cscli machines list -o json | python3 -c 'import sys,json; data=json.load(sys.stdin); print("\n".join(m.get("machineId",m.get("name","")) for m in data))'
}

verify_and_heal_host_core() {
    # Machine 名称、版本或 Docker 标签不能证明凭据损坏；仅验证真实 LAPI 登录。
    require_core || return 1
    if cscli lapi status; then return 0; fi
    log_err '宿主机 LAPI 登录失败。请检查 local_api_credentials.yaml 与 cscli machines list；不会自动覆盖宿主机凭据。'
    return 1
}

check_and_clean_redundant_instances() {
    require_core || return 1
    log_info '以下为已注册 Machine，名称相似不代表可以删除：'
    cscli machines list || return 1
    if command -v docker >/dev/null 2>&1; then
        docker ps -a --filter "name=crowdsec-web-ui" --format 'table {{.Names}}\t{{.Status}}\t{{.Image}}' || return 1
    fi
    log_info '只删除你明确选择的凭据；宿主机及当前 WebUI 凭据受保护。'
    local target host credentials active=''
    prompt target '需注销的 Machine 名称（留空取消）: ' || return 0
    [[ -z "$target" ]] && return 0
    credentials=$(yaml_tool client-credentials-path "${CS_DIR}/config.yaml") || return 1
    host=$(yaml_tool get "$credentials" login) || return 1
    if [[ -f "${WEBUI_DIR}/data/webui_api_credentials.yaml" ]]; then
        active=$(yaml_tool get "${WEBUI_DIR}/data/webui_api_credentials.yaml" login) || return 1
    fi
    if [[ "$target" == "$host" || "$target" == "$active" ]]; then
        log_err '不能注销宿主机或当前 WebUI 的 Machine。'
        return 1
    fi
    confirm "确认注销 Machine ${target}？" || return 0
    cscli machines delete -- "$target" || return 1
    log_succ "已注销 ${target}；其他凭据与容器未受影响。"
}

install_baseline_collections() {
    install_collections crowdsecurity/linux crowdsecurity/sshd crowdsecurity/nginx crowdsecurity/base-http-scenarios crowdsecurity/http-cve crowdsecurity/whitelist-good-actors
}

reset_waf_to_core_baseline() (
    local baseline_profile=web web_status=0
    if [[ "${1:-}" == purpose ]]; then
        load_node_roles || return 1
        if [[ -e "${CS_DIR}/bouncers/crowdsec-firewall-bouncer.yaml.remote.json" ]] || { node_has_role remote && [[ ! -e "${CS_DIR}/config.yaml" && ! -L "${CS_DIR}/config.yaml" ]]; }; then
            log_info '远端执行节点的检测规则应在检测中心维护；本机不补齐规则。'
            return 0
        fi
        if node_has_role relay && ! node_has_role web; then
            node_web_deployed || web_status=$?
            case "$web_status" in
                0) ;;
                1) baseline_profile=relay ;;
                *) log_err '无法确认已有网站采集配置，请先检查配置格式和读取权限；本次未补齐规则。'; return 1 ;;
            esac
        fi
    fi
    trap hub_workflow_exit EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    log_info '补齐基础日志检测集合，保留自定义规则和已配置的 AppSec；Hub 场景数量随版本变化。'
    if [[ "$baseline_profile" == relay ]]; then
        install_collections crowdsecurity/linux crowdsecurity/sshd crowdsecurity/whitelist-good-actors || return $?
    else
        install_baseline_collections || return $?
    fi
    reload_core_rules || return 1
    log_succ '基础集合已补齐。'
)

uninstall_specific_waf_collection() {
    require_core || return 1
    cscli collections list || return 1
    local target
    prompt target '集合名称（0 或留空取消）: ' || return 0
    [[ -z "$target" || "$target" == 0 ]] && return 0
    [[ "$target" =~ ^[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+$ ]] || { log_err '集合名称格式错误。'; return 1; }
    if [[ "$target" == *appsec* ]]; then
        log_err 'AppSec 集合可能仍被数据源引用，请先使用 AppSec 停用入口，再人工检查关联配置。'
        return 1
    fi
    confirm "卸载 ${target}（可能影响依赖集合）？" || return 0
    hub_maintenance remove "$target" || return $?
    log_succ "已卸载 ${target}。"
}

uninstall_all_waf_extensions() {
    require_core || return 1
    confirm '移除已知 Web 日志检测集合？AppSec 与自定义集合保留。' || return 0
    local collection installed
    installed=$(cscli collections list -o json) || return 1
    local collections
    collections=$(printf '%s' "$installed" | python3 -c 'import json,sys; d=json.load(sys.stdin); items=d.get("collections",[]) if isinstance(d,dict) else d; print("\n".join(x["name"] for x in items if x.get("status","enabled") != "disabled"))') || return 1
    local removals=()
    for collection in crowdsecurity/nginx crowdsecurity/nginx-proxy-manager crowdsecurity/http-cve crowdsecurity/base-http-scenarios crowdsecurity/wordpress crowdsecurity/iptables; do
        if printf '%s\n' "$collections" | grep -Fxq "$collection"; then removals+=("$collection"); fi
    done
    if ((${#removals[@]})); then hub_maintenance remove "${removals[@]}" || return $?; fi
    log_succ '已处理已知 Web 日志检测集合。'
}
