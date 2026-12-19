#!/usr/bin/env bash

maintenance_tool() { python3 "${SCRIPT_DIR}/lib/crowdsec_maintenance.py" "$@"; }
environment_tool() { PYTHONDONTWRITEBYTECODE=1 python3 "${SCRIPT_DIR}/lib/crowdbastion_environment.py" "$@"; }
environment_change_guard() {
    if [[ "${MAINTENANCE_LOCK_HELD:-}" != true ]]; then
        log_err '环境变更检查需要先取得管理锁。'; return 75
    fi
    environment_tool --guard --human
}

# Render only the current command's report; never rerun a guarded operation to
# obtain a human summary. Keep the original helper exit, including 75/failure
# after successful recovery. Explicit plan/status and direct Python retain JSON.
change_human_action() {
    local kind="$1" action="$2" output result=0
    case "$kind" in
        network) output=$(network_tool "$action") || result=$? ;;
        port-policy) output=$(port_policy_tool "$action") || result=$? ;;
        *) return 1 ;;
    esac
    printf '%s\n' "$output" | PYTHONDONTWRITEBYTECODE=1 python3 "${SCRIPT_DIR}/lib/crowdbastion_ux.py" change-result "$kind" "$action" "$result" || {
        [[ "$result" != 0 ]] || result=1
    }
    return "$result"
}

# Shared ordering and exit handling; public kind-specific action names remain
# the lock/migration dispatch boundary. Read-only CLI actions retain raw JSON.
change_configuration_action() {
    local kind="$1" action="$2" question="$3" tool
    case "$kind" in
        network) tool=network_tool ;;
        port-policy) tool=port_policy_tool ;;
        *) return 1 ;;
    esac
    if [[ "$action" == apply ]]; then
        change_human_action "$kind" plan || return $?
        confirm "$question" || return 0
        change_human_action "$kind" apply
    elif [[ "$action" == status || "$action" == plan ]]; then
        "$tool" "$action"
    else
        change_human_action "$kind" "$action"
    fi
}

# The Python pre-open rejects links and unsafe ancestors before Bash reopens
# without truncation. Owned entries in trusted/sticky parents cannot be replaced
# by an unprivileged process. Validate the inherited descriptor/inode and flock
# before any operation; an environment flag alone is never evidence of a lock.
change_lock_tool() {
    require_commands python3 || { log_err '安全锁检查需要 Python3；请先安装 python3，再重试。'; return 1; }
    PYTHONDONTWRITEBYTECODE=1 python3 "${SCRIPT_DIR}/lib/crowdbastion_change.py" "$@"
}
maintenance_lock_acquire() {
    local result=0
    if [[ "${MAINTENANCE_LOCK_HELD:-}" == true ]]; then
        change_lock_tool lock-check --lock-path "$MAINTENANCE_LOCK" --fd 9
        return $?
    fi
    change_lock_tool lock-prepare --lock-path "$MAINTENANCE_LOCK" || return $?
    exec 9<> "$MAINTENANCE_LOCK" || return 1
    change_lock_tool lock-check --lock-path "$MAINTENANCE_LOCK" --fd 9 || result=$?
    if [[ "$result" != 0 ]]; then
        exec 9>&-
        [[ "$result" != 75 ]] || log_warn '已有管理操作正在执行，请稍后重试。'
        return "$result"
    fi
}

locked_operation() (
    maintenance_lock_acquire || return $?
    if declare -F firewall_migration_pending >/dev/null && firewall_migration_pending; then
        case "$*" in
            'main_operation --firewall-maintenance'|'main_operation --port-policy-rollback'|'main_operation --network-rollback'|'network_action rollback'|'port_policy_action rollback'|manage_firewall_maintenance) ;;
            *) log_err '防火墙迁移尚未结束，其他修改暂停；请使用 --firewall-maintenance 完成或回退。'; return 75 ;;
        esac
    fi
    trap hub_workflow_exit EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    MAINTENANCE_LOCK_HELD=true "$@"
)

config_change_needed() {
    [[ "${CORE_RULES_CHANGED:-false}" == true ]] && return 0
    local index path copy
    for index in "${!BACKUP_PATHS[@]}"; do
        path="${BACKUP_PATHS[$index]}" copy="${BACKUP_COPIES[$index]}"
        [[ "$path" == "$WEBUI_DIR/"* ]] && continue
        if [[ -f "${copy}.absent" ]]; then
            [[ -e "$path" || -L "$path" ]] && return 0
        elif [[ -L "$copy" || -L "$path" ]]; then
            [[ -L "$copy" && -L "$path" && "$(readlink "$copy")" == "$(readlink "$path")" ]] || return 0
        elif ! cmp -s -- "$copy" "$path"; then
            return 0
        fi
    done
    return 1
}

reload_core_rules() {
    crowdsec -t || { hub_abort no-load; return 1; }
    if [[ "${CORE_RULES_CHANGED:-false}" == true ]]; then
        CORE_CONFIG_LOADING=reload
        if ! systemctl reload crowdsec || ! systemctl is-active --quiet crowdsec; then hub_abort; return 1; fi
    else
        systemctl is-active --quiet crowdsec || { hub_abort no-load; log_err '核心未运行，请先恢复服务。'; return 1; }
        log_info '规则未变化，跳过重载。'
    fi
    hub_finalize || { hub_abort; return 1; }
    # Read by the shared Hub workflow exit handler.
    # shellcheck disable=SC2034
    CORE_CONFIG_LOADING=''
    CORE_RULES_CHANGED=false
}

run_hub_update() {
    hub_maintenance update
}

check_log_inventory() (
    require_core && require_yaml || return 1
    prepare_log_repair || return 1
    trap cleanup_log_repair EXIT
    maintenance_tool audit-acquisition "$CS_DIR" || return 1
    if [[ "$LOG_REPAIR_COUNT" != 0 ]]; then
        log_warn "发现 ${LOG_REPAIR_COUNT} 项待调整采集；运行 --repair-logs 可统一修复。"
        return 2
    fi
    log_info '当前发现的日志均已有采集入口；此检查未修改配置。'
)

webui_ready() (
    require_commands docker curl || return 1
    local port="$1" attempt status response attempts="${2:-30}"
    response=$(mktemp) || return 1
    trap 'rm -f -- "$response"' EXIT
    for ((attempt=0; attempt<attempts; attempt++)); do
        status=$(docker inspect --format '{{.State.Running}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' crowdsec-web-ui 2>/dev/null) || status='false none'
        if [[ "$status" == 'true healthy' ]]; then
            if curl -fsS --connect-timeout 2 --max-time 4 "http://127.0.0.1:${port}/api/health" > "$response" && maintenance_tool webui-health "$response" && webui_lapi_status; then
                return 0
            fi
        fi
        [[ "$status" == 'false '* || "$status" == *' unhealthy' ]] && break
        sleep 1
    done
    log_err 'WebUI HTTP、容器健康或独立 LAPI 登录未就绪。'
    return 1
)

check_webui_status() {
    if ! webui_owned && [[ ! -f "${WEBUI_DIR}/docker-compose.yml" ]]; then
        log_info 'WebUI: 未部署（可选）。'
        return 0
    fi
    local port
    port=$(maintenance_tool webui-port "${WEBUI_DIR}/docker-compose.yml") || return 1
    valid_port "$port" || { log_err 'WebUI 端口无效，未执行健康请求。'; return 1; }
    webui_ready "$port" 1 || return 1
    log_info '[正常] WebUI HTTP、容器与独立 LAPI 登录。'
}

webui_owns_port() {
    local port="$1" processes sockets
    processes=$(docker top crowdsec-web-ui -eo pid 2>/dev/null) || return 1
    sockets=$(ss -H -lntp "sport = :${port}") || return 1
    maintenance_tool webui-owns-port "$processes" "$sockets"
}

install_maintenance_runtime() {
    local stage
    maintenance_tool runtime-preflight "$MAINTENANCE_RUNTIME" || return 1
    mkdir -p "$MAINTENANCE_RUNTIME" || return 1
    chmod 700 "$MAINTENANCE_RUNTIME" || return 1
    stage=$(mktemp -d "${MAINTENANCE_RUNTIME}/.stage.XXXXXXXX") || return 1
    if ! cp -- "$MANAGER_FILE" "$stage/manager.sh" || ! cp -a -- "${SCRIPT_DIR}/lib" "$stage/lib"; then rm -rf -- "$stage"; return 1; fi
    chmod -R go-rwx "$stage" || { rm -rf -- "$stage"; return 1; }
    local release
    release="${MAINTENANCE_RUNTIME}/release-$(date +%s)-${RANDOM}" || return 1
    mv -- "$stage" "$release" || return 1
    local link="${MAINTENANCE_RUNTIME}/.current-${RANDOM}"
    ln -s "$release" "$link" || return 1
    mv -Tf -- "$link" "${MAINTENANCE_RUNTIME}/current" || return 1
    (umask 077; touch "${MAINTENANCE_RUNTIME}/.crowdsec-1key-managed") || return 1
}

update_hub_logged() {
    mkdir -p "$(dirname "$UPDATE_LOG")" || return 1
    (umask 077; touch "$UPDATE_LOG") || return 1
    chmod 600 "$UPDATE_LOG" || return 1
    printf '\n[%s] Hub 更新\n' "$(date -Is)" | tee -a "$UPDATE_LOG"
    run_hub_update 2>&1 | tee -a "$UPDATE_LOG"
}

check_system_protection_evidence() (
    health_expect acquisition
    local work result=0 status=0
    work=$(mktemp -d) || return 1
    trap 'rm -rf -- "$work"' EXIT
    if cscli metrics show acquisition -o json > "$work/acquisition"; then
        maintenance_tool health-system "$work/acquisition" || result=$?
    else
        health_event logs unknown
        log_err '[异常] 无法读取系统/SSH 采集指标。'
        result=1
    fi
    maintenance_tool audit-acquisition "$CS_DIR" || status=$?
    [[ "$status" != 0 ]] && result=1
    [[ "$result" == 0 ]] && result=2
    return "$result"
)

check_offline_web_containers() {
    local work="$1" records containers id image name state _path _target status result=0
    local managed=$'\n' observed=$'\n'
    if [[ -f "$WEB_INSTALLS" ]]; then
        records=$(web_tool list "$WEB_INSTALLS") || return 1
        while IFS=$'\t' read -r name state; do
            [[ "$state" == installed ]] && managed+="$name"$'\n'
        done <<< "$records"
    fi
    if [[ -f "$APPSEC_DOCKER_LINKS" ]]; then
        records=$(yaml_tool docker-appsec-links "$APPSEC_DOCKER_LINKS") || return 1
        while IFS=$'\t' read -r name _path _target; do
            [[ -n "$name" ]] && managed+="$name"$'\n'
        done <<< "$records"
    fi
    if ! command -v docker >/dev/null 2>&1; then
        [[ "$managed" == $'\n' ]] && return 0
        log_err '[异常] 已登记容器网站防护，但 Docker 命令不可用。'
        return 1
    fi
    if ! containers=$(docker ps --no-trunc --format '{{.ID}} {{.Image}} {{.Names}}'); then
        log_err '[异常] Docker 网站容器列表读取失败。'
        return 1
    fi
    while read -r id image name; do
        [[ -n "$id" && -n "$name" ]] || continue
        # Older managed links store a container ID instead of a name.
        observed+="$name"$'\n'"$id"$'\n'"${id:0:12}"$'\n'
        if [[ "$image" != *nginx* && "$image" != *openresty* && "$managed" != *$'\n'"$name"$'\n'* && "$managed" != *$'\n'"$id"$'\n'* && "$managed" != *$'\n'"${id:0:12}"$'\n'* ]]; then continue; fi
        if docker exec "$id" nginx -T > "$work/effective" 2>/dev/null && docker inspect --format '{{json .Mounts}}' "$id" > "$work/mounts"; then
            request_audit_tool status "$IP_VERIFICATIONS" "$name" "$work/effective" "$WEB_INSTALLS" "$work/mounts" || { status=$?; [[ "$status" == 2 ]] || result=1; }
        else
            log_err "[异常] 网站容器 ${name} 的有效配置或挂载无法读取。"
            result=1
        fi
    done <<< "$containers"
    while IFS= read -r name; do
        [[ -n "$name" ]] || continue
        if [[ "$observed" != *$'\n'"$name"$'\n'* ]]; then
            health_event web_container fault
            log_err "[异常] 已登记的网站容器 ${name} 未出现在运行列表。"
            result=1
        fi
    done <<< "$managed"
    return "$result"
}

check_protection_evidence() (
    health_expect web
    local work result=0 status service
    work=$(mktemp -d) || return 1
    trap 'rm -rf -- "$work"' EXIT
    if [[ "${1:-}" == offline ]]; then
        maintenance_tool audit-acquisition "$CS_DIR" || result=1
    else
        if cscli metrics show acquisition -o json > "$work/acquisition" && cscli metrics show appsec -o json > "$work/appsec"; then
            maintenance_tool health-metrics "$work/acquisition" "$work/appsec" || result=1
        else
            health_event logs unknown
            log_err '[异常] 无法读取保护指标。'
            result=1
        fi
        check_log_inventory || { status=$?; [[ "$status" == 2 ]] || result=1; }
    fi
    for service in nginx openresty; do
        command -v "$service" >/dev/null 2>&1 || continue
        if "$service" -T > "$work/effective" 2>/dev/null; then
            python3 "${SCRIPT_DIR}/lib/crowdsec_host.py" "$work/effective" "$work/mounts" || { result=1; continue; }
            request_audit_tool status-host "$IP_VERIFICATIONS" "host:${service}" "$work/effective" "$APPSEC_LINKS" "$work/mounts" "${CS_DIR}/bouncers/crowdsec-${service}-bouncer.conf" || { status=$?; [[ "$status" == 2 ]] || result=1; }
        else
            log_err "[异常] 宿主机 ${service} 有效配置不可读。"
            result=1
        fi
    done
    check_offline_web_containers "$work" || result=1
    if [[ "$result" == 0 ]]; then health_event web ok; return 2; fi
    health_event web unknown
    return 1
)

smart_audit_and_optimize() (
    if [[ "${MAINTENANCE_LOCK_HELD:-}" != true ]]; then locked_operation smart_audit_and_optimize "$@"; return $?; fi
    load_node_roles || { log_err '用途配置无法读取；请先检查或重新选择用途。'; return 1; }
    local optimize_web=true
    # shellcheck disable=SC2031 # NODE_ROLES is loaded right above in this subshell; other subshell writes cannot reach it
    if [[ -n "$NODE_ROLES" ]] && ! node_has_role web && ! node_web_deployed; then
        optimize_web=false
    fi
    # shellcheck disable=SC2034 # dynamically scoped manager transaction callbacks
    CORE_CONFIG_TRACKING=true
    CORE_CONFIG_PENDING=false
    require_core || return 1
    printf '\n资源概况:\n'
    free -m
    df -h /
    check_health_status || true
    local answer item rules=false logs=false metrics=false operation=reload
    local backup_ready=false committed=false core_apply_started=false
    local CORE_RULES_CHANGED=false
    local paths=() selected=()
    log_info '逐项选择基础修复（默认不选），选择完成后还需确认执行。'
    for item in rules logs metrics; do
        if [[ "$item" == logs && "$optimize_web" == false ]]; then
            log_info '不适用：当前用途无托管网站，跳过 HTTP/AppSec 修复；独立网站仍可使用网站专项命令。'
            continue
        fi
        case "$item" in
            rules) prompt answer '补齐基础日志检测集合？[y/N]: ' || return 0 ;;
            logs) prompt answer '修复 HTTP 日志采集？[y/N]: ' || return 0 ;;
            metrics) prompt answer '启用 loopback 指标（保留现有端口）？[y/N]: ' || return 0 ;;
        esac
        case "$answer" in
            y|Y) printf -v "$item" '%s' true ;;
            n|N|'') ;;
            *) log_err '请输入 y 或 n；本次修复未执行。'; return 1 ;;
        esac
    done
    if [[ "$rules" == false && "$logs" == false && "$metrics" == false ]]; then
        log_info '未选择修复项目，保持诊断结果。'
        return 0
    fi
    require_yaml || return 1
    # shellcheck disable=SC2329 # invoked by EXIT trap
    optimize_exit() {
        local result=$? config_restored=true restore_needed=false
        trap - EXIT INT TERM
        if [[ "$backup_ready" == true && "$committed" != true && "$CORE_CONFIG_PENDING" == true ]]; then
            restore_needed=true
            restore_config_change || { config_restored=false; log_err '所选配置恢复失败，请使用修改前备份手工恢复。'; }
        fi
        local hub_restored=true
        hub_abort no-load || hub_restored=false
        if [[ "$restore_needed" == true && "$hub_restored" == true && "$config_restored" == true ]]; then
            if [[ "$core_apply_started" == true ]]; then
                if ! crowdsec -t || ! systemctl restart crowdsec || ! systemctl is-active --quiet crowdsec; then
                    log_err '原配置服务恢复失败，请手工核验。'
                fi
            fi
        fi
        cleanup_log_repair
        exit "$result"
    }
    trap optimize_exit EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    if [[ "$rules" == true ]]; then selected+=('补齐基础日志检测集合（保留自定义/AppSec）'); fi
    if [[ "$logs" == true ]]; then
        prepare_log_repair || return 1
        selected+=("修复 HTTP 日志采集：待调整 ${LOG_REPAIR_COUNT} 项")
        if [[ "$LOG_REPAIR_COUNT" != 0 ]]; then paths+=("$LOG_REPAIR_FILE" "$LOG_PRESET_FILE"); fi
    fi
    if [[ "$metrics" == true ]]; then
        selected+=('启用 loopback 指标（保留现有端口）')
        paths+=("${CS_DIR}/config.yaml" "${CS_DIR}/config.yaml.local")
    fi
    printf '\n本次选择的修复项目：\n'
    printf '  - %s\n' "${selected[@]}"
    log_info '配置写入前备份；校验后统一加载，无变化时跳过加载。'
    if [[ "$rules" == true ]]; then log_info '基础集合使用 Hub 事务，配置校验或加载失败时尝试恢复规则及下载数据。'; fi
    confirm '仅应用上述所选项目？' || return 0
    environment_change_guard || return $?
    begin_config_change "${paths[@]}" || return 1
    backup_ready=true
    if [[ "$metrics" == true ]]; then enable_prometheus_metrics || return 1; fi
    if [[ "$logs" == true ]]; then apply_staged_log_repair || return 1; fi
    if [[ "$rules" == true ]]; then
        install_baseline_collections || return $?
    fi
    # File changes require restart; rules alone only require reload.
    if CORE_RULES_CHANGED=false config_change_needed; then operation=restart; fi
    core_apply_started=true
    if ! apply_core_config "$operation"; then
        # apply_core_config already attempts configuration/service restoration.
        backup_ready=false
        return 1
    fi
    committed=true
    log_succ '已完成所选基础修复并校验配置；请求识别与实际防护仍需分别核验。'
    if [[ "$logs" == true ]]; then log_info '日志采集请通过新增访问与 cscli metrics 核验。'; fi
    log_info 'SQLite WAL 可使用 --enable-wal，在确认数据库位于本地磁盘后启用官方 db_config.use_wal。'
    log_info '上游不确定时先用 --diagnose-real-ip 或菜单 [4] → [4] → [2] → [3] 选择目标并只读诊断；确认代理后再用 --repair-real-ip 修复。'
)

cleanup_log_repair() {
    if [[ -n "$LOG_REPAIR_STAGE" ]]; then rm -rf -- "$LOG_REPAIR_STAGE"; fi
    LOG_REPAIR_STAGE=''
    LOG_REPAIR_COUNT=0
    LOG_PRESET_FILE=''
}

prepare_log_repair() {
    LOG_REPAIR_FILE=$(yaml_tool log-repair-file "$CS_DIR") || return 1
    LOG_PRESET_FILE=$(yaml_tool web-log-file "$CS_DIR") || return 1
    LOG_REPAIR_STAGE=$(mktemp -d) || return 1
    LOG_REPAIR_COUNT=0
    local containers id image kind mounts service scope="${CROWDBASTION_FLOW_TARGET:-}" scope_mode='' selected_seen=false
    if [[ -n "$scope" && "$scope" != - ]]; then
        scope_mode=selected
        : > "${LOG_REPAIR_STAGE}/presets.yaml"
    else
        configure_log_acquis "${LOG_REPAIR_STAGE}/presets.yaml" >/dev/null || { cleanup_log_repair; return 1; }
    fi
    : > "${LOG_REPAIR_STAGE}/mounts.tsv"
    : > "${LOG_REPAIR_STAGE}/discovered.jsonl"
    for service in nginx openresty; do
        [[ "$scope_mode" != selected || "$scope" == "host:$service" ]] || continue
        command -v "$service" >/dev/null 2>&1 || continue
        if "$service" -T > "${LOG_REPAIR_STAGE}/runtime-nginx.txt" 2>/dev/null; then
            selected_seen=true
            if ! python3 "${SCRIPT_DIR}/lib/crowdsec_host.py" "${LOG_REPAIR_STAGE}/runtime-nginx.txt" "${LOG_REPAIR_STAGE}/runtime-mounts.json" ||
                ! maintenance_tool runtime-logs nginx "${LOG_REPAIR_STAGE}/runtime-mounts.json" "${LOG_REPAIR_STAGE}/runtime-nginx.txt" "${LOG_REPAIR_STAGE}/discovered.jsonl"; then cleanup_log_repair; return 1; fi
        else
            if [[ "$scope_mode" == selected ]]; then cleanup_log_repair; log_err '所选实例有效配置不可读，未按目录猜测日志。'; return 1; fi
            log_warn "宿主机 ${service} 的有效配置读取失败，仅检查已知日志。"
        fi
    done
    if [[ "$scope_mode" != selected || "$scope" == docker:* ]] && command -v docker >/dev/null 2>&1; then
        if containers=$(docker ps --format '{{.ID}} {{.Image}}'); then
            while read -r id image; do
                [[ -z "$id" ]] && continue
                [[ "$scope_mode" != selected || "$scope" == "docker:$id"* ]] || continue
                selected_seen=true
                case "$image" in
                    *nginx-proxy-manager*) kind=nginx-proxy-manager ;;
                    *nginx*|*openresty*) kind=nginx ;;
                    *) if [[ "$scope_mode" == selected ]]; then kind=nginx; else continue; fi ;;
                esac
                if ! mounts=$(docker inspect --format '{{json .Mounts}}' "$id"); then
                    if [[ "$scope_mode" == selected ]]; then cleanup_log_repair; log_err '所选容器挂载无法读取，未接入日志。'; return 1; fi
                    log_warn "无法读取 ${id} 的挂载，使用预设路径继续检查。"
                    continue
                fi
                printf '%s\t%s\n' "$kind" "$mounts" >> "${LOG_REPAIR_STAGE}/mounts.tsv" || { cleanup_log_repair; return 1; }
                printf '%s' "$mounts" > "${LOG_REPAIR_STAGE}/runtime-mounts.json"
                if docker exec "$id" nginx -T > "${LOG_REPAIR_STAGE}/runtime-nginx.txt" 2>/dev/null; then
                    maintenance_tool runtime-logs "$kind" "${LOG_REPAIR_STAGE}/runtime-mounts.json" "${LOG_REPAIR_STAGE}/runtime-nginx.txt" "${LOG_REPAIR_STAGE}/discovered.jsonl" || { cleanup_log_repair; return 1; }
                else
                    if [[ "$scope_mode" == selected ]]; then cleanup_log_repair; log_err '所选容器有效配置不可读，未按挂载目录猜测日志。'; return 1; fi
                    log_warn "${id} 的运行配置读取失败，仅按挂载与预设发现日志。"
                fi
            done <<< "$containers"
        else
            log_warn 'Docker 不可用，仅检查预设日志目录。'
        fi
    fi
    if [[ "$scope_mode" == selected && "$selected_seen" != true ]]; then
        cleanup_log_repair; log_err '未找到选定的运行实例，请重新检查并选择。'; return 1
    fi
    if ! LOG_REPAIR_COUNT=$(yaml_tool repair-log-acquis "$CS_DIR" "${LOG_REPAIR_STAGE}/presets.yaml" "${LOG_REPAIR_STAGE}/mounts.tsv" "${LOG_REPAIR_STAGE}/repaired.yaml" "${LOG_REPAIR_STAGE}/discovered.jsonl" "$scope_mode"); then
        cleanup_log_repair
        return 1
    fi
    log_info "日志路径检查完成，待调整 ${LOG_REPAIR_COUNT} 项采集。"
}

apply_staged_log_repair() {
    [[ "$LOG_REPAIR_COUNT" == 0 ]] && return 0
    if [[ -L "$LOG_REPAIR_FILE" ]]; then log_err '修复采集文件是符号链接，未写入。'; return 1; fi
    mkdir -p "$(dirname "$LOG_REPAIR_FILE")" && cp -- "${LOG_REPAIR_STAGE}/repaired.yaml" "$LOG_REPAIR_FILE" || return 1
    if [[ -f "${LOG_REPAIR_STAGE}/repaired.yaml.migrate-presets" ]]; then
        rm -f -- "$LOG_PRESET_FILE" || return 1
    fi
}

repair_log_acquis() {
    require_core && require_yaml || return 1
    prepare_log_repair || return 1
    if [[ "$LOG_REPAIR_COUNT" == 0 ]]; then
        log_info '未发现需要补齐的现有 HTTP 日志；请结合新请求与 cscli metrics 核验。'
        cleanup_log_repair
        return 0
    fi
    if ! confirm '调整上述日志采集并校验、重启 CrowdSec？'; then cleanup_log_repair; return 0; fi
    begin_config_change "$LOG_REPAIR_FILE" "$LOG_PRESET_FILE" || { cleanup_log_repair; return 1; }
    if ! apply_staged_log_repair || ! apply_core_config; then
        restore_config_change
        cleanup_log_repair
        return 1
    fi
    log_succ "已调整 ${LOG_REPAIR_COUNT} 项日志采集；请访问网站后查看 cscli metrics。"
    cleanup_log_repair
}

enable_prometheus_metrics() {
    local port
    port=$(maintenance_tool metrics-port "${CS_DIR}/config.yaml") || return 1
    if ss -H -lntp "sport = :${port}" 2>/dev/null | grep -q .; then
        if ! ss -H -lntp "sport = :${port}" 2>/dev/null | grep -q '"crowdsec"'; then
            log_err "指标端口 ${port} 被其他进程占用，未修改配置。"
            return 1
        fi
    fi
    yaml_tool metrics "${CS_DIR}/config.yaml"
}

bind_crowdsec_console() {
    require_core || return 1
    local token
    prompt token 'Console Enrollment Key（留空取消）: ' || return 0
    [[ -z "$token" ]] && return 0
    if ! cscli console enroll "$token"; then
        log_err 'Console 注册失败。已注册实例需要在确认归属后手动使用 --overwrite；不会自动覆盖。'
        return 1
    fi
    systemctl restart crowdsec && systemctl is-active --quiet crowdsec || return 1
    log_succ '注册请求已提交。请登录 https://app.crowdsec.net 接受注册，再核验实例。'
    log_info '接受注册后运行 sudo cscli console status；请求提交不代表 Console 已完成接受或决策管理已启用。'
}

enable_sqlite_wal() {
    require_core && require_yaml || return 1
    log_warn 'SQLite WAL 不适用于网络共享盘；请先确认数据库位于本地磁盘。'
    confirm '确认本地 SQLite 数据库并启用官方 WAL 配置？' || return 0
    begin_config_change "${CS_DIR}/config.yaml" "${CS_DIR}/config.yaml.local" || return 1
    yaml_tool wal "${CS_DIR}/config.yaml" || { restore_config_change; return 1; }
    apply_core_config || return 1
    log_succ '已通过 db_config.use_wal 启用 WAL；未执行 VACUUM 或临时 PRAGMA。'
}
