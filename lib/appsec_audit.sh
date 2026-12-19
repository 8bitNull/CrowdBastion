#!/usr/bin/env bash
# Effective AppSec policy inspection never displays API credentials.
appsec_audit_tool() { python3 "${SCRIPT_DIR}/lib/crowdsec_appsec.py" "$@"; }

appsec_guard_config() {
    appsec_audit_tool guard "$1" || return 1
    if [[ -n "${2:-}" ]]; then
        # Inspect the container too: single-file mounts do not expose sibling .local files.
        if ! docker exec "$2" test ! -e "${3}.local"; then
            log_err "容器 ${2} 的 ${3}.local 存在或无法检查，请先手动评估；未修改配置。"
            return 1
        fi
    fi
}

appsec_managed_hooks() (
    local name="$1" container="$2" mounts="$3" effective status=0
    effective=$(mktemp) || return 1
    trap 'rm -f -- "$effective"' EXIT
    if ! docker exec "$container" nginx -T > "$effective" 2>&1 ||
        ! web_tool active-hooks "$WEB_INSTALLS" "$name" <(printf '%s' "$mounts") "$effective" >/dev/null; then
        log_err '受管 Web Bouncer 未进入有效请求钩子，或存在覆盖；请先核对有效配置。'
        status=1
    fi
    return "$status"
)

configure_appsec_policy() (
    require_core && require_yaml || return 1
    local file="${1:-}" body="${2:-}" failure="${3:-}" container="${4:-}" lapi="${5:-}" service target='' mounts containers id _image name selected native_targets stage entry managed=false lapi_supported=false
    local targets=()
    [[ -n "$file" ]] || prompt file '宿主机官方 Bouncer 配置绝对路径，或输入 docker（留空取消）: ' || return 0
    [[ -n "$file" ]] || return 0
    case "$file" in
        docker)
            require_commands docker || return 1
            containers=$(appsec_containers) || return 1
            [[ -n "$containers" ]] || { log_err '没有运行中的 Web 容器。'; return 1; }
            printf '%s\n' "$containers"
            [[ -n "$container" ]] || prompt container '容器 ID 或名称（留空取消）: ' || return 0
            [[ -n "$container" ]] || return 0
            selected=''
            while read -r id _image name; do
                if [[ "$container" == "$id" || "$container" == "$name" ]]; then selected="$id"; break; fi
            done <<< "$containers"
            [[ -n "$selected" ]] || { log_err '请选择列表中的容器。'; return 1; }
            container="$selected"
            mounts=$(docker inspect --format '{{json .Mounts}}' "$container") || return 1
            native_targets=$(web_tool targets "$WEB_INSTALLS" "$name") || return 1
            while IFS= read -r target; do [[ -z "$target" ]] || targets+=("$target"); done <<< "$native_targets"
            targets+=("${CS_DIR}/bouncers/crowdsec-openresty-bouncer.conf" "${CS_DIR}/bouncers/crowdsec-nginx-bouncer.conf")
            file=''
            for target in "${targets[@]}"; do
                file=$(printf '%s' "$mounts" | yaml_tool docker-bouncer-path "$target" 2>/dev/null) && break
                file=''
            done
            [[ -n "$file" ]] || { log_err '未找到持久化官方 Web Bouncer 配置；未修改容器。'; return 1; }
            appsec_guard_config "$file" "$container" "$target" || return 1
            if [[ -n "$native_targets" ]]; then
                if ! (
                    entry=$(mktemp) || exit 1
                    trap 'rm -f -- "$entry"' EXIT
                    web_tool check "$WEB_INSTALLS" "$name" <(printf '%s' "$mounts") "$entry"
                ); then return 1; fi
                managed=true
                appsec_managed_hooks "$name" "$container" "$mounts" || return 1
                if web_tool lapi-policy-supported "$WEB_INSTALLS" "$name" <(printf '%s' "$mounts") >/dev/null 2>&1; then lapi_supported=true; fi
            fi
            service=docker ;;
        "${CS_DIR}/bouncers/crowdsec-openresty-bouncer.conf") service=openresty ;;
        "${CS_DIR}/bouncers/crowdsec-nginx-bouncer.conf") service=nginx ;;
        *) log_err '请选择标准宿主机官方 Bouncer 配置，或输入 docker。'; return 1 ;;
    esac
    appsec_audit_tool show "$file" || return 1
    if [[ "$lapi_supported" != true ]]; then
        log_warn '当前安装未确认支持 LAPI 故障策略；上方 LAPI 值仅为配置/兼容默认，不能证明模块会执行。'
        if [[ -n "$lapi" ]]; then log_err '未确认 LAPI 故障拒绝能力，未修改策略。'; return 1; fi
    fi
    log_info '新装托管容器默认 AppSec/LAPI 均 deny；此操作保留未选择的已有策略。HTTP2/HTTP3 无 Content-Length 正文可能无法分析。'
    log_warn 'true 会拒绝不可分析正文，deny 会拒绝 AppSec 故障请求；请评估正常业务与可用性。留空保留配置。'
    log_warn '未升级的 OpenResty Bouncer 1.2.3 故障拒绝页可能返回 HTTP 200；本工具受管模块升级已修正，仍需核对后端是否收到请求。'
    [[ -n "$body" ]] || prompt body 'APPSEC_DROP_UNREADABLE_BODY [true/false，留空取消]: ' || return 0
    [[ -n "$body" ]] || return 0
    [[ -n "$failure" ]] || prompt failure 'APPSEC_FAILURE_ACTION [deny/passthrough，留空取消]: ' || return 0
    [[ -n "$failure" ]] || return 0
    if [[ "$lapi_supported" == true && -z "$lapi" ]]; then
        prompt lapi 'LAPI_FAILURE_ACTION [deny/passthrough，留空保留]: ' || return 0
    fi
    local policy_args=("$body" "$failure")
    [[ -z "$lapi" ]] || policy_args+=("$lapi")
    appsec_guard_config "$file" && require_commands "$service" || return 1
    confirm '应用明确选择的正文/故障策略并校验重载？' || return 0
    local committed=false changed=false
    stage=$(mktemp) || return 1
    # shellcheck disable=SC2329 # invoked by EXIT trap
    policy_change_exit() {
        local status=$?
        trap - EXIT INT TERM
        if [[ "$changed" == true && "$committed" != true ]]; then
            if ! restore_config_change || ! nginx_reload_verified "$service" "$container" ||
                { [[ "$managed" == true ]] && ! appsec_managed_hooks "$name" "$container" "$mounts"; }; then
                log_err '策略恢复不完整；修改前备份已保留，请人工核对配置、安装记录及 Nginx 运行状态。'
            fi
            [[ "$status" != 0 ]] || status=1
        fi
        rm -f -- "$stage"
        exit "$status"
    }
    trap policy_change_exit EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    cp -- "$file" "$stage" || return 1
    appsec_audit_tool policy "$stage" "${policy_args[@]}" || return 1
    if [[ "$managed" == true ]]; then
        begin_config_change "$file" "$WEB_INSTALLS" || return 1
    else begin_config_change "$file" || return 1
    fi
    changed=true
    cp -- "$stage" "$file" || return 1
    if [[ "$managed" == true ]]; then
        appsec_audit_tool record-policy "$WEB_INSTALLS" "$name" "$file" || return 1
    fi
    nginx_reload_verified "$service" "$container" || return 1
    if [[ "$managed" == true ]]; then
        appsec_managed_hooks "$name" "$container" "$mounts" || return 1
    fi
    appsec_audit_tool show "$file" || return 1
    committed=true
    log_succ '正文及 AppSec/LAPI 故障策略已按选择配置。请从外部设备补测正常业务、HTTP2 正文和两端故障行为。'
)

appsec_default_listener_ready() {
    ss -H -lnt | awk '$4 == "127.0.0.1:7422" {found=1} END {exit !found}'
}

appsec_containers() {
    local containers id image name scope="${CROWDBASTION_FLOW_TARGET:-}" selected_seen=false
    if ! command -v docker >/dev/null 2>&1; then
        [[ "$scope" != docker:* ]] || { log_err 'Docker 不可用，无法核验所选容器。'; return 1; }
        return 0
    fi
    containers=$(docker ps --format '{{.ID}} {{.Image}} {{.Names}}') || { log_warn 'Docker 不可用，容器接入检查未完成。'; return 1; }
    while read -r id image name; do
        [[ -n "$id" ]] || continue
        if [[ "$scope" == docker:* ]]; then
            [[ "$scope" == "docker:$id"* ]] || continue
            selected_seen=true
            docker exec "$id" nginx -T >/dev/null 2>&1 || { log_err '所选容器有效配置不可读，无法接入。'; return 1; }
            printf '%s %s %s\n' "$id" "$image" "$name"
            continue
        fi
        case "$image" in
            *nginx*|*openresty*) printf '%s %s %s\n' "$id" "$image" "$name" ;;
        esac
    done <<< "$containers"
    if [[ "$scope" == docker:* && "$selected_seen" != true ]]; then
        log_err '未找到选定的运行容器，请重新检查并选择。'; return 1
    fi
    return 0
}

diagnose_appsec_containers() {
    local containers id image name network effective hooks mounts result=0
    containers=$(appsec_containers) || return 1
    while read -r id image name; do
        [[ -z "$id" ]] && continue
        log_info "Web 容器：${name}（${id}，${image}）"
        network=$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$id") || return 1
        if [[ "$network" == host ]]; then
            log_info 'host 网络：容器可通过 127.0.0.1:7422 连接宿主机 AppSec。'
        else
            diagnose_docker_transport "$id" "$name" "$network" || result=1
        fi
        if ! effective=$(docker exec "$id" nginx -T 2>&1); then
            log_warn '容器 nginx -T 失败，未能核验网站请求处理组件。'
            continue
        fi
        hooks=$(printf '%s' "$effective" | yaml_tool appsec-web-hooks) || return 1
        if [[ "$hooks" != *crowdsec* && -f "$WEB_INSTALLS" ]]; then
            mounts=$(docker inspect --format '{{json .Mounts}}' "$id") || return 1
            if web_tool active-hooks "$WEB_INSTALLS" "$name" <(printf '%s' "$mounts") <(printf '%s' "$effective") >/dev/null 2>&1; then hooks+=crowdsec; fi
        fi
        [[ "$hooks" == *1pwaf* ]] && log_warn '检测到 1Panel WAF 的 Lua 接入；安装 CrowdSec 时需合并请求处理逻辑，保留现有 WAF。'
        if [[ "$hooks" == *crowdsec* ]]; then
            local target file native_targets
            local targets=()
            mounts=$(docker inspect --format '{{json .Mounts}}' "$id") || return 1
            native_targets=$(web_tool targets "$WEB_INSTALLS" "$name") || return 1
            while IFS= read -r target; do [[ -z "$target" ]] || targets+=("$target"); done <<< "$native_targets"
            targets+=("${CS_DIR}/bouncers/crowdsec-openresty-bouncer.conf" "${CS_DIR}/bouncers/crowdsec-nginx-bouncer.conf")
            for target in "${targets[@]}"; do
                file=$(printf '%s' "$mounts" | yaml_tool docker-bouncer-path "$target" 2>/dev/null) || continue
                appsec_audit_tool show "$file" || return 1
                appsec_guard_config "$file" "$id" "$target" || return 1
                break
            done
            log_info '配置中发现 CrowdSec 请求处理调用；仍需用实际网站请求确认路由和 AppSec 计数。'
        else
            log_warn '缺少 CrowdSec Web Bouncer 请求处理调用；仅配置 AppSec 引擎不会增加网站请求计数。'
            log_info '官方安装与接入文档：https://docs.crowdsec.net/u/bouncers/openresty/'
        fi
    done <<< "$containers"
    return "$result"
}

link_docker_appsec() (
    local containers id image name selected='' network effective hooks target file mounts stage=''
    containers=$(appsec_containers) || return 1
    [[ -n "$containers" ]] || { log_err '没有检测到运行中的 Nginx/OpenResty 容器。'; return 1; }
    printf '%s\n' "$containers"
    if [[ "${CROWDBASTION_FLOW_TARGET:-}" == docker:* ]]; then selected=${CROWDBASTION_FLOW_TARGET#docker:}
    else prompt selected '输入上面容器 ID 或名称（留空取消）: ' || return 0; fi
    [[ -n "$selected" ]] || return 0
    while read -r id image name; do
        if [[ "$selected" == "$id" || "$selected" == "$name" || ( "${CROWDBASTION_FLOW_TARGET:-}" == docker:* && "$selected" == "$id"* ) ]]; then selected="$id"; break; fi
    done <<< "$containers"
    [[ "$selected" == "$id" ]] || { log_err '请选择列表中的容器。'; return 1; }
    network=$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$selected") || return 1
    local work appsec_url='http://127.0.0.1:7422' transport_args=()
    work=$(mktemp -d) || return 1
    local changed=false committed=false
    docker_link_exit() {
        local status=$?
        trap - EXIT INT TERM
        if [[ "$changed" == true && "$committed" != true ]]; then
            if ! restore_config_change || ! nginx_reload_verified docker "$selected"; then
                log_err '容器接入回滚未完成，修改前备份已保留，请核对网站运行配置。'
            fi
            [[ "$status" != 0 ]] || status=1
        fi
        rm -rf -- "$work"
        exit "$status"
    }
    trap docker_link_exit EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    if [[ "$network" != host ]]; then
        require_commands ss || return 1
        transport_current "$selected" "$name" "$work" || return 1
        appsec_url=$(web_tool get "$work/transport" appsec_url) || return 1
        transport_args=("$work/transport")
    fi
    effective=$(docker exec "$selected" nginx -T 2>&1) || { log_err '容器 nginx -T 失败，未修改接入。'; return 1; }
    hooks=$(printf '%s' "$effective" | yaml_tool appsec-web-hooks) || return 1
    mounts=$(docker inspect --format '{{json .Mounts}}' "$selected") || return 1
    if [[ "$hooks" != *crowdsec* ]] && web_tool active-hooks "$WEB_INSTALLS" "$name" <(printf '%s' "$mounts") <(printf '%s' "$effective") >/dev/null 2>&1; then hooks+=crowdsec; fi
    [[ "$hooks" == *crowdsec* ]] || { log_err '缺少 CrowdSec Web Bouncer 请求处理调用，请先安装并在网站中启用；现有 1Panel WAF 保留。'; return 1; }
    file=''
    local native_targets=''
    native_targets=$(web_tool targets "$WEB_INSTALLS" "$name") || return 1
    local targets=()
    while IFS= read -r target; do [[ -n "$target" ]] && targets+=("$target"); done <<< "$native_targets"
    targets+=("${CS_DIR}/bouncers/crowdsec-openresty-bouncer.conf" "${CS_DIR}/bouncers/crowdsec-nginx-bouncer.conf")
    for target in "${targets[@]}"; do
        if file=$(printf '%s' "$mounts" | yaml_tool docker-bouncer-path "$target" 2>/dev/null); then break; fi
        file=''
    done
    [[ -n "$file" ]] || { log_err '未找到持久化挂载的官方 Web Bouncer 配置；请先按官方文档安装并持久化配置。'; return 1; }
    if [[ "$network" != host ]]; then
        transport_tool config-api "$file" "$work/transport" && transport_tool probe-settings "$file" "$work/transport" "$work/probe" || return 1
        if ! docker exec -i "$selected" curl -fsS --noproxy '*' --connect-timeout 3 --max-time 8 --config - < "$work/probe" > "$work/response" 2>/dev/null ||
            ! transport_tool probe-response "$work/response"; then log_err '已有 Bouncer 无法通过私有 LAPI 认证，未修改接入。'; return 1; fi
    fi
    if [[ -f "$APPSEC_LINKS" ]] && yaml_tool link-owned "$file" "$APPSEC_LINKS" >/dev/null 2>&1; then
        log_err '该配置已有宿主机接入记录，请先停用原接入。'
        return 1
    fi
    appsec_guard_config "$file" "$selected" "$target" || return 1
    confirm "将容器 ${name} 的已有 Web Bouncer 接入 AppSec，并校验、重载？" || return 0
    stage="$work/staged"
    if ! yaml_tool stage-web-bouncer "$file" "$appsec_url" "$stage"; then return 1; fi
    begin_config_change "$file" "$APPSEC_DOCKER_LINKS" || { rm -f -- "$stage"; return 1; }
    changed=true
    yaml_tool link-docker-bouncer "$file" "$APPSEC_DOCKER_LINKS" "$selected" "$target" "$name" "$appsec_url" "${transport_args[@]}" &&
        cp -- "$stage" "$file" && chmod 600 "$file" && docker exec "$selected" nginx -t || return 1
    if ! config_change_needed; then
        committed=true
        log_info '容器接入配置未变化，跳过重载。'
        return 0
    fi
    nginx_reload_verified docker "$selected" || return 1
    committed=true
    log_succ '容器内已有 Web Bouncer 的 AppSec 地址已配置并重载；请验证实际网站请求和指标。'
)

setup_appsec() (
    CORE_CONFIG_TRACKING=true
    CORE_CONFIG_PENDING=false
    trap hub_workflow_exit EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    require_core && require_yaml && require_commands ss || return 1
    APPSEC_FILE=$(yaml_tool appsec-file "$CS_DIR") || return 1
    local external
    external=$(yaml_tool appsec-existing "$CS_DIR" "$APPSEC_FILE") || return 1
    if [[ -n "$external" ]]; then
        log_warn "已有外部 AppSec 配置，避免重复监听，未改写: ${external}"
        diagnose_appsec_containers || return 1
        return 0
    fi
    log_info '启用官方 AppSec 数据源；Firewall Bouncer 不支持转发 HTTP 请求。'
    install_collections crowdsecurity/appsec-virtual-patching crowdsecurity/appsec-generic-rules || return $?
    begin_config_change "$APPSEC_FILE" || return 1
    mkdir -p "$(dirname "$APPSEC_FILE")" || return 1
    if ! yaml_tool appsec "$APPSEC_FILE"; then restore_config_change; return 1; fi
    apply_core_config || return 1
    local attempt
    for ((attempt=0; attempt<10; attempt++)); do
        appsec_default_listener_ready && break
        sleep 1
    done
    if ! appsec_default_listener_ready; then
        log_err 'AppSec 配置已写入，但 127.0.0.1:7422 未监听；请检查 journalctl -u crowdsec 和 /var/log/crowdsec.log。网站尚未接入。'
        return 1
    fi
    log_info 'AppSec 配置已校验，127.0.0.1:7422 存在监听；网站接入仍需 Web Bouncer。'
    [[ "${1:-}" == engine-only ]] && return 0
    local choice service file
    diagnose_appsec_containers || return 1
    [[ -f "${CS_DIR}/bouncers/crowdsec-nginx-bouncer.conf" ]] && command -v nginx >/dev/null 2>&1 && printf '1. 接入宿主机 Nginx 已有的网站拦截组件\n'
    [[ -f "${CS_DIR}/bouncers/crowdsec-openresty-bouncer.conf" ]] && command -v openresty >/dev/null 2>&1 && printf '2. 接入宿主机 OpenResty 已有的网站拦截组件\n'
    printf '3. 接入 Docker 已有的网站拦截组件（需已确认网络可达）\n4. 为 Docker 或宿主机网站安装拦截组件\n0. 仅配置引擎，稍后接入网站\n'
    prompt choice '请选择可用接入项（0 结束）: ' || return 0
    case "$choice" in
        1) service=nginx ;;
        2) service=openresty ;;
        3) link_docker_appsec; return $? ;;
        4) install_web_bouncer; return $? ;;
        0|'')
            log_warn '仅完成引擎配置；网站请求尚未验证，AppSec 计数可为零。'
            return 0 ;;
        *) log_err '无效选项，引擎已配置但 Web Bouncer 未接入。'; return 1 ;;
    esac
    file="${CS_DIR}/bouncers/crowdsec-${service}-bouncer.conf"
    [[ -f "$file" ]] || { log_err "未安装对应 Web Bouncer: ${file}；引擎已配置，网站尚未接入。"; return 1; }
    install_host_web_bouncer "$service" selected
)

check_appsec_status() {
    if [[ "${1:-}" != offline ]]; then require_core || return 1; fi
    require_yaml || return 1
    local addresses address sockets result=0
    addresses=$(yaml_tool appsec-listeners "$CS_DIR") || {
        health_event appsec unknown
        log_err '无法读取有效 AppSec 数据源，健康状态无法确认。'
        return 1
    }
    if [[ -z "$addresses" ]]; then
        if [[ "${1:-}" == optional || "${1:-}" == offline ]]; then
            health_event appsec optional
            log_info 'AppSec: 未部署（可选）。'
            return 0
        fi
        log_err '没有启用的 AppSec 数据源；请先运行 --install-appsec。'
        result=1
    else
        health_expect appsec
        require_commands ss || return 1
        sockets=$(ss -H -lnt) || { log_err '无法读取 AppSec 监听状态。'; return 1; }
        while read -r address; do
            if awk -v address="$address" '$4 == address {found=1} END {exit !found}' <<< "$sockets"; then
                log_info "AppSec 配置地址存在监听：${address}。"
            else
                log_warn "AppSec 配置地址未监听：${address}。"
                health_event appsec fault
                result=1
            fi
        done <<< "$addresses"
    fi
    if [[ "${1:-}" != offline ]]; then
        diagnose_appsec_containers || result=1
        cscli appsec-configs list && cscli metrics show appsec || return 1
    else
        log_info '[尚未验证] 仅检查已部署 AppSec 的配置与监听；请求处理指标由检测中心核验。'
    fi
    local file
    for file in "${CS_DIR}/bouncers/crowdsec-nginx-bouncer.conf" "${CS_DIR}/bouncers/crowdsec-openresty-bouncer.conf"; do
        [[ ! -f "$file" ]] || appsec_audit_tool show "$file" || result=1
    done
    log_info '确认 Processed/Blocked 随测试请求变化，不能仅凭 HTTP 403 判断 WAF 生效。'
    [[ "$result" == 0 && -n "$addresses" ]] && health_event appsec ok
    return "$result"
}

verify_appsec() (
    require_core && require_yaml && require_commands curl || return 1
    local target='' marker probe metrics_url work http verdict result attempt observation="${1:-}" flow_snapshot="${2:-}" flow_target="${3:-}"
    prompt target '输入你管理的网站根地址（如 https://example.com，留空取消）: ' || return 0
    [[ -z "$target" ]] && return 0
    appsec_audit_tool validate-url "$target" || return 1
    [[ -z "$observation" ]] || flow_tool check-test-url "$flow_snapshot" "$flow_target" "$target" || return 1
    marker=$(python3 -c 'import secrets; print(secrets.token_hex(12))') || return 1
    probe="${target%/}/.env?crowdsec_1key_probe=${marker}"
    log_warn '该操作从本机发送 /.env 验证请求；localhost、回环地址或经公网绕回本机的请求可能产生 Self-Report 告警。'
    log_info "优先从另一台设备 GET ${probe}；记录 HTTP 状态、访客 IP、时间和网站日志中的唯一标识 ${marker}。"
    log_info '健康检查使用正常页面或专用 /healthz，避免定时请求攻击路径。'
    confirm '仍从当前主机发送这次 AppSec 验证请求？' || return 0
    work=$(mktemp -d) || return 1
    trap 'rm -rf -- "$work"' EXIT
    metrics_url=$(python3 "${SCRIPT_DIR}/lib/crowdsec_detection_diagnose.py" metrics-url "${CS_DIR}/config.yaml" 2>/dev/null) || metrics_url=''
    cscli metrics show appsec || return 1
    : > "$work/before"
    : > "$work/after"
    if [[ -n "$metrics_url" ]] && curl -fsS --max-time 5 "$metrics_url" > "$work/raw"; then
        appsec_audit_tool snapshot "$work/raw" > "$work/before" || : > "$work/before"
    fi
    if ! http=$(curl -sS --max-time 15 -o /dev/null -w '%{http_code}' "$probe"); then
        log_err 'failed / 失败：验证请求传输失败。'
        return 1
    fi
    for attempt in 1 2 3; do
        if [[ -n "$metrics_url" ]] && curl -fsS --max-time 5 "$metrics_url" > "$work/raw"; then
            appsec_audit_tool snapshot "$work/raw" > "$work/after" || : > "$work/after"
        fi
        verdict=$(appsec_audit_tool verdict "$http" "$work/before" "$work/after")
        result=$?
        [[ "$verdict" == passed ]] && break
        [[ "$attempt" == 3 ]] || sleep 1
    done
    cscli metrics show appsec || return 1
    log_info "HTTP=${http}；唯一请求标识=${marker}"
    case "$verdict" in
        passed)
            log_info 'passed / 通过（辅助证据）：HTTP 403，Processed、Blocked 与 crowdsecurity/vpatch-env-access 规则命中均增长。'
            if [[ -n "$observation" ]]; then
                flow_tool write-observation "$observation" web_auxiliary "$flow_target" "$target" "$marker" || return 1
            fi ;;
        failed) log_err 'failed / 失败：测试未阻断，且 AppSec 请求/阻断/规则计数没有增长。' ;;
        *) log_warn 'inconclusive / 无法判断：HTTP 与 AppSec 请求/阻断/规则证据不足、指标不可读或发生重置。' ;;
    esac
    log_warn '累计指标可能包含同时发生的其他流量，不能单独证明这一次请求经过 AppSec；请在访问日志关联唯一标识、外部访客 IP，并核对具体规则日志。403 也可能来自原有 WAF。'
    return "$result"
)

rollback_appsec_runtime() {
    APPSEC_FILES_RESTORED=false
    restore_config_change || return 1
    APPSEC_FILES_RESTORED=true
    local target mode=host failed=false
    for target in "$@"; do
        if [[ "$target" == -- ]]; then
            mode=docker
        elif [[ "$mode" == host ]]; then
            nginx_reload_verified "$target" || { log_warn "恢复配置后 ${target} 重载失败。"; failed=true; }
        elif ! nginx_reload_verified docker "$target"; then
            log_warn "恢复配置后容器 ${target} 重载失败。"
            failed=true
        fi
    done
    [[ "$failed" != true ]]
}

disable_appsec() (
    require_core && require_yaml || return 1
    APPSEC_FILE=$(yaml_tool appsec-file "$CS_DIR") || return 1
    if [[ ! -f "$APPSEC_FILE" ]]; then log_info '本工具未配置 AppSec，外部接入保留。'; return 0; fi
    confirm '停用本工具配置的 AppSec？外部数据源和规则集合保留。' || return 0
    local files=("$APPSEC_FILE" "$APPSEC_LINKS") file service
    local reloaded=()
    local docker_links='' container web_target resolved mounts running stage=''
    local docker_reloaded=()
    if [[ -f "$APPSEC_DOCKER_LINKS" ]]; then
        require_commands docker || return 1
        docker_links=$(yaml_tool docker-appsec-links "$APPSEC_DOCKER_LINKS") || return 1
        while IFS=$'\t' read -r container file web_target; do
            [[ -z "$container" ]] && continue
            running=$(docker inspect --format '{{.State.Running}}' "$container") || return 1
            [[ "$running" == true ]] || { log_err '管理的 Web 容器未运行；请先恢复容器再停用接入。'; return 1; }
            running=$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$container") || return 1
            if [[ "$running" != host ]]; then
                (
                    local check_stage
                    check_stage=$(mktemp -d) || exit 1
                    trap 'rm -rf -- "$check_stage"' EXIT
                    transport_inspect "$container" "$check_stage" && transport_tool check-link "$APPSEC_DOCKER_LINKS" "$file" "$check_stage/inspection" "$check_stage/networks"
                ) || return 1
            elif yaml_tool docker-link-private "$file" "$APPSEC_DOCKER_LINKS" >/dev/null 2>&1; then
                log_err '原 bridge 接入网络已变化，未停用引擎。'; return 1
            fi
            mounts=$(docker inspect --format '{{json .Mounts}}' "$container") || return 1
            resolved=$(printf '%s' "$mounts" | yaml_tool docker-bouncer-path "$web_target") || return 1
            [[ "$resolved" == "$file" ]] || { log_err '容器配置挂载已变化，请先核对接入；未停用引擎。'; return 1; }
            yaml_tool docker-link-current "$file" "$APPSEC_DOCKER_LINKS" || return 1
            appsec_guard_config "$file" "$container" "$web_target" || return 1
            files+=("$file")
        done <<< "$docker_links"
        files+=("$APPSEC_DOCKER_LINKS")
    fi
    for file in "${CS_DIR}/bouncers/crowdsec-nginx-bouncer.conf" "${CS_DIR}/bouncers/crowdsec-openresty-bouncer.conf"; do
        if [[ -f "$file" && -f "$APPSEC_LINKS" ]] && yaml_tool link-owned "$file" "$APPSEC_LINKS" >/dev/null 2>&1; then appsec_guard_config "$file" || return 1; files+=("$file"); fi
    done
    local committed=false core_apply_started=false APPSEC_FILES_RESTORED=false
    # shellcheck disable=SC2034 # dynamically scoped manager transaction callbacks
    local CORE_CONFIG_TRACKING=false CORE_CONFIG_PENDING=false
    begin_config_change "${files[@]}" || return 1
    appsec_disable_exit() {
        local status=$?
        trap - EXIT INT TERM
        if [[ "$committed" != true ]]; then
            rollback_appsec_runtime "${reloaded[@]}" -- "${docker_reloaded[@]}" ||
                log_err 'AppSec 恢复未完成，修改前备份已保留，请检查网站与核心状态。'
            if [[ "$core_apply_started" == true && "$APPSEC_FILES_RESTORED" == true ]]; then
                if ! crowdsec -t || ! systemctl restart crowdsec || ! systemctl is-active --quiet crowdsec; then
                    log_err '恢复后的 AppSec 核心加载失败，请检查修改前备份。'
                fi
            fi
            [[ "$status" != 0 ]] || status=1
        fi
        [[ -z "$stage" ]] || rm -rf -- "$stage"
        exit "$status"
    }
    trap appsec_disable_exit EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    for file in "${CS_DIR}/bouncers/crowdsec-nginx-bouncer.conf" "${CS_DIR}/bouncers/crowdsec-openresty-bouncer.conf"; do
        if [[ ! -f "$file" || ! -f "$APPSEC_LINKS" ]] || ! yaml_tool link-owned "$file" "$APPSEC_LINKS" >/dev/null 2>&1; then continue; fi
        if grep -Fxq 'APPSEC_URL=http://127.0.0.1:7422' "$file"; then
            service=nginx
            [[ "$file" == *openresty* ]] && service=openresty
            reloaded+=("$service")
            yaml_tool unlink-web-bouncer "$file" "$APPSEC_LINKS" && nginx_reload_verified "$service" || return 1
        fi
    done
    while IFS=$'\t' read -r container file web_target; do
        [[ -z "$container" ]] && continue
        stage=$(mktemp) || return 1
        docker_reloaded+=("$container")
        yaml_tool restore-docker-bouncer "$file" "$APPSEC_DOCKER_LINKS" "$stage" &&
            cp -- "$stage" "$file" && nginx_reload_verified docker "$container" || return 1
        rm -f -- "$stage"
    done <<< "$docker_links"
    if [[ -f "$APPSEC_DOCKER_LINKS" ]]; then rm -f -- "$APPSEC_DOCKER_LINKS" || return 1; fi
    rm -f "$APPSEC_FILE" || return 1
    core_apply_started=true
    apply_core_config || return 1
    committed=true
    log_succ '本工具 AppSec 数据源及记录过的 Web Bouncer 地址已恢复；未管理的容器或外部代理请同步停用请求转发。'
)
