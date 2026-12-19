#!/usr/bin/env bash
# WebUI 管理块：容器部署、凭据轮换与卸载；仅由主脚本 source。

valid_port() {
    [[ "$1" =~ ^[0-9]{1,5}$ ]] && ((10#$1 >= 1 && 10#$1 <= 65535))
}

webui_owned() {
    [[ -f "${WEBUI_DIR}/.crowdsec-1key-managed" ]] || [[ -f "${WEBUI_DIR}/data/webui_api_credentials.yaml" ]]
}

webui_lapi_status() {
    local temporary result=0
    [[ -f "${WEBUI_DIR}/data/webui_api_credentials.yaml" ]] || return 1
    temporary=$(mktemp) || return 1
    if ! yaml_tool credentials-config "${CS_DIR}/config.yaml" "${WEBUI_DIR}/data/webui_api_credentials.yaml" "$temporary"; then
        rm -f "$temporary"
        return 1
    fi
    cscli -c "$temporary" lapi status || result=1
    rm -f "$temporary"
    return "$result"
}

webui_compose_up() {
    local override='' result=0
    local compose_args=(-f "${WEBUI_DIR}/docker-compose.yml")
    local up_args=(up -d)
    if [[ -n "${1:-}" ]]; then
        override=$(mktemp) || return 1
        yaml_tool compose-image "$override" "$1" || { rm -f "$override"; return 1; }
        compose_args+=(-f "$override")
        up_args+=(--pull never)
    fi
    if docker compose version >/dev/null 2>&1; then
        docker compose "${compose_args[@]}" "${up_args[@]}" || result=1
    elif command -v docker-compose >/dev/null 2>&1; then
        # Legacy Compose has no --pull never; a local image ID still pins rollback.
        docker-compose "${compose_args[@]}" up -d || result=1
    else
        log_err '需要 Docker Compose 插件才能可靠部署和更新。'
        result=1
    fi
    [[ -n "$override" ]] && rm -f "$override"
    return "$result"
}

rollback_webui() {
    local created="$1" machine="$2" previous="$3" previous_image="${4:-}"
    local core_changed=false
    config_change_needed && core_changed=true
    restore_config_change || return 1
    if [[ "$previous" == true && -f "${WEBUI_DIR}/docker-compose.yml" ]]; then
        if ! webui_compose_up "$previous_image"; then log_err '旧 WebUI 容器自动恢复失败，请使用备份配置手动恢复。'; fi
    elif [[ "$created" == true ]]; then
        docker rm -f crowdsec-web-ui >/dev/null 2>&1 || true
    fi
    if [[ "$created" == true ]]; then cscli machines delete -- "$machine" || log_warn '新建 Machine 注销失败，请手动核验。'; fi
    if [[ "$core_changed" == true ]]; then
        if ! crowdsec -t || ! systemctl restart crowdsec; then log_err 'WebUI 回滚后核心恢复失败。'; fi
    fi
}

deploy_web_ui() (
    require_core && require_yaml && require_commands docker curl ss || return 1
    if ! systemctl is-active --quiet crowdsec || ! cscli lapi status; then log_err 'CrowdSec/LAPI 尚未就绪。'; return 1; fi
    local port=3000 url machine password host host_creds created=false creds compose previous=false previous_image='' old_machine='' rotation="${1:-}"
    local changed=false committed=false
    webui_deploy_exit() {
        local result=$?
        trap - EXIT INT TERM
        if [[ "$changed" == true && "$committed" != true ]]; then
            rollback_webui "$created" "${machine:-}" "$previous" "$previous_image"
        fi
        exit "$result"
    }
    trap webui_deploy_exit EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    prompt port 'WebUI 端口 [3000]: ' || return 1
    port="${port:-3000}"
    valid_port "$port" || { log_err '端口必须在 1–65535 之间。'; return 1; }
    if ss -H -ltn "sport = :${port}" 2>/dev/null | grep -q .; then
        if ! webui_owned || ! webui_owns_port "$port"; then log_err '端口被其他进程占用，请更换端口。'; return 1; fi
    fi
    if docker container inspect crowdsec-web-ui >/dev/null 2>&1 && ! webui_owned; then
        log_err '已有同名容器但缺少本工具凭据，请先检查其归属。'
        return 1
    fi
    log_warn '此上游镜像的 host 网络监听所有接口，无法配置 loopback 绑定；首次管理员注册也会暴露。'
    log_warn '请先用现有防火墙限制此端口，并配置 HTTPS 反向代理。SSH 隧道本身不会隐藏公网端口。'
    confirm '已完成上述访问限制，继续启用此 WebUI 监听端口？' || return 0
    log_info '正在拉取 WebUI 镜像，失败时保留已有容器和凭据。'
    if [[ "$rotation" != rotate && -f "${WEBUI_DIR}/data/webui_api_credentials.yaml" ]] && ! webui_lapi_status; then
        log_err 'WebUI 独立凭据无法登录 LAPI，已保留现有部署。请检查后重新注册。'
        return 1
    fi
    previous_image=$(docker inspect --format '{{.Image}}' crowdsec-web-ui 2>/dev/null) || previous_image=''
    [[ "$previous_image" =~ ^sha256:[a-f0-9]{64}$ ]] || previous_image=''
    docker pull "$WEBUI_IMAGE" || return 1
    local image_metadata pinned_image metrics_url
    image_metadata=$(mktemp) || return 1
    if ! docker image inspect --format '{{json .RepoDigests}}' "$WEBUI_IMAGE" > "$image_metadata" || ! pinned_image=$(maintenance_tool webui-image "$image_metadata"); then rm -f -- "$image_metadata"; return 1; fi
    rm -f -- "$image_metadata"
    log_info "目标镜像固定为：${pinned_image}；旧镜像：${previous_image:-无}"
    host_creds=$(yaml_tool client-credentials-path "${CS_DIR}/config.yaml") || return 1
    url=$(yaml_tool get "$host_creds" url) || return 1
    host=$(yaml_tool get "$host_creds" login) || return 1
    creds="${WEBUI_DIR}/data/webui_api_credentials.yaml"
    compose="${WEBUI_DIR}/docker-compose.yml"
    mkdir -p "${WEBUI_DIR}/data" || return 1
    chmod 700 "$WEBUI_DIR" "${WEBUI_DIR}/data" || return 1
    [[ -f "$compose" ]] && previous=true
    begin_config_change "$creds" "$compose" "${CS_DIR}/config.yaml" "${CS_DIR}/config.yaml.local" || return 1
    changed=true
    if [[ -f "$creds" ]]; then
        old_machine=$(yaml_tool get "$creds" login) || return 1
        [[ "$old_machine" != "$host" ]] || { log_err 'WebUI 使用了宿主机凭据，已停止部署。'; return 1; }
    fi
    if [[ -f "$creds" && "$rotation" != rotate ]]; then
        if ! machine=$(yaml_tool get "$creds" login) || ! password=$(yaml_tool get "$creds" password); then restore_config_change; return 1; fi
        [[ "$machine" != "$host" ]] || { log_err 'WebUI 凭据与宿主机相同，已停止部署。'; return 1; }
    else
        machine="webui-1key-$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
        if ! cscli machines add "$machine" --auto -f "$creds" --url "$url"; then
            restore_config_change
            return 1
        fi
        created=true
        password=$(yaml_tool get "$creds" password) || return 1
    fi
    chmod 600 "$creds" || return 1
    metrics_url=$(maintenance_tool metrics-url "${CS_DIR}/config.yaml") || return 1
    if ! enable_prometheus_metrics || ! printf '%s' "$password" | yaml_tool compose "$compose" "$WEBUI_DIR" "$url" "$machine" - "$port" "$pinned_image" "$metrics_url"; then
        return 1
    fi
    if ! apply_core_config; then
        return 1
    fi
    local result=0
    webui_compose_up || result=1
    if [[ "$result" -ne 0 ]]; then
        log_err 'WebUI 部署失败，已尝试恢复配置和旧容器，请核验其状态。'
        return 1
    fi
    if ! webui_ready "$port"; then
        log_err 'WebUI 容器未运行，请查看 docker logs crowdsec-web-ui。'
        return 1
    fi
    touch "${WEBUI_DIR}/.crowdsec-1key-managed" || return 1
    committed=true
    if [[ "$rotation" == rotate && -n "$old_machine" && "$old_machine" != "$machine" ]]; then
        cscli machines delete -- "$old_machine" || log_warn "新 WebUI 已运行，但旧 Machine ${old_machine} 注销失败，请人工核验。"
    fi
    log_succ "WebUI 容器健康、HTTP 与 LAPI 均已就绪，访问 http://服务器地址:${port}。"
    log_warn '按上游镜像实际认证功能配置访问保护；建议通过 HTTPS 反向代理访问。'
)

uninstall_web_ui() {
    confirm '删除本工具 WebUI 容器、持久化目录及其独立 Machine？' || return 0
    webui_owned || { log_err '未找到本工具管理的 WebUI。'; return 1; }
    local machine='' host='' credentials
    if [[ -f "${WEBUI_DIR}/data/webui_api_credentials.yaml" ]]; then
        machine=$(yaml_tool get "${WEBUI_DIR}/data/webui_api_credentials.yaml" login) || return 1
        credentials=$(yaml_tool client-credentials-path "${CS_DIR}/config.yaml") || return 1
        host=$(yaml_tool get "$credentials" login) || return 1
        [[ "$machine" != "$host" ]] || { log_err '检测到宿主机凭据，已停止卸载。'; return 1; }
    fi
    if command -v docker >/dev/null 2>&1 && docker container inspect crowdsec-web-ui >/dev/null 2>&1; then
        docker rm -f crowdsec-web-ui || return 1
    fi
    if [[ -n "$machine" ]]; then cscli machines delete -- "$machine" || return 1; fi
    rm -rf -- "$WEBUI_DIR" || return 1
    log_succ '本工具 WebUI 已删除；其他 Machine 和容器未受影响。'
}

reset_webui_credentials() {
    require_core && require_yaml || return 1
    webui_owned || { log_err '请先部署 WebUI。'; return 1; }
    log_info '检查 WebUI 的独立 Machine 登录；失效时先修复账号，不能以宿主机登录成功代替。'
    local result=0
    webui_lapi_status || result=1
    if confirm '轮换 WebUI 独立凭据并更新容器？'; then deploy_web_ui rotate; else return "$result"; fi
}

manage_web_ui() {
    local choice
    while true; do
        printf '\n网页管理面板\n1. 安装或更新管理面板\n2. 卸载本工具的管理面板\n3. 查看容器日志\n4. 检查或更换登录凭据\n5. 查看节点，选择不再使用的节点并注销\n0. 返回\n'
        prompt choice '请选择 [0-5]: ' || return 0
        case "$choice" in
            1) deploy_web_ui ;;
            2) uninstall_web_ui ;;
            3) require_commands docker && docker logs --tail 100 crowdsec-web-ui ;;
            4) reset_webui_credentials ;;
            5) check_and_clean_redundant_instances ;;
            0) return 0 ;;
            *) log_warn '无效选项。'; continue ;;
        esac
        pause
    done
}
