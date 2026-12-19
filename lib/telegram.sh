#!/usr/bin/env bash
# Telegram 官方通知配置、测试、状态检查与停用。

resolve_telegram_paths() {
    local resolved
    resolved=$(yaml_tool notification-paths "$CS_DIR") || return 1
    TG_NOTIF_FILE="${resolved%%$'\n'*}"
    PROFILES_FILE="${resolved#*$'\n'}"
    TG_PROFILE_PATHS=("$PROFILES_FILE")
    if [[ -f "${PROFILES_FILE}.local" ]]; then TG_PROFILE_PATHS=("${PROFILES_FILE}.local" "$PROFILES_FILE"); fi
}

update_telegram_profiles() {
    local operation="$1" path
    shift
    for path in "${TG_PROFILE_PATHS[@]}"; do
        log_info "通知路由 ${operation}: ${path}（按 local 优先顺序；只覆盖匹配该 profile 的告警）"
        yaml_tool profiles "$path" "$operation" "$@" || return 1
    done
}


setup_telegram_notification() {
    require_core && require_yaml || return 1
    resolve_telegram_paths || return 1
    local smart_status=0
    notify_tool enabled "$CS_DIR" || smart_status=$?
    if [[ "$smart_status" == 0 ]]; then
        log_err '当前启用了分级通知；请先在 TG 菜单第 6 项恢复原通知模式，再修改通知目标。'; return 1
    elif [[ "$smart_status" != 2 ]]; then return 1; fi
    local token='' chat='' endpoint='' routes
    local delivery="${1:-preserve}" choice
    local -a replaced_routes=()
    prompt token 'Telegram Bot Token: ' && prompt chat 'Chat ID（个人或负数群组 ID）: ' && prompt endpoint 'HTTPS API 端点 [https://api.telegram.org]: ' || return 1
    endpoint="${endpoint:-https://api.telegram.org}"
    if [[ ! "$token" =~ ^[0-9]+:[A-Za-z0-9_-]+$ || ! "$chat" =~ ^-?[0-9]+$ ]] || ! yaml_tool url "$endpoint"; then log_err 'Token、Chat ID 或 API 端点格式无效。'; return 1; fi
    if [[ "$delivery" == interactive ]]; then
        printf '\n通知模式：1. 即时通知  2. 批量通知（30 秒或 10 条）\n留空保留当前模式；首次配置默认即时。\n'
        prompt choice '请选择 [留空/1/2]: ' || return 1
        case "$choice" in
            '') delivery=preserve ;;
            1) delivery=immediate ;;
            2) delivery='batch' ;;
            *) log_err '通知模式无效，未修改配置。'; return 1 ;;
        esac
    fi
    [[ -f "$PROFILES_FILE" ]] || { log_err 'profiles.yaml 不存在，无法启用告警。'; return 1; }
    [[ ! -f "$TG_NOTIF_FILE" ]] || log_info '检测到已有本工具 Telegram 配置，将原位更新。'
    routes=$(yaml_tool telegram-routes "$CS_DIR" "$token" "$chat") || return 1
    if [[ -n "$routes" ]]; then
        mapfile -t replaced_routes <<< "$routes"
        log_info "检测到同一机器人/Chat ID 的旧 HTTP 通知通道，将替换其 profile 路由：${replaced_routes[*]}"
    fi
    begin_config_change "$TG_NOTIF_FILE" "${TG_PROFILE_PATHS[@]}" || return 1
    if ! yaml_tool telegram "$TG_NOTIF_FILE" "$token" "$chat" "$endpoint" "$delivery" || ! update_telegram_profiles enable "${replaced_routes[@]}"; then
        restore_config_change
        return 1
    fi
    apply_core_config || return 1
    log_succ 'Telegram 配置已加载，同一目标的旧 HTTP 路由已替换，其他通知通道保留。'
    log_info '不同 Alert ID/规则仍会分别通知；独立 TG 机器人服务不由 HTTP 通知配置控制。'
    log_info '发送告警是出站 HTTPS 请求，不需要额外放行 Telegram 来源网段。'
    if confirm '现在发送一条官方插件测试消息并核对 Telegram API 回执？'; then
        test_telegram_notification || { log_err '配置已加载，投递验证失败。'; return 1; }
    fi
    return 0
}

test_telegram_notification() {
    require_core && require_yaml || return 1
    resolve_telegram_paths || return 1
    [[ -f "$TG_NOTIF_FILE" ]] || { log_err '请先配置 Telegram。'; return 1; }
    python3 "${SCRIPT_DIR}/lib/crowdsec_telegram.py" test "$CS_DIR"
}

check_telegram_settings() {
    require_core && require_yaml || return 1
    resolve_telegram_paths || return 1
    if ! crowdsec -t; then
        log_err '[异常] CrowdSec 配置校验失败。'
        return 1
    fi
    log_info '[正常] CrowdSec 配置校验通过；以下检查不发送消息。'
    python3 "${SCRIPT_DIR}/lib/crowdsec_telegram.py" status "$CS_DIR"
}

disable_telegram_notification() {
    require_core && require_yaml || return 1
    resolve_telegram_paths || return 1
    confirm '停用本工具 Telegram 通知？其他通知通道保留。' || return 0
    local smart_status=0
    notify_tool enabled "$CS_DIR" || smart_status=$?
    if [[ "$smart_status" == 0 ]]; then disable_smart_notifications off; return $?;
    elif [[ "$smart_status" != 2 ]]; then return 1; fi
    begin_config_change "$TG_NOTIF_FILE" "${TG_PROFILE_PATHS[@]}" || return 1
    update_telegram_profiles disable || { restore_config_change; return 1; }
    rm -f "$TG_NOTIF_FILE" || { restore_config_change; return 1; }
    apply_core_config || return 1
    log_succ '本工具 Telegram 通道已停用。'
}

manage_telegram() {
    require_core || return 1
    local choice
    while true; do
        printf '\nTelegram 告警\n1. 设置通知\n2. 发送测试消息并检查是否送达\n3. 查看通知状态，检查重复通知\n4. 停用本工具的通知\n5. 管理交互机器人（查询和按钮操作）\n6. 分级降噪通知\n0. 返回\n'
        prompt choice '请选择 [0-6]: ' || return 0
        case "$choice" in
            1) setup_telegram_notification interactive ;;
            2) test_telegram_notification ;;
            3) check_telegram_settings ;;
            4) disable_telegram_notification ;;
            5) manage_custom_bot; continue ;;
            6) manage_smart_notifications; continue ;;
            0) return 0 ;;
            *) log_warn '无效选项。'; continue ;;
        esac
        pause
    done
}
