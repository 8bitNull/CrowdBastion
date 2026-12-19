#!/usr/bin/env bash
# Startup changes use the existing manager transaction and private backups.
FIREWALL_DROPIN="${FIREWALL_DROPIN:-/etc/systemd/system/crowdsec-firewall-bouncer.service.d/20-crowdbastion-docker-order.conf}"

firewall_migration_pending() {
    [[ -d "$FIREWALL_MIGRATION_STATE" && ! -f "$FIREWALL_MIGRATION_STATE/committed" && ! -f "$FIREWALL_MIGRATION_STATE/rolled-back" ]]
}

check_firewall_runtime() {
    require_yaml || return 1
    python3 "${SCRIPT_DIR}/lib/crowdsec_firewall_runtime.py" audit "${CS_DIR}/bouncers/crowdsec-firewall-bouncer.yaml"
}

firewall_write_startup() {
    python3 "${SCRIPT_DIR}/lib/crowdsec_firewall_runtime.py" write-startup "$1" --dropin "$FIREWALL_DROPIN"
}

existing_deployment_tool() { python3 "${SCRIPT_DIR}/lib/crowdsec_existing_deployment.py" "$@"; }
wait_firewall_decisions() { python3 "${SCRIPT_DIR}/lib/crowdsec_firewall_evidence.py" "$1" --wait 30; }

repair_existing_deployment() (
    if [[ "${MAINTENANCE_LOCK_HELD:-}" != true ]]; then locked_operation repair_existing_deployment "$@"; return $?; fi
    local cfg="${CS_DIR}/bouncers/crowdsec-firewall-bouncer.yaml" plan rows index family backup result=0
    local cron_backups=() completed=false
    check_firewall_runtime || true
    plan=$(existing_deployment_tool plan "$cfg") || return 1
    printf '%s\n' "$plan" | python3 -c 'import json,sys; p=json.load(sys.stdin); print("修复范围：保留自定义链，补齐双栈入口与 Docker 启动顺序；备份后仅重启 Bouncer，限时等待决策同步。"); print("已发现开机规则风险：", len(p["cron_risks"])); print("需要人工处理的恢复服务：", ", ".join(p["restore_services"]) or "无")' || return 1
    confirm '现在备份并修复已有防火墙部署？' || return 0
    environment_change_guard || return $?
    # Each selected crontab transition has its own private backup, restored in
    # reverse order only if the current content still matches our after state.
    existing_repair_exit() {
        local code=$? i
        trap - EXIT INT TERM
        if [[ "$completed" != true ]]; then
            for ((i=${#cron_backups[@]}-1; i>=0; i--)); do
                existing_deployment_tool cron-restore "${cron_backups[i]}" || { log_err '定时任务恢复未完成，请核对备份及外部修改。'; code=1; }
            done
        fi
        exit "$code"
    }
    trap existing_repair_exit EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    rows=$(existing_deployment_tool cron-list) || return 1
    rows=$(printf '%s\n' "$rows" | python3 -c 'import json,sys; [print(str(r["index"])+"\t"+r["family"]) for r in json.load(sys.stdin)]') || return 1
    while IFS=$'\t' read -r index family <&8; do
        [[ -n "$index" ]] || continue
        printf 'root 开机任务第 %s 行：恢复旧 %s 规则快照，可能覆盖动态封禁和 Docker 规则。\n' "$index" "$family"
        if confirm '停用这一项并保留原文备份？'; then
            local cron_root="${UPDATE_BACKUPS}/existing-deployment"
            maintenance_tool runtime-preflight "$cron_root" || return 1
            mkdir -p "$cron_root" && chmod 700 "$cron_root" || return 1
            (umask 077; touch "$cron_root/.crowdsec-1key-managed") || return 1
            backup=$(mktemp -d "${cron_root}/cron.XXXXXXXX") || return 1
            cron_backups+=("$backup")
            existing_deployment_tool cron-disable "$backup" "$index" || return 1
            log_info "开机任务备份：$backup"
        fi
    done 8<<< "$rows"
    # Remaining unknown jobs/services block automatic repair rather than
    # leaving a configuration which will fail the startup check afterwards.
    existing_deployment_tool plan "$cfg" | python3 -c 'import json,sys; p=json.load(sys.stdin); sys.exit(1 if p["cron_risks"] or p["restore_services"] else 0)' || { log_err '仍有开机恢复冲突，请人工处理后重试。'; return 1; }
    repair_firewall_startup || result=$?
    [[ "$result" == 0 ]] || return "$result"
    completed=true
    if ((${#cron_backups[@]})); then health_note_change; fi
    log_succ '已有部署修复及运行复查完成；公网真实拦截仍需独立验收。'
)

repair_firewall_startup() (
    require_yaml && require_commands systemctl || return 1
    local cfg="${CS_DIR}/bouncers/crowdsec-firewall-bouncer.yaml" committed=false changed=false
    # shellcheck disable=SC2329
    firewall_startup_exit() {
        local result=$?
        trap - EXIT INT TERM
        if [[ "$changed" == true && "$committed" != true ]]; then
            if ! restore_config_change || ! systemctl daemon-reload || ! systemctl restart crowdsec-firewall-bouncer; then
                log_err '防火墙启动配置回滚未完成，请核对修改前备份。'
            fi
        fi
        exit "$result"
    }
    python3 "${SCRIPT_DIR}/lib/crowdsec_firewall.py" guard "$cfg" || return 1
    systemctl is-active --quiet crowdsec-firewall-bouncer || return 1
    local startup_paths=("${cfg}.local" "$FIREWALL_DROPIN")
    if [[ -e "${cfg}.remote.json" || -L "${cfg}.remote.json" ]]; then startup_paths+=("${cfg}.remote.json"); fi
    begin_config_change "${startup_paths[@]}" || return 1
    trap firewall_startup_exit EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    changed=true
    firewall_write_startup "$cfg" || return 1
    if cmp -s "${BACKUP_COPIES[0]}" "${cfg}.local" && { cmp -s "${BACKUP_COPIES[1]}" "$FIREWALL_DROPIN" || { [[ -f "${BACKUP_COPIES[1]}.absent" && ! -e "$FIREWALL_DROPIN" ]]; }; } && check_firewall_runtime; then
        committed=true
        log_info '启动配置未变化，跳过重启。'
        return 0
    fi
    systemctl daemon-reload && systemctl restart crowdsec-firewall-bouncer &&
        systemctl is-active --quiet crowdsec-firewall-bouncer || return 1
    wait_firewall_decisions "$cfg" || return 1
    # The check reports cron conflicts but never edits administrator jobs.
    local status=0
    check_firewall_runtime || status=$?
    [[ "$status" == 0 ]] || return "$status"
    committed=true
    health_note_change
    log_succ '双栈防火墙链与 Docker 启动顺序已配置；未修改开机任务。'
)

manage_firewall_maintenance() {
    local choice
    printf '\n防火墙维护\n1. 只读检查开机任务、启动顺序与双栈链\n2. 修复 iptables 双栈链和 Docker 启动顺序\n3. 迁移 nftables 至 iptables/ipset（8 分钟自动回退）\n4. 验收本次迁移的本机封禁、续封、删除与到期\n5. 从新 SSH 连接提交本次迁移\n6. 回退未提交的迁移\n7. 检查并修复已有部署（逐项确认旧开机任务）\n0. 返回\n'
    prompt choice '请选择 [0-7]: ' || return 1
    case "$choice" in
        0) return 0 ;;
        1) check_firewall_runtime ;;
        7)
            if firewall_migration_pending; then log_err '请先完成或回退现有迁移。'; return 75; fi
            repair_existing_deployment ;;
        2)
            if firewall_migration_pending; then log_err '防火墙迁移尚未结束，请先验收提交或回退。'; return 75; fi
            repair_firewall_startup ;;
        3|4|5|6)
            require_yaml || return 1
            local action
            case "$choice" in 3) action=start ;; 4) action=verify ;; 5) action=commit ;; 6) action=rollback ;; esac
            python3 "${SCRIPT_DIR}/lib/crowdsec_firewall_migrate.py" "$action"
            ;;
        *) log_err '无效选项。'; return 1 ;;
    esac
}

firewall_status() {
    # 0: present, 1: confirmed absent, 2: cannot determine. Never treat errors as absence.
    local spec mode pattern output status found=false unknown=false checked=false tool
    spec="${FIREWALL_SPEC_CACHE:-}"
    if [[ -z "$spec" ]]; then spec=$(python3 "${SCRIPT_DIR}/lib/crowdsec_safety.py" firewall-spec "${CS_DIR}/bouncers/crowdsec-firewall-bouncer.yaml") || return 2; fi
    mode=${spec%%$'\n'*}; pattern=${spec#*$'\n'}
    case "$mode" in
        nftables) command -v nft >/dev/null 2>&1 || unknown=true ;;
        iptables) for tool in iptables ip6tables ipset; do command -v "$tool" >/dev/null 2>&1 || unknown=true; done ;;
        ipset) command -v ipset >/dev/null 2>&1 || unknown=true ;;
    esac
    for tool in nft iptables ip6tables ipset; do
        command -v "$tool" >/dev/null 2>&1 || continue
        checked=true
        case "$tool" in
            nft) output=$(nft list tables 2>/dev/null); status=$? ;;
            iptables) output=$(iptables -S 2>/dev/null); status=$? ;;
            ip6tables) output=$(ip6tables -S 2>/dev/null); status=$? ;;
            ipset) output=$(ipset list -name 2>/dev/null); status=$? ;;
        esac
        if [[ "$status" -ne 0 ]]; then unknown=true; continue; fi
        if printf '%s\n' "$output" | grep -Ei -- "$pattern"; then found=true; fi
    done
    if [[ "$found" == true ]]; then log_info '检测到防火墙资源；存在规则不等于阻断已通过流量验证。'; return 0; fi
    if [[ "$unknown" == true || "$checked" == false ]]; then log_err '无法判断防火墙残留：检查依赖、配置或枚举失败。'; return 2; fi
    log_info '成功枚举的防火墙后端未发现默认或已配置的 CrowdSec 资源。'
    return 1
}

safe_manual_ban() {
    local interfaces='[]'
    detect_admin_ip
    if command -v ip >/dev/null 2>&1; then
        interfaces=$(ip -j address show) || { log_err '读取本机接口失败，拒绝封禁。'; return 1; }
    else
        log_err '缺少 ip 命令，不能排除本机接口地址，拒绝封禁。'
        return 1
    fi
    # shellcheck disable=SC2031 # CURRENT_IP is set in this shell by detect_admin_ip; the subshell write is in install_crowdsec_core
    python3 "${SCRIPT_DIR}/lib/crowdsec_safety.py" guard-ban "$1" "$CS_DIR" "$CURRENT_IP" "$interfaces"
}

manage_admin_allowlist() {
    require_core && require_yaml || return 1
    local choice address
    log_warn '中央 AllowList 会使这些来源跳过 AppSec，并影响中央决策过滤；parser whitelist 只保护日志处理。不会自动迁移代理网段。'
    while true; do
        printf '\n管理员 IP 放行名单\n1. 查看\n2. 添加一个 IP\n3. 移除一个 IP\n0. 返回\n'
        prompt choice '请选择 [0-3]: ' || return 0
        case "$choice" in
            1) cscli allowlists list && cscli allowlists inspect crowdsec-1key-admin ;;
            2|3)
                prompt address '管理员 IP（留空取消）: ' || return 0
                [[ -n "$address" ]] || continue
                address=$(yaml_tool normalize-ip "$address") || continue
                confirm '确认此单个 IP 的中央 AllowList 变更（添加会跳过 AppSec）？' || continue
                if [[ "$choice" == 2 ]]; then
                    # Inspect before create: a server/CLI error is never an excuse to overwrite.
                    cscli allowlists list || return 1
                    if ! cscli allowlists inspect crowdsec-1key-admin >/dev/null 2>&1; then
                        confirm '确认创建名为 crowdsec-1key-admin 的中央 AllowList？' || continue
                        cscli allowlists create crowdsec-1key-admin -d 'Explicit administrator addresses managed by crowdsec-1key' || return 1
                    fi
                    cscli allowlists add crowdsec-1key-admin "$address" || return 1
                    python3 "${SCRIPT_DIR}/lib/crowdsec_safety.py" record-admin "$CS_DIR" add "$address" || return 1
                else
                    cscli allowlists remove crowdsec-1key-admin "$address" || return 1
                    python3 "${SCRIPT_DIR}/lib/crowdsec_safety.py" record-admin "$CS_DIR" remove "$address" || return 1
                fi ;;
            0) return 0 ;;
            *) log_warn '无效选项。'; continue ;;
        esac
    done
}

diagnose_self_report() {
    require_core || return 1
    log_info '只读 Self-Report 排查：按 loopback、本机接口和明确记录的地址查询警报与决策；不探测公网地址、不自动加白或解封。'
    log_info '核对 source_ip、触发场景及原始日志；可用 cscli alerts inspect <ID> -d 查看详情。'
    log_info "已知公网/NAT 地址只能来自明确记录 ${CS_DIR}/crowdsec-1key-own-addresses.json（JSON IP 字符串数组）；未知公网地址不能据此排除 Self-Report。"
    local result=0 interfaces='[]' addresses address
    if command -v ip >/dev/null 2>&1; then
        interfaces=$(ip -j address show) || { log_warn '接口信息不可读取，诊断不完整。'; interfaces='[]'; result=1; }
    else log_warn '缺少 ip，未核对接口地址。'; result=1; fi
    addresses=$(python3 "${SCRIPT_DIR}/lib/crowdsec_safety.py" known-addresses "$CS_DIR" "$interfaces") || return 1
    while IFS= read -r address; do
        [[ -n "$address" ]] || continue
        cscli decisions list --ip "$address" || result=1
        cscli alerts list --ip "$address" --limit 20 || result=1
    done <<< "$addresses"
    cscli parsers inspect crowdsecurity/whitelists || result=1
    cscli allowlists list || result=1
    log_info 'parser whitelist 只保护日志处理；中央 AllowList 会影响中央决策及 AppSec。CAPI 认证可另行明确执行 cscli capi status（会访问官方 API）。'
    return "$result"
}
