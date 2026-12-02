#!/usr/bin/env bash
# =============================================================================
# hardening.sh — Script de Hardening Interativo para Linux
# Compatível com: Ubuntu 20.04+, Debian 10+, CentOS 7+, RHEL 8+
#
# AVISO: Este script MODIFICA o sistema. Execute somente em ambientes
#        autorizados e mantenha um snapshot/backup antes de prosseguir.
#        Cada etapa pergunta: "Aplicar? [s/N]" antes de executar.
#
# Uso: sudo ./hardening.sh [--dry-run] [--log DIR]
#
# Em --dry-run nada é alterado e o script pode rodar sem root (apenas leitura).
# O arquivo pode ser carregado com `source` (testes bats) sem executar main.
# =============================================================================

# ── Cores ──────────────────────────────────────────────────────────────────
RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'
CYAN='\033[0;36m'; BOLD='\033[1m'; DIM='\033[2m'; RESET='\033[0m'

# ── Configurações ──────────────────────────────────────────────────────────
DRY_RUN=false
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_DIR="${SCRIPT_DIR}"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
HOSTNAME_VAR="$(hostname -s 2>/dev/null || uname -n)"
LOG_FILE="/dev/null"   # definido em main() após o parsing dos argumentos
BACKUP_DIR="/root/hardening_backup_${TIMESTAMP}"
SSHD_CONFIG="${SSHD_CONFIG:-/etc/ssh/sshd_config}"

APPLIED=0
SKIPPED=0
ERRORS=0

# ── Helpers ────────────────────────────────────────────────────────────────
usage() {
    echo "Uso: sudo $0 [--dry-run] [--log DIR]"
    echo "  --dry-run        mostra o que seria feito, sem alterar nada"
    echo "  --log DIR        diretório do arquivo de log (padrão: diretório do script)"
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --dry-run)
                DRY_RUN=true
                shift
                ;;
            --log)
                if [[ $# -lt 2 ]]; then
                    echo "Opção --log requer um diretório." >&2
                    usage >&2
                    exit 2
                fi
                LOG_DIR="$2"
                shift 2
                ;;
            --log=*)
                LOG_DIR="${1#*=}"
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                echo "Opção desconhecida: $1" >&2
                usage >&2
                exit 2
                ;;
        esac
    done
}

log() {
    local msg="$*"
    echo "$(date '+%H:%M:%S') $msg" >> "$LOG_FILE"
}

print_header() {
    echo ""
    echo -e "${CYAN}${BOLD}────────────────────────────────────────────────────────────────────────${RESET}"
    echo -e "${CYAN}${BOLD}  $1${RESET}"
    echo -e "${CYAN}${BOLD}────────────────────────────────────────────────────────────────────────${RESET}"
    log "=== $1 ==="
}

print_info() {
    echo -e "  ${DIM}ℹ ${1}${RESET}"
    log "INFO: $1"
}

print_ok() {
    echo -e "  ${GREEN}✔ ${1}${RESET}"
    log "OK: $1"
}

print_warn() {
    echo -e "  ${YELLOW}⚠ ${1}${RESET}"
    log "WARN: $1"
}

print_err() {
    echo -e "  ${RED}✖ ${1}${RESET}" >&2
    log "ERROR: $1"
}

require_root() {
    [[ $EUID -eq 0 ]] && return 0
    if $DRY_RUN; then
        echo -e "${YELLOW}Aviso: executando --dry-run sem root; algumas leituras podem falhar.${RESET}" >&2
        return 0
    fi
    echo -e "${RED}Execute com sudo.${RESET}" >&2
    exit 1
}

backup_file() {
    local f="$1"
    [[ -f "$f" ]] || return 0
    mkdir -p "$BACKUP_DIR"
    local dest="${BACKUP_DIR}${f}"
    mkdir -p "$(dirname "$dest")"
    cp -p "$f" "$dest"
    log "Backup: $f → $dest"
}

# Pergunta ao usuário se deve aplicar; retorna 0 para sim, 1 para não
ask_apply() {
    local description="$1"
    echo ""
    echo -e "  ${YELLOW}${BOLD}Ação:${RESET} $description"

    if $DRY_RUN; then
        echo -e "  ${DIM}[DRY-RUN] Não será aplicado.${RESET}"
        return 1
    fi

    local answer
    read -r -p "  Aplicar? [s/N] " answer
    answer="${answer,,}"  # lowercase
    if [[ "$answer" == "s" || "$answer" == "sim" || "$answer" == "y" || "$answer" == "yes" ]]; then
        return 0
    else
        echo -e "  ${DIM}Pulando...${RESET}"
        ((SKIPPED++)) || true
        log "SKIP: $description"
        return 1
    fi
}

apply_ok() {
    ((APPLIED++)) || true
    log "APPLIED: $1"
    print_ok "Aplicado: $1"
}

# Testa se sshd_config tem uma diretiva
sshd_has() {
    grep -qiE "^\s*${1}\s+${2}" "$SSHD_CONFIG" 2>/dev/null
}

# Seta uma diretiva no sshd_config (add ou replace)
sshd_set() {
    local key="$1"
    local val="$2"
    local cfg="$SSHD_CONFIG"
    backup_file "$cfg"

    if grep -qiE "^\s*#?\s*${key}\s" "$cfg"; then
        # Substitui linha existente (mesmo comentada)
        sed -i -E "s|^\s*#?\s*${key}\s.*|${key} ${val}|I" "$cfg"
    else
        echo "" >> "$cfg"
        echo "${key} ${val}" >> "$cfg"
    fi
}

restart_service() {
    local svc="$1"
    if command -v systemctl &>/dev/null; then
        if systemctl is-active "$svc" &>/dev/null 2>&1; then
            systemctl reload-or-restart "$svc" 2>/dev/null || systemctl restart "$svc" 2>/dev/null || true
        fi
    fi
}

# ── Banner ─────────────────────────────────────────────────────────────────
print_banner() {
    clear
    echo -e "${RED}"
    echo " ╔══════════════════════════════════════════════════════════════════╗"
    echo " ║        Linux Hardening Script — TrustIT — USO AUTORIZADO        ║"
    echo " ╚══════════════════════════════════════════════════════════════════╝"
    echo -e "${RESET}"
    echo -e "${YELLOW}${BOLD}  AVISO:${RESET} Este script MODIFICA configurações do sistema."
    echo -e "  Execute apenas em ambientes autorizados."
    echo -e "  ${DIM}Cada mudança será confirmada individualmente.${RESET}"
    echo ""
    echo -e "  ${DIM}Host    : $HOSTNAME_VAR"
    echo -e "  OS      : $(grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '"' || echo '?')"
    echo -e "  Kernel  : $(uname -r)"
    echo -e "  Log     : $LOG_FILE"
    if $DRY_RUN; then
        echo -e "${YELLOW}  MODO: DRY-RUN (nenhuma mudança será feita)${RESET}"
    fi
    echo -e "${RESET}"

    log "=== Hardening iniciado em $(date) ==="
    log "Host: $HOSTNAME_VAR | Kernel: $(uname -r)"
    log "DRY_RUN: $DRY_RUN"

    read -r -p "  Pressione Enter para continuar ou Ctrl+C para cancelar..." _
}

# ── SEÇÃO 1: SSH — Desabilitar root login ─────────────────────────────────
section_ssh_root() {
    print_header "1. SSH — Desabilitar Login de Root"
    print_info "PermitRootLogin no — impede acesso root direto via SSH"

    local current
    current=$(grep -iE "^\s*PermitRootLogin" "$SSHD_CONFIG" 2>/dev/null | tail -1 || echo "não definido")
    print_info "Valor atual: $current"

    if sshd_has "PermitRootLogin" "no"; then
        print_ok "PermitRootLogin já está como 'no'"
        return
    fi

    if ask_apply "Definir PermitRootLogin no em $SSHD_CONFIG e reiniciar sshd"; then
        if sshd_set "PermitRootLogin" "no" && restart_service "sshd" && restart_service "ssh"; then
            apply_ok "PermitRootLogin no"
        else
            print_err "Falha ao aplicar PermitRootLogin"; ((ERRORS++)) || true
        fi
    fi
}

# ── SEÇÃO 2: SSH — Forçar Protocol 2 ─────────────────────────────────────
section_ssh_protocol() {
    print_header "2. SSH — Forçar Protocol 2"
    print_info "Protocol 1 tem vulnerabilidades graves de criptografia"

    if ask_apply "Adicionar/confirmar 'Protocol 2' em $SSHD_CONFIG"; then
        sshd_set "Protocol" "2"
        restart_service "sshd" || restart_service "ssh" || true
        apply_ok "Protocol 2"
    fi
}

# ── SEÇÃO 3: SSH — Timeout de sessão ─────────────────────────────────────
section_ssh_timeout() {
    print_header "3. SSH — Timeout de Sessão Inativa"
    print_info "ClientAliveInterval=300 + ClientAliveCountMax=2 → desconecta após ~10 min de inatividade"

    local current_interval
    current_interval=$(grep -iE "^\s*ClientAliveInterval" "$SSHD_CONFIG" 2>/dev/null | awk '{print $2}' || echo "não definido")
    print_info "ClientAliveInterval atual: $current_interval"

    if ask_apply "Definir ClientAliveInterval 300 e ClientAliveCountMax 2"; then
        sshd_set "ClientAliveInterval" "300"
        sshd_set "ClientAliveCountMax" "2"
        restart_service "sshd" || restart_service "ssh" || true
        apply_ok "SSH timeout configurado (300s / 2 tentativas)"
    fi
}

# ── SEÇÃO 4: SSH — MaxAuthTries ───────────────────────────────────────────
section_ssh_maxauth() {
    print_header "4. SSH — Limitar Tentativas de Autenticação"
    print_info "MaxAuthTries 3 — reduz janela de ataque por força bruta"

    if ask_apply "Definir MaxAuthTries 3 em sshd_config"; then
        sshd_set "MaxAuthTries" "3"
        restart_service "sshd" || restart_service "ssh" || true
        apply_ok "MaxAuthTries 3"
    fi
}

# ── SEÇÃO 5: UFW — Firewall básico ────────────────────────────────────────
section_ufw() {
    print_header "5. UFW — Configurar Firewall Básico"
    print_info "Ativa ufw com política default DENY + allow SSH (22)"

    if ! command -v ufw &>/dev/null; then
        print_warn "UFW não está instalado."
        if ask_apply "Instalar ufw com apt-get"; then
            if apt-get install -y ufw 2>/dev/null; then
                apply_ok "ufw instalado"
            else
                print_err "Falha ao instalar ufw"; ((ERRORS++)) || true; return
            fi
        else
            return
        fi
    fi

    local ufw_status
    ufw_status=$(ufw status 2>/dev/null | head -1 || true)

    if echo "$ufw_status" | grep -qi "active"; then
        print_ok "UFW já está ativo"
    else
        print_warn "UFW está inativo"
    fi

    if ask_apply "Configurar ufw: default deny incoming, allow outgoing, allow 22/tcp, enable"; then
        ufw --force reset 2>/dev/null || true
        ufw default deny incoming
        ufw default allow outgoing
        ufw allow 22/tcp comment 'SSH'
        ufw --force enable
        apply_ok "UFW configurado e ativo (22/tcp liberado)"
    fi

    # Regras adicionais opcionais
    local extra_ports=("80/tcp:HTTP" "443/tcp:HTTPS")
    for entry in "${extra_ports[@]}"; do
        local port="${entry%%:*}"
        local name="${entry##*:}"
        if ask_apply "Liberar porta $port ($name) no UFW"; then
            ufw allow "$port" comment "$name" && apply_ok "UFW: $port liberado"
        fi
    done
}

# ── SEÇÃO 6: Desabilitar serviços inseguros ───────────────────────────────
section_disable_services() {
    print_header "6. Desabilitar Serviços Inseguros"

    local dangerous=("telnet" "rsh" "rlogin" "rexec" "finger" "vsftpd" "xinetd")

    for svc in "${dangerous[@]}"; do
        if systemctl list-unit-files "${svc}.service" &>/dev/null 2>&1 | grep -q "${svc}"; then
            local state
            state=$(systemctl is-enabled "${svc}" 2>/dev/null || echo "disabled")
            if [[ "$state" == "enabled" ]]; then
                print_warn "$svc está habilitado"
                if ask_apply "Desabilitar e parar o serviço $svc"; then
                    if systemctl disable --now "$svc" 2>/dev/null; then
                        apply_ok "$svc desabilitado"
                    else
                        print_err "Falha em $svc"; ((ERRORS++)) || true
                    fi
                fi
            else
                print_ok "$svc já está desabilitado"
            fi
        fi
    done

    # Avahi (mDNS — geralmente desnecessário em servidores)
    if systemctl is-enabled avahi-daemon &>/dev/null 2>&1; then
        print_warn "avahi-daemon habilitado (mDNS — geralmente desnecessário em servidores)"
        if ask_apply "Desabilitar avahi-daemon"; then
            systemctl disable --now avahi-daemon 2>/dev/null && apply_ok "avahi-daemon desabilitado"
        fi
    fi
}

# ── SEÇÃO 7: Sysctl — Parâmetros de rede seguros ──────────────────────────
section_sysctl() {
    print_header "7. Parâmetros Sysctl de Segurança"
    print_info "Configura /etc/sysctl.d/99-hardening.conf"

    local sysctl_file="/etc/sysctl.d/99-hardening.conf"

    declare -A params=(
        ["net.ipv4.ip_forward"]="0"
        ["net.ipv4.conf.all.rp_filter"]="1"
        ["net.ipv4.conf.default.rp_filter"]="1"
        ["net.ipv4.tcp_syncookies"]="1"
        ["net.ipv4.conf.all.accept_redirects"]="0"
        ["net.ipv4.conf.default.accept_redirects"]="0"
        ["net.ipv4.conf.all.send_redirects"]="0"
        ["net.ipv4.conf.all.accept_source_route"]="0"
        ["net.ipv4.conf.all.log_martians"]="1"
        ["net.ipv6.conf.all.accept_redirects"]="0"
        ["kernel.randomize_va_space"]="2"
        ["fs.suid_dumpable"]="0"
        ["kernel.core_uses_pid"]="1"
        ["net.ipv4.tcp_timestamps"]="0"
    )

    echo ""
    echo -e "  ${DIM}Parâmetros que serão aplicados:${RESET}"
    for p in "${!params[@]}"; do
        local current
        current=$(sysctl -n "$p" 2>/dev/null || echo "N/A")
        local new="${params[$p]}"
        if [[ "$current" == "$new" ]]; then
            echo -e "  ${GREEN}  ✔${RESET} $p = $new (já correto)"
        else
            echo -e "  ${YELLOW}  ✎${RESET} $p: $current → $new"
        fi
    done

    if ask_apply "Aplicar TODOS os parâmetros sysctl acima em $sysctl_file"; then
        backup_file "$sysctl_file"
        {
            echo "# Hardening sysctl — gerado por hardening.sh em $(date)"
            for p in "${!params[@]}"; do
                echo "$p = ${params[$p]}"
            done
        } > "$sysctl_file"

        if sysctl -p "$sysctl_file" &>/dev/null; then
            apply_ok "Parâmetros sysctl aplicados ($sysctl_file)"
        else
            print_err "sysctl -p falhou"; ((ERRORS++)) || true
        fi
    fi
}

# ── SEÇÃO 8: login.defs — Política de senha ───────────────────────────────
section_login_defs() {
    print_header "8. Política de Senhas (/etc/login.defs)"

    local login_defs="/etc/login.defs"
    [[ -f "$login_defs" ]] || { print_warn "/etc/login.defs não encontrado"; return; }

    declare -A pwd_params=(
        ["PASS_MAX_DAYS"]="90"
        ["PASS_MIN_DAYS"]="1"
        ["PASS_WARN_AGE"]="14"
        ["PASS_MIN_LEN"]="12"
        ["LOGIN_RETRIES"]="3"
        ["LOGIN_TIMEOUT"]="60"
    )

    echo ""
    echo -e "  ${DIM}Configurações atuais vs recomendadas:${RESET}"
    for p in "${!pwd_params[@]}"; do
        local current
        current=$(grep -E "^\s*${p}\s" "$login_defs" 2>/dev/null | awk '{print $2}' || echo "não definido")
        echo -e "  ${DIM}  $p: atual=$current | recomendado=${pwd_params[$p]}${RESET}"
    done

    if ask_apply "Aplicar política de senhas em $login_defs"; then
        backup_file "$login_defs"
        for p in "${!pwd_params[@]}"; do
            local val="${pwd_params[$p]}"
            if grep -qE "^\s*${p}\s" "$login_defs"; then
                sed -i -E "s|^\s*${p}\s.*|${p}   ${val}|" "$login_defs"
            else
                echo "${p}   ${val}" >> "$login_defs"
            fi
        done
        apply_ok "Política de senhas aplicada em $login_defs"
    fi

    # pam_pwquality
    if dpkg -l libpam-pwquality &>/dev/null 2>&1 || rpm -q libpwquality &>/dev/null 2>&1; then
        print_ok "libpam-pwquality já instalado"
    else
        if ask_apply "Instalar libpam-pwquality (qualidade de senhas PAM)"; then
            apt-get install -y libpam-pwquality 2>/dev/null || yum install -y libpwquality 2>/dev/null || true
            apply_ok "libpam-pwquality instalado"
        fi
    fi
}

# ── SEÇÃO 9: fail2ban ─────────────────────────────────────────────────────
section_fail2ban() {
    print_header "9. fail2ban — Proteção contra Força Bruta"

    if command -v fail2ban-client &>/dev/null; then
        if systemctl is-active fail2ban &>/dev/null 2>&1; then
            print_ok "fail2ban já está instalado e ativo"
        else
            if ask_apply "Habilitar e iniciar fail2ban"; then
                systemctl enable --now fail2ban && apply_ok "fail2ban habilitado"
            fi
        fi
    else
        print_warn "fail2ban não está instalado"
        if ask_apply "Instalar fail2ban"; then
            apt-get install -y fail2ban 2>/dev/null || yum install -y fail2ban 2>/dev/null || { print_err "Falha ao instalar fail2ban"; ((ERRORS++)) || true; return; }
            apply_ok "fail2ban instalado"
        else
            return
        fi
    fi

    local jail_local="/etc/fail2ban/jail.local"
    if [[ ! -f "$jail_local" ]]; then
        if ask_apply "Criar configuração básica do fail2ban em $jail_local"; then
            cat > "$jail_local" <<'EOF'
# jail.local — gerado por hardening.sh
[DEFAULT]
bantime  = 3600
findtime = 600
maxretry = 5
backend  = systemd

[sshd]
enabled  = true
port     = ssh
logpath  = %(sshd_log)s
maxretry = 3
bantime  = 7200
EOF
            systemctl restart fail2ban 2>/dev/null || true
            apply_ok "fail2ban configurado ($jail_local)"
        fi
    else
        print_ok "jail.local já existe"
    fi
}

# ── SEÇÃO 10: Permissões de arquivos críticos ─────────────────────────────
section_file_perms() {
    print_header "10. Permissões de Arquivos Críticos"

    declare -A target_perms=(
        ["/etc/passwd"]="644:root:root"
        ["/etc/shadow"]="640:root:shadow"
        ["/etc/group"]="644:root:root"
        ["/etc/gshadow"]="640:root:shadow"
        ["/etc/sudoers"]="440:root:root"
        ["/etc/ssh/sshd_config"]="600:root:root"
    )

    for file in "${!target_perms[@]}"; do
        [[ -f "$file" ]] || continue
        local spec="${target_perms[$file]}"
        local mode="${spec%%:*}"
        local rest="${spec#*:}"
        local owner="${rest%%:*}"
        local group="${rest##*:}"
        local actual_mode
        actual_mode=$(stat -c "%a" "$file" 2>/dev/null || echo "???")

        if [[ "$actual_mode" == "$mode" ]]; then
            print_ok "$file — $actual_mode (correto)"
        else
            print_warn "$file — atual: $actual_mode | esperado: $mode"
            if ask_apply "Corrigir permissões de $file para $mode ($owner:$group)"; then
                backup_file "$file"
                chmod "$mode" "$file" && chown "${owner}:${group}" "$file" 2>/dev/null || true
                apply_ok "$file → $mode"
            fi
        fi
    done
}

# ── SEÇÃO 11: Desabilitar IPv6 (opcional) ────────────────────────────────
section_ipv6() {
    print_header "11. IPv6 — Desabilitar (opcional)"
    print_warn "Desabilitar IPv6 pode impactar funcionalidades de rede — avalie antes"

    local ipv6_disabled
    ipv6_disabled=$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null || echo "0")

    if [[ "$ipv6_disabled" == "1" ]]; then
        print_ok "IPv6 já está desabilitado"
        return
    fi

    print_info "IPv6 está ativo atualmente"
    if ask_apply "Desabilitar IPv6 via sysctl"; then
        {
            echo "net.ipv6.conf.all.disable_ipv6 = 1"
            echo "net.ipv6.conf.default.disable_ipv6 = 1"
        } >> /etc/sysctl.d/99-hardening.conf
        sysctl -w net.ipv6.conf.all.disable_ipv6=1 &>/dev/null
        apply_ok "IPv6 desabilitado"
    fi
}

# ── RESUMO FINAL ──────────────────────────────────────────────────────────
print_summary() {
    echo ""
    echo -e "${CYAN}${BOLD}════════════════════════════════════════════════════════════════════════${RESET}"
    echo -e "${CYAN}${BOLD}  RESUMO DO HARDENING${RESET}"
    echo -e "${CYAN}${BOLD}════════════════════════════════════════════════════════════════════════${RESET}"
    echo ""
    echo -e "  ${GREEN}Aplicados : $APPLIED${RESET}"
    echo -e "  ${YELLOW}Pulados   : $SKIPPED${RESET}"
    echo -e "  ${RED}Erros     : $ERRORS${RESET}"
    echo ""
    echo -e "  ${DIM}Backups salvos em: $BACKUP_DIR${RESET}"
    echo -e "  ${DIM}Log completo em  : $LOG_FILE${RESET}"
    echo ""

    if [[ $APPLIED -gt 0 ]]; then
        echo -e "  ${YELLOW}${BOLD}ATENÇÃO:${RESET} Execute '${CYAN}sudo audit.sh${RESET}' novamente para verificar o resultado."
    fi

    if $DRY_RUN; then
        echo -e "  ${YELLOW}[DRY-RUN] Nenhuma mudança real foi feita.${RESET}"
    fi

    echo ""
    log "=== Hardening finalizado: APPLIED=$APPLIED SKIPPED=$SKIPPED ERRORS=$ERRORS ==="
}

# ── MAIN ───────────────────────────────────────────────────────────────────
main() {
    parse_args "$@"
    require_root
    mkdir -p "$LOG_DIR"
    LOG_FILE="${LOG_DIR}/hardening_${HOSTNAME_VAR}_${TIMESTAMP}.log"
    print_banner

    section_ssh_root
    section_ssh_protocol
    section_ssh_timeout
    section_ssh_maxauth
    section_ufw
    section_disable_services
    section_sysctl
    section_login_defs
    section_fail2ban
    section_file_perms
    section_ipv6
    print_summary
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    set -euo pipefail
    main "$@"
fi
