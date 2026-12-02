#!/usr/bin/env bash
# =============================================================================
# audit.sh — Auditoria de Segurança Linux (somente leitura)
# Compatível com: Ubuntu 20.04+, Debian 10+, CentOS 7+, RHEL 8+, AlmaLinux 8+
#
# Uso: sudo ./audit.sh [--output DIR]
# Gera relatório colorido no terminal E arquivo .txt no diretório de saída.
#
# O script pode ser carregado com `source` (ex.: testes bats) sem executar a
# auditoria: main só roda quando o arquivo é executado diretamente.
# =============================================================================

# ── Cores ──────────────────────────────────────────────────────────────────
RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'
CYAN='\033[0;36m'; BOLD='\033[1m'; DIM='\033[2m'; RESET='\033[0m'

# ── Configurações ──────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT_DIR="$SCRIPT_DIR"
HOSTNAME_VAR="$(hostname -s 2>/dev/null || uname -n)"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
REPORT_FILE=""   # definido em main() após o parsing dos argumentos

# Arquivos auditados (sobrescrevíveis via ambiente, usado nos testes)
PASSWD_FILE="${PASSWD_FILE:-/etc/passwd}"
SHADOW_FILE="${SHADOW_FILE:-/etc/shadow}"
SSHD_CONFIG="${SSHD_CONFIG:-/etc/ssh/sshd_config}"

# Contadores de severidade
CNT_CRITICAL=0
CNT_HIGH=0
CNT_MEDIUM=0
CNT_LOW=0
CNT_OK=0
FINDINGS=()   # Array de findings para o arquivo texto

# ── Helpers ────────────────────────────────────────────────────────────────
usage() {
    echo "Uso: sudo $0 [--output DIR]"
    echo "  --output, -o DIR   diretório do relatório .txt (padrão: diretório do script)"
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --output|-o)
                if [[ $# -lt 2 ]]; then
                    echo "Opção $1 requer um diretório." >&2
                    usage >&2
                    exit 2
                fi
                OUTPUT_DIR="$2"
                shift 2
                ;;
            --output=*)
                OUTPUT_DIR="${1#*=}"
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                # Compatibilidade: diretório de saída como argumento posicional
                OUTPUT_DIR="$1"
                shift
                ;;
        esac
    done
}

print_header() {
    local title="$1"
    echo ""
    echo -e "${CYAN}${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
    echo -e "${CYAN}${BOLD}  $title${RESET}"
    echo -e "${CYAN}${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
    {
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
        echo "  $title"
        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    } >> "$REPORT_FILE"
}

finding() {
    local severity="$1"
    local check="$2"
    local detail="${3:-}"

    case "$severity" in
        CRITICAL)
            echo -e "  ${RED}[CRITICAL]${RESET} ${BOLD}${check}${RESET}"
            echo -e "             ${DIM}${detail}${RESET}"
            ((CNT_CRITICAL++)) || true
            ;;
        HIGH)
            echo -e "  ${RED}[HIGH]    ${RESET} ${check}"
            echo -e "             ${DIM}${detail}${RESET}"
            ((CNT_HIGH++)) || true
            ;;
        MEDIUM)
            echo -e "  ${YELLOW}[MEDIUM]  ${RESET} ${check}"
            echo -e "             ${DIM}${detail}${RESET}"
            ((CNT_MEDIUM++)) || true
            ;;
        LOW)
            echo -e "  ${YELLOW}[LOW]     ${RESET} ${check}"
            echo -e "             ${DIM}${detail}${RESET}"
            ((CNT_LOW++)) || true
            ;;
        OK)
            echo -e "  ${GREEN}[OK]      ${RESET} ${check}"
            ((CNT_OK++)) || true
            ;;
    esac

    echo "  [$severity] $check" >> "$REPORT_FILE"
    if [[ -n "$detail" ]]; then
        echo "             $detail" >> "$REPORT_FILE"
    fi
    FINDINGS+=("$severity|$check|$detail")
}

require_root() {
    if [[ $EUID -ne 0 ]]; then
        echo -e "${RED}Este script requer privilégios root. Execute com sudo.${RESET}" >&2
        exit 1
    fi
}

# ── Banner ─────────────────────────────────────────────────────────────────
print_banner() {
    clear
    echo -e "${CYAN}"
    echo " ╔══════════════════════════════════════════════════════════════╗"
    echo " ║         Linux Security Audit Toolkit — TrustIT              ║"
    echo " ║              github.com/Luca-css                            ║"
    echo " ╚══════════════════════════════════════════════════════════════╝"
    echo -e "${RESET}"
    echo -e "${DIM}Host    : ${HOSTNAME_VAR}${RESET}"
    echo -e "${DIM}Data    : $(date '+%d/%m/%Y %H:%M:%S')${RESET}"
    echo -e "${DIM}Kernel  : $(uname -r)${RESET}"
    echo -e "${DIM}OS      : $(grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '"' || echo 'Desconhecido')${RESET}"
    echo -e "${DIM}Relatório: $REPORT_FILE${RESET}"
    echo ""

    {
        echo "====================================================================="
        echo "  Linux Security Audit Toolkit — TrustIT"
        echo "====================================================================="
        echo "Host    : ${HOSTNAME_VAR}"
        echo "Data    : $(date '+%d/%m/%Y %H:%M:%S')"
        echo "Kernel  : $(uname -r)"
        echo "OS      : $(grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '"' || echo 'Desconhecido')"
        echo ""
    } > "$REPORT_FILE"
}

# ── VERIFICAÇÃO 1: Usuários com UID 0 ──────────────────────────────────────
check_uid0() {
    print_header "1. USUÁRIOS COM UID 0 (ROOT DUPLICADO)"

    local uid0_users
    uid0_users=$(awk -F: '($3 == 0) {print $1}' "$PASSWD_FILE")
    local count
    count=$(echo "$uid0_users" | grep -c "." || true)

    if [[ $count -gt 1 ]]; then
        finding "CRITICAL" "Múltiplos usuários com UID 0 detectados" "$(echo "$uid0_users" | tr '\n' ' ')"
    elif [[ "$uid0_users" == "root" ]]; then
        finding "OK" "Apenas root possui UID 0"
    else
        finding "HIGH" "UID 0 em usuário inesperado: $uid0_users" ""
    fi
}

# ── VERIFICAÇÃO 2: Contas sem senha ───────────────────────────────────────
check_empty_passwords() {
    print_header "2. CONTAS SEM SENHA"

    local no_pass
    no_pass=$(awk -F: '($2 == "" || $2 == "!!" || $2 == "!") {print $1}' "$SHADOW_FILE" 2>/dev/null || true)

    if [[ -z "$no_pass" ]]; then
        finding "OK" "Nenhuma conta com senha vazia ou bloqueada encontrada"
    else
        local count
        count=$(echo "$no_pass" | grep -c "." || true)
        finding "HIGH" "$count conta(s) com senha vazia/bloqueada" "Contas: $(echo "$no_pass" | tr '\n' ' ')"
    fi

    # Contas com ! (lock) mas que ainda podem usar chaves SSH
    local locked_ssh
    locked_ssh=$(awk -F: '($2 ~ /^!/) {print $1}' "$SHADOW_FILE" 2>/dev/null | grep -v "^#" || true)
    if [[ -n "$locked_ssh" ]]; then
        finding "LOW" "Contas bloqueadas (!) ainda podem usar chave SSH" "$(echo "$locked_ssh" | tr '\n' ' ')"
    fi
}

# ── VERIFICAÇÃO 3: Serviços no boot ───────────────────────────────────────
check_services() {
    print_header "3. SERVIÇOS HABILITADOS NO BOOT"

    local risky_services=("telnet" "rsh" "rlogin" "rexec" "finger" "tftp" "ftp" "chargen" "daytime" "echo" "discard")
    local found_risky=0

    if command -v systemctl &>/dev/null; then
        local enabled
        enabled=$(systemctl list-unit-files --type=service --state=enabled 2>/dev/null | awk '{print $1}' | grep -v "UNIT\|legacy\|static" || true)
        local count
        count=$(echo "$enabled" | grep -c "." || true)
        echo -e "  ${DIM}Total de serviços habilitados: $count${RESET}"
        echo "  Total de serviços habilitados: $count" >> "$REPORT_FILE"

        for svc in "${risky_services[@]}"; do
            if echo "$enabled" | grep -q "^${svc}" 2>/dev/null; then
                finding "HIGH" "Serviço inseguro habilitado: $svc" "Desabilite com: systemctl disable --now $svc"
                ((found_risky++)) || true
            fi
        done

        # Verificar serviços específicos comuns e potencialmente desnecessários
        for svc in "avahi-daemon" "cups" "bluetooth" "nfs-server" "rpcbind"; do
            if systemctl is-enabled "$svc" &>/dev/null 2>&1; then
                finding "LOW" "Serviço dispensável habilitado: $svc" "Avalie a necessidade e desabilite se não usado"
            fi
        done
    else
        finding "MEDIUM" "systemctl não disponível" "Use SysV init — verifique /etc/init.d/ manualmente"
    fi

    if [[ $found_risky -eq 0 ]]; then
        finding "OK" "Nenhum serviço de rede inseguro (telnet/rsh/etc) habilitado"
    fi
}

# ── VERIFICAÇÃO 4: Portas abertas ─────────────────────────────────────────
check_open_ports() {
    print_header "4. PORTAS ABERTAS (ss / netstat)"

    if command -v ss &>/dev/null; then
        local listening
        listening=$(ss -tlnp 2>/dev/null || true)
        echo "" && echo "$listening" | head -20
        echo "" >> "$REPORT_FILE" && echo "$listening" | head -20 >> "$REPORT_FILE"

        # Portas perigosas
        for port in 23 69 512 513 514 515 111 2049 135 139 445; do
            if echo "$listening" | grep -q ":${port}\b"; then
                finding "HIGH" "Porta potencialmente perigosa aberta: $port" "Verifique o serviço e bloqueie se não necessário"
            fi
        done

        # SSH em porta padrão
        if echo "$listening" | grep -q ":22\b"; then
            finding "LOW" "SSH na porta padrão (22)" "Considere mudar para porta não padrão"
        else
            finding "OK" "SSH não está na porta padrão 22"
        fi
    else
        finding "MEDIUM" "ss não disponível" "Instale iproute2 ou use netstat"
    fi
}

# ── VERIFICAÇÃO 5: Permissões de arquivos críticos ─────────────────────────
check_file_permissions() {
    print_header "5. PERMISSÕES DE ARQUIVOS CRÍTICOS"

    declare -A expected_perms=(
        ["/etc/passwd"]="644"
        ["/etc/shadow"]="640"
        ["/etc/group"]="644"
        ["/etc/gshadow"]="640"
        ["/etc/sudoers"]="440"
        ["/etc/ssh/sshd_config"]="600"
        ["/boot/grub2/grub.cfg"]="600"
        ["/etc/crontab"]="600"
    )

    for file in "${!expected_perms[@]}"; do
        [[ -f "$file" ]] || continue
        local actual
        actual=$(stat -c "%a" "$file" 2>/dev/null || echo "???")
        local owner
        owner=$(stat -c "%U:%G" "$file" 2>/dev/null || echo "???")
        local expected="${expected_perms[$file]}"

        if [[ "$actual" -le "$expected" ]] 2>/dev/null; then
            finding "OK" "$file — permissão $actual (esperado <= $expected)"
        else
            finding "HIGH" "Permissão incorreta em $file" "Atual: $actual | Esperado: $expected | Dono: $owner"
        fi
    done

    # Verifica se /etc/passwd e /etc/shadow têm dono root
    for f in /etc/passwd /etc/shadow /etc/sudoers; do
        [[ -f "$f" ]] || continue
        local owner
        owner=$(stat -c "%U" "$f" 2>/dev/null || echo "?")
        if [[ "$owner" != "root" ]]; then
            finding "CRITICAL" "$f não pertence ao root" "Dono atual: $owner — CORRIJA IMEDIATAMENTE"
        fi
    done
}

# ── VERIFICAÇÃO 6: Configuração do SSH ────────────────────────────────────
check_ssh_config() {
    print_header "6. CONFIGURAÇÃO DO SSH (sshd_config)"

    local sshd_config="$SSHD_CONFIG"
    if [[ ! -f "$sshd_config" ]]; then
        finding "MEDIUM" "sshd_config não encontrado" "SSH pode não estar instalado"
        return
    fi

    # PermitRootLogin
    local prl
    prl=$(grep -i "^\s*PermitRootLogin" "$sshd_config" | awk '{print $2}' | tail -1 | tr '[:upper:]' '[:lower:]' || true)
    case "$prl" in
        "no")              finding "OK" "PermitRootLogin = no (correto)" ;;
        "prohibit-password"|"forced-commands-only")
                           finding "MEDIUM" "PermitRootLogin = $prl" "Melhor definir 'no' explicitamente" ;;
        "yes"|"")          finding "HIGH" "PermitRootLogin está habilitado ou não definido" "Defina: PermitRootLogin no" ;;
        *)                 finding "MEDIUM" "PermitRootLogin = $prl (valor incomum)" "" ;;
    esac

    # PasswordAuthentication
    local pwa
    pwa=$(grep -i "^\s*PasswordAuthentication" "$sshd_config" | awk '{print $2}' | tail -1 | tr '[:upper:]' '[:lower:]' || true)
    case "$pwa" in
        "no")  finding "OK" "PasswordAuthentication = no (autenticação por chave apenas)" ;;
        "yes") finding "MEDIUM" "PasswordAuthentication = yes" "Considere desabilitar e usar somente chaves SSH" ;;
        "")    finding "LOW"    "PasswordAuthentication não definido (padrão yes)" "Defina explicitamente PasswordAuthentication no" ;;
    esac

    # Protocol
    local proto
    proto=$(grep -i "^\s*Protocol" "$sshd_config" | awk '{print $2}' | tail -1 || true)
    if [[ "$proto" == "1" ]]; then
        finding "CRITICAL" "SSH Protocol 1 habilitado" "Protocol 1 possui vulnerabilidades críticas — use Protocol 2"
    else
        finding "OK" "SSH Protocol 2 em uso (ou padrão seguro)"
    fi

    # ClientAliveInterval
    local cai
    cai=$(grep -i "^\s*ClientAliveInterval" "$sshd_config" | awk '{print $2}' | tail -1 || true)
    if [[ -z "$cai" || "$cai" -eq 0 ]]; then
        finding "LOW" "ClientAliveInterval não configurado" "Sessões SSH podem ficar abertas indefinidamente"
    elif [[ "$cai" -gt 600 ]]; then
        finding "LOW" "ClientAliveInterval muito alto: ${cai}s" "Recomendado: 300 a 600 segundos"
    else
        finding "OK" "ClientAliveInterval = ${cai}s"
    fi

    # MaxAuthTries
    local mat
    mat=$(grep -i "^\s*MaxAuthTries" "$sshd_config" | awk '{print $2}' | tail -1 || true)
    mat="${mat:-6}"   # padrão do OpenSSH quando não definido
    if [[ -n "$mat" && "$mat" -gt 4 ]]; then
        finding "MEDIUM" "MaxAuthTries = $mat (valor alto)" "Recomendado: MaxAuthTries 3"
    else
        finding "OK" "MaxAuthTries = ${mat:-padrão}"
    fi

    # X11Forwarding
    local x11
    x11=$(grep -i "^\s*X11Forwarding" "$sshd_config" | awk '{print $2}' | tail -1 | tr '[:upper:]' '[:lower:]' || true)
    if [[ "$x11" == "yes" ]]; then
        finding "LOW" "X11Forwarding habilitado" "Desabilite se não precisar de sessões gráficas remotas"
    else
        finding "OK" "X11Forwarding desabilitado (ou padrão)"
    fi
}

# ── VERIFICAÇÃO 7: Firewall ────────────────────────────────────────────────
check_firewall() {
    print_header "7. FIREWALL (ufw / iptables / firewalld)"

    local found_fw=false

    # UFW
    if command -v ufw &>/dev/null; then
        local ufw_status
        ufw_status=$(ufw status 2>/dev/null | head -1 || true)
        if echo "$ufw_status" | grep -qi "active"; then
            finding "OK" "UFW está ativo"
            found_fw=true
        else
            finding "HIGH" "UFW instalado mas INATIVO" "Execute: ufw enable"
        fi
    fi

    # firewalld
    if command -v firewall-cmd &>/dev/null; then
        if systemctl is-active firewalld &>/dev/null 2>&1; then
            finding "OK" "firewalld está ativo"
            found_fw=true
        else
            finding "HIGH" "firewalld instalado mas INATIVO" "Execute: systemctl start firewalld"
        fi
    fi

    # iptables (fallback)
    if command -v iptables &>/dev/null; then
        local rules_count
        rules_count=$(iptables -L 2>/dev/null | grep -c "^ACCEPT\|^DROP\|^REJECT" || true)
        if [[ "$rules_count" -gt 3 ]]; then
            finding "OK" "iptables com $rules_count regras ativas"
            found_fw=true
        elif ! $found_fw; then
            finding "MEDIUM" "iptables sem regras significativas" "Configure um firewall ativo"
        fi
    fi

    if ! $found_fw; then
        finding "CRITICAL" "Nenhum firewall ativo detectado" "Instale e configure ufw, firewalld ou iptables"
    fi
}

# ── VERIFICAÇÃO 8: Últimos logins suspeitos ───────────────────────────────
check_logins() {
    print_header "8. ÚLTIMOS LOGINS (last / lastb)"

    echo -e "  ${DIM}Últimos 10 logins:${RESET}"
    echo "  Últimos 10 logins:" >> "$REPORT_FILE"
    last -n 10 -a 2>/dev/null | head -10 | while IFS= read -r line; do
        echo "    $line"
        echo "    $line" >> "$REPORT_FILE"
    done

    # Tentativas de login falhas
    if command -v lastb &>/dev/null; then
        local fail_count
        fail_count=$(lastb 2>/dev/null | wc -l || true)
        fail_count=$((fail_count - 2))  # remove linhas de cabeçalho
        if [[ $fail_count -gt 50 ]]; then
            finding "HIGH" "Alto número de falhas de login: $fail_count" "Possível ataque de força bruta — verifique fail2ban"
        elif [[ $fail_count -gt 10 ]]; then
            finding "MEDIUM" "Múltiplas falhas de login: $fail_count" "Monitore com: lastb | head -20"
        else
            finding "OK" "Poucas ou nenhuma tentativa de login falha ($fail_count)"
        fi
    else
        finding "LOW" "lastb não disponível" "Não foi possível verificar logins falhados"
    fi

    # Verificar logins de root remotos recentes
    local root_remote
    root_remote=$(last root 2>/dev/null | grep -v "tty\|pts/0\|reboot\|wtmp" | head -5 || true)
    if [[ -n "$root_remote" ]]; then
        finding "MEDIUM" "Logins remotos de root detectados recentemente" ""
        echo "$root_remote" | head -3 | while IFS= read -r line; do
            echo -e "  ${DIM}  $line${RESET}"
        done
    fi
}

# ── VERIFICAÇÃO 9: Crontabs ───────────────────────────────────────────────
# Retorna 0 se a linha de cron contém padrões comuns de download/execução
is_suspicious_cron_line() {
    grep -qE "(wget|curl|bash|/tmp/|/dev/shm|nc |ncat|python.*-c|perl.*-e|base64.*|eval)" <<< "$1"
}

check_crontabs() {
    print_header "9. CRONTABS DE TODOS OS USUÁRIOS"

    local cron_dirs=("/var/spool/cron" "/var/spool/cron/crontabs")
    local found_cron=0

    for dir in "${cron_dirs[@]}"; do
        [[ -d "$dir" ]] || continue
        while IFS= read -r -d '' cron_file; do
            local user
            user=$(basename "$cron_file")
            echo -e "  ${DIM}Crontab de $user:${RESET}"
            echo "  Crontab de $user:" >> "$REPORT_FILE"
            # Process substitution (e não pipe) para que finding() atualize os contadores
            while IFS= read -r line; do
                echo "    $line"
                echo "    $line" >> "$REPORT_FILE"
                if is_suspicious_cron_line "$line"; then
                    finding "HIGH" "Cron suspeito em $user" "Linha: $line"
                fi
            done < <(grep -v "^#\|^$" "$cron_file" | head -10)
            ((found_cron++)) || true
        done < <(find "$dir" -type f -print0 2>/dev/null)
    done

    # /etc/cron.d /etc/cron.daily etc.
    for cron_dir in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
        [[ -d "$cron_dir" ]] && {
            local items
            items=$(find "$cron_dir" -mindepth 1 -maxdepth 1 ! -name '.*' 2>/dev/null | wc -l)
            echo -e "  ${DIM}$cron_dir: $items arquivo(s)${RESET}"
            echo "  $cron_dir: $items arquivo(s)" >> "$REPORT_FILE"
        }
    done

    if [[ $found_cron -eq 0 ]]; then
        finding "OK" "Nenhum crontab de usuário encontrado"
    fi
}

# ── VERIFICAÇÃO 10: SUID/SGID ──────────────────────────────────────────────
check_suid_sgid() {
    print_header "10. ARQUIVOS SUID/SGID EM /usr E /bin"

    local suid_files
    suid_files=$(find /usr /bin /sbin -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null | sort)
    local count
    count=$(echo "$suid_files" | grep -c "." || true)

    echo -e "  ${DIM}Total de arquivos SUID/SGID encontrados: $count${RESET}"
    echo "  Total de arquivos SUID/SGID encontrados: $count" >> "$REPORT_FILE"

    # Binários SUID legítimos comuns
    local legit=(
        "/usr/bin/sudo" "/usr/bin/su" "/bin/su"
        "/usr/bin/passwd" "/usr/bin/newgrp" "/usr/bin/chsh" "/usr/bin/chfn"
        "/usr/bin/pkexec" "/usr/lib/openssh/ssh-keysign"
        "/usr/bin/mount" "/usr/bin/umount" "/bin/mount" "/bin/umount"
        "/usr/bin/ping" "/bin/ping"
        "/usr/bin/fusermount" "/usr/bin/fusermount3"
    )

    local suspicious=0
    while IFS= read -r f; do
        [[ -z "$f" ]] && continue
        local is_legit=false
        for l in "${legit[@]}"; do
            [[ "$f" == "$l" ]] && is_legit=true && break
        done

        echo "    $f" >> "$REPORT_FILE"
        if ! $is_legit; then
            finding "MEDIUM" "SUID/SGID incomum: $f" "Verifique a necessidade deste bit"
            ((suspicious++)) || true
        fi
    done <<< "$suid_files"

    if [[ $suspicious -eq 0 ]]; then
        finding "OK" "Nenhum SUID/SGID suspeito encontrado nos diretórios verificados"
    else
        echo -e "  ${YELLOW}$suspicious arquivo(s) SUID/SGID incomuns encontrados${RESET}"
    fi
}

# ── VERIFICAÇÃO 11: Kernel e patches ──────────────────────────────────────
check_kernel() {
    print_header "11. VERSÃO DO KERNEL E ATUALIZAÇÕES"

    echo -e "  ${DIM}Kernel: $(uname -r)${RESET}"
    echo "  Kernel: $(uname -r)" >> "$REPORT_FILE"

    # Verifica se há atualizações pendentes (se apt disponível)
    if command -v apt-get &>/dev/null; then
        local updates
        updates=$(apt-get -s upgrade 2>/dev/null | grep -c "^Inst" || true)
        if [[ "$updates" -gt 50 ]]; then
            finding "HIGH" "$updates atualizações pendentes (apt)" "Execute: apt-get upgrade"
        elif [[ "$updates" -gt 0 ]]; then
            finding "MEDIUM" "$updates atualizações pendentes (apt)" "Execute: apt-get upgrade"
        else
            finding "OK" "Sistema atualizado (apt)"
        fi
    elif command -v yum &>/dev/null || command -v dnf &>/dev/null; then
        local cmd="yum"
        command -v dnf &>/dev/null && cmd="dnf"
        local updates
        updates=$("$cmd" check-update 2>/dev/null | grep -c "." || true)
        if [[ "$updates" -gt 5 ]]; then
            finding "MEDIUM" "$updates atualizações pendentes ($cmd)" "Execute: $cmd update"
        else
            finding "OK" "Sistema atualizado ($cmd)"
        fi
    fi

    # Verifica parâmetros de segurança do kernel via sysctl
    print_header "11b. PARÂMETROS SYSCTL DE SEGURANÇA"

    declare -A sysctl_checks=(
        ["net.ipv4.ip_forward"]="0"
        ["net.ipv4.conf.all.rp_filter"]="1"
        ["net.ipv4.tcp_syncookies"]="1"
        ["net.ipv4.conf.all.accept_redirects"]="0"
        ["net.ipv4.conf.all.send_redirects"]="0"
        ["net.ipv4.conf.all.accept_source_route"]="0"
        ["kernel.randomize_va_space"]="2"
        ["fs.suid_dumpable"]="0"
    )

    for param in "${!sysctl_checks[@]}"; do
        local expected="${sysctl_checks[$param]}"
        local actual
        actual=$(sysctl -n "$param" 2>/dev/null || echo "N/A")
        if [[ "$actual" == "$expected" ]]; then
            finding "OK" "$param = $actual"
        elif [[ "$actual" == "N/A" ]]; then
            finding "LOW" "$param não disponível neste kernel" ""
        else
            finding "MEDIUM" "$param = $actual (esperado: $expected)" "Ajuste em /etc/sysctl.conf"
        fi
    done
}

# ── VERIFICAÇÃO 12: fail2ban e auditd ─────────────────────────────────────
check_security_tools() {
    print_header "12. FERRAMENTAS DE SEGURANÇA (fail2ban, auditd)"

    if command -v fail2ban-client &>/dev/null; then
        if systemctl is-active fail2ban &>/dev/null 2>&1; then
            local jails
            jails=$(fail2ban-client status 2>/dev/null | grep "Jail list" | cut -d: -f2 | tr -d ' ' || true)
            finding "OK" "fail2ban ativo" "Jails: ${jails:-nenhum configurado}"
        else
            finding "MEDIUM" "fail2ban instalado mas INATIVO" "systemctl start fail2ban"
        fi
    else
        finding "MEDIUM" "fail2ban não instalado" "Instale com: apt install fail2ban"
    fi

    if command -v auditctl &>/dev/null; then
        if systemctl is-active auditd &>/dev/null 2>&1; then
            finding "OK" "auditd (Linux Audit) ativo"
        else
            finding "LOW" "auditd instalado mas inativo" "systemctl start auditd"
        fi
    else
        finding "LOW" "auditd não instalado" "Recomendado para rastreamento de atividades"
    fi

    # AppArmor / SELinux
    if command -v aa-status &>/dev/null; then
        local aa
        aa=$(aa-status 2>/dev/null | head -1 || true)
        if echo "$aa" | grep -qi "enabled\|loaded"; then
            finding "OK" "AppArmor está ativo"
        else
            finding "MEDIUM" "AppArmor disponível mas inativo" "aa-enforce /etc/apparmor.d/*"
        fi
    elif command -v getenforce &>/dev/null; then
        local se
        se=$(getenforce 2>/dev/null || true)
        case "$se" in
            "Enforcing")  finding "OK" "SELinux em modo Enforcing" ;;
            "Permissive") finding "MEDIUM" "SELinux em modo Permissive" "setenforce 1 && edite /etc/selinux/config" ;;
            "Disabled")   finding "HIGH"   "SELinux desabilitado" "Habilite em /etc/selinux/config" ;;
        esac
    else
        finding "LOW" "Nenhum MAC (AppArmor/SELinux) detectado" ""
    fi
}

# ── RELATÓRIO FINAL ────────────────────────────────────────────────────────
# Score 0–100: cada finding vale 10 pontos; CRITICAL perde 10, HIGH 5,
# MEDIUM 2 e LOW 1. Uso: compute_score CRITICAL HIGH MEDIUM LOW OK
compute_score() {
    local critical="$1" high="$2" medium="$3" low="$4" ok="$5"
    local total=$((critical + high + medium + low + ok))
    local issues=$((critical * 10 + high * 5 + medium * 2 + low * 1))
    local max_possible=$((total * 10))
    local score=0
    if [[ $max_possible -gt 0 ]]; then
        score=$(( (max_possible - issues) * 100 / max_possible ))
    fi
    if [[ $score -lt 0 ]]; then
        score=0
    fi
    echo "$score"
}

print_score() {
    local score
    score=$(compute_score "$CNT_CRITICAL" "$CNT_HIGH" "$CNT_MEDIUM" "$CNT_LOW" "$CNT_OK")

    local score_color
    if   [[ $score -ge 80 ]]; then score_color="$GREEN"
    elif [[ $score -ge 60 ]]; then score_color="$YELLOW"
    else                            score_color="$RED"
    fi

    echo ""
    echo -e "${CYAN}${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
    echo -e "${CYAN}${BOLD}  RESULTADO FINAL DA AUDITORIA${RESET}"
    echo -e "${CYAN}${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
    echo ""
    echo -e "  Score de Segurança: ${score_color}${BOLD}${score}/100${RESET}"
    echo ""
    echo -e "  ${RED}CRITICAL : $CNT_CRITICAL${RESET}"
    echo -e "  ${RED}HIGH     : $CNT_HIGH${RESET}"
    echo -e "  ${YELLOW}MEDIUM   : $CNT_MEDIUM${RESET}"
    echo -e "  ${YELLOW}LOW      : $CNT_LOW${RESET}"
    echo -e "  ${GREEN}OK       : $CNT_OK${RESET}"
    echo ""
    echo -e "  Relatório salvo em: ${CYAN}$REPORT_FILE${RESET}"
    echo ""

    {
        echo ""
        echo "====================================================================="
        echo "  RESULTADO FINAL DA AUDITORIA"
        echo "====================================================================="
        echo ""
        echo "  Score de Segurança : $score / 100"
        echo ""
        echo "  CRITICAL : $CNT_CRITICAL"
        echo "  HIGH     : $CNT_HIGH"
        echo "  MEDIUM   : $CNT_MEDIUM"
        echo "  LOW      : $CNT_LOW"
        echo "  OK       : $CNT_OK"
        echo ""
        echo "  Gerado em: $(date '+%d/%m/%Y %H:%M:%S')"
        echo "====================================================================="
    } >> "$REPORT_FILE"
}

# ── MAIN ───────────────────────────────────────────────────────────────────
main() {
    parse_args "$@"
    require_root
    mkdir -p "$OUTPUT_DIR"
    REPORT_FILE="${OUTPUT_DIR}/audit_${HOSTNAME_VAR}_${TIMESTAMP}.txt"
    print_banner

    check_uid0
    check_empty_passwords
    check_services
    check_open_ports
    check_file_permissions
    check_ssh_config
    check_firewall
    check_logins
    check_crontabs
    check_suid_sgid
    check_kernel
    check_security_tools
    print_score
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    set -euo pipefail
    main "$@"
fi
