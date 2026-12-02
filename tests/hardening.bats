#!/usr/bin/env bats
# Testes dos helpers do hardening.sh em arquivos temporários (nada é alterado no sistema).

setup() {
    ROOT="$(cd "$BATS_TEST_DIRNAME/.." && pwd)"
    # shellcheck source=../hardening.sh
    source "$ROOT/hardening.sh"
    SSHD_CONFIG="$BATS_TEST_TMPDIR/sshd_config"
    LOG_FILE="$BATS_TEST_TMPDIR/hardening.log"
    BACKUP_DIR="$BATS_TEST_TMPDIR/backup"
    printf '%s\n' \
        "# Exemplo" \
        "#PermitRootLogin prohibit-password" \
        "PasswordAuthentication yes" \
        "X11Forwarding no" > "$SSHD_CONFIG"
}

@test "carregar o script com source não executa o hardening" {
    run bash -c "source '$ROOT/hardening.sh' && echo carregado"
    [ "$status" -eq 0 ]
    [ "$output" = "carregado" ]
}

@test "sshd_has ignora maiúsculas/minúsculas e linhas comentadas" {
    sshd_has "PasswordAuthentication" "yes"
    sshd_has "x11forwarding" "no"
    run sshd_has "PermitRootLogin" "prohibit-password"
    [ "$status" -ne 0 ]
}

@test "sshd_set substitui diretiva comentada e faz backup" {
    sshd_set "PermitRootLogin" "no"
    grep -qx "PermitRootLogin no" "$SSHD_CONFIG"
    run grep -q "prohibit-password" "$SSHD_CONFIG"
    [ "$status" -ne 0 ]
    [ -f "${BACKUP_DIR}${SSHD_CONFIG}" ]
    grep -q "prohibit-password" "${BACKUP_DIR}${SSHD_CONFIG}"
}

@test "sshd_set altera diretiva existente" {
    sshd_set "PasswordAuthentication" "no"
    grep -qx "PasswordAuthentication no" "$SSHD_CONFIG"
    [ "$(grep -ci "PasswordAuthentication" "$SSHD_CONFIG")" -eq 1 ]
}

@test "sshd_set adiciona diretiva ausente" {
    sshd_set "MaxAuthTries" "3"
    [ "$(tail -n 1 "$SSHD_CONFIG")" = "MaxAuthTries 3" ]
}

@test "ask_apply em dry-run nunca aplica" {
    DRY_RUN=true
    run ask_apply "Ação de teste"
    [ "$status" -eq 1 ]
    [[ "$output" == *"DRY-RUN"* ]]
}

@test "ask_apply aceita s/sim/y/yes" {
    for answer in s sim y yes S SIM; do
        run ask_apply "Ação de teste" <<< "$answer"
        [ "$status" -eq 0 ]
    done
}

@test "ask_apply recusa e conta como pulado" {
    run ask_apply "Ação de teste" <<< "n"
    [ "$status" -eq 1 ]
    ask_apply "Ação de teste" <<< "" > /dev/null || true
    [ "$SKIPPED" -eq 1 ]
    grep -q "SKIP: Ação de teste" "$LOG_FILE"
}

@test "parse_args: --dry-run e --log" {
    parse_args --dry-run --log /var/tmp/logs
    [ "$DRY_RUN" = true ]
    [ "$LOG_DIR" = "/var/tmp/logs" ]
    parse_args --log=/var/tmp/other
    [ "$LOG_DIR" = "/var/tmp/other" ]
}

@test "parse_args: opção desconhecida falha" {
    run parse_args --dry_run
    [ "$status" -eq 2 ]
}

@test "require_root permite --dry-run sem root" {
    if [ "$EUID" -eq 0 ]; then
        skip "executando como root"
    fi
    DRY_RUN=true
    run require_root
    [ "$status" -eq 0 ]
    DRY_RUN=false
    run require_root
    [ "$status" -eq 1 ]
}
