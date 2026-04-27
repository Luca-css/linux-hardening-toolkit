# Linux Hardening Toolkit — TrustIT

Toolkit completo de auditoria e hardening para servidores Linux.

> **AVISO:** Execute apenas em sistemas sob sua responsabilidade e com autorização. O script `hardening.sh` modifica configurações do sistema operacional.

## Componentes

| Script                  | Tipo       | Descrição                                              |
|-------------------------|------------|--------------------------------------------------------|
| `audit.sh`              | Bash       | Auditoria somente leitura — gera relatório .txt        |
| `hardening.sh`          | Bash       | Hardening interativo — pergunta antes de cada mudança  |
| `report_generator.py`   | Python 3   | Converte relatório .txt em HTML profissional           |

## Compatibilidade

- Ubuntu 20.04 LTS, 22.04 LTS, 24.04 LTS
- Debian 10 (Buster), 11 (Bullseye), 12 (Bookworm)
- CentOS 7, 8, 9 Stream
- RHEL 8, 9
- AlmaLinux 8, 9
- Rocky Linux 8, 9

**Requisitos:**
- Bash 4.0+
- Python 3.8+ (somente para report_generator.py)
- sudo / root

## Uso Rápido

```bash
# 1. Clonar / copiar os arquivos
git clone https://github.com/Luca-css/linux-hardening-toolkit
cd linux-hardening-toolkit
chmod +x audit.sh hardening.sh

# 2. Executar auditoria (somente leitura)
sudo ./audit.sh

# 3. Gerar relatório HTML a partir do .txt gerado
python3 report_generator.py audit_meuservidor_20240101_120000.txt

# 4. (Opcional) Executar hardening interativo
sudo ./hardening.sh
```

## Fluxo Recomendado

```
1. Snapshot/backup do servidor
2. sudo ./audit.sh              → verifica problemas
3. python3 report_generator.py  → relatório HTML para documentação
4. sudo ./hardening.sh          → corrige os problemas encontrados
5. sudo ./audit.sh              → valida as correções
6. python3 report_generator.py  → relatório final pós-hardening
```

## audit.sh — O Que Verifica

| # | Verificação                   | Severity máxima |
|---|-------------------------------|-----------------|
| 1 | Usuários com UID 0            | CRITICAL        |
| 2 | Contas sem senha              | HIGH            |
| 3 | Serviços inseguros no boot    | HIGH            |
| 4 | Portas abertas                | HIGH            |
| 5 | Permissões de arquivos críticos| HIGH           |
| 6 | Configuração do sshd_config   | CRITICAL        |
| 7 | Firewall ativo (ufw/iptables) | CRITICAL        |
| 8 | Logins suspeitos (last/lastb) | HIGH            |
| 9 | Crontabs de todos os usuários | HIGH            |
|10 | Arquivos SUID/SGID            | MEDIUM          |
|11 | Versão do kernel + sysctl     | MEDIUM          |
|12 | fail2ban, auditd, AppArmor    | MEDIUM          |

### Score de Segurança

O script calcula uma pontuação de 0 a 100 baseada na gravidade dos findings:
- CRITICAL = -10 pontos
- HIGH     = -5 pontos
- MEDIUM   = -2 pontos
- LOW      = -1 ponto

**80–100:** Excelente | **60–79:** Razoável | **0–59:** Crítico

## hardening.sh — O Que Corrige

| # | Ação                               | Arquivo modificado              |
|---|------------------------------------|---------------------------------|
| 1 | PermitRootLogin no                 | /etc/ssh/sshd_config            |
| 2 | Protocol 2                         | /etc/ssh/sshd_config            |
| 3 | ClientAliveInterval 300            | /etc/ssh/sshd_config            |
| 4 | MaxAuthTries 3                     | /etc/ssh/sshd_config            |
| 5 | UFW: deny all + allow 22           | ufw                             |
| 6 | Desabilitar telnet/rsh/rlogin      | systemctl                       |
| 7 | Parâmetros sysctl de segurança     | /etc/sysctl.d/99-hardening.conf |
| 8 | Política de senhas                 | /etc/login.defs                 |
| 9 | Instalar e configurar fail2ban     | /etc/fail2ban/jail.local        |
|10 | Corrigir permissões de arquivos    | chmod/chown                     |
|11 | Desabilitar IPv6 (opcional)        | sysctl                          |

### Modo Dry-Run

Execute sem aplicar nenhuma mudança:

```bash
sudo ./hardening.sh --dry-run
```

### Backups

Todos os arquivos modificados são salvos em `/root/hardening_backup_TIMESTAMP/` antes de qualquer alteração.

## report_generator.py — Relatório HTML

```bash
# Gera report.html no mesmo diretório do .txt
python3 report_generator.py audit_servidor_20240101_120000.txt

# Especificar arquivo de saída
python3 report_generator.py audit.txt --output /var/www/html/security_report.html
```

O relatório HTML inclui:
- Gauge circular de score (0–100)
- Cards de resumo por severidade
- Tabela de top findings
- Seções colapsáveis por categoria
- Sugestões de remediação automáticas por finding
- Dark theme responsivo

## Exemplos de Saída

### Terminal (audit.sh)
```
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  6. CONFIGURAÇÃO DO SSH (sshd_config)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  [HIGH]     PermitRootLogin está habilitado ou não definido
             Defina: PermitRootLogin no
  [MEDIUM]   PasswordAuthentication = yes
             Considere desabilitar e usar somente chaves SSH
  [OK]       SSH Protocol 2 em uso (ou padrão seguro)
  [OK]       ClientAliveInterval = 300s
  [OK]       MaxAuthTries = 3

  Score de Segurança: 72/100
```

## Disclaimer

Este toolkit é fornecido sem garantias. O autor e a TrustIT não se responsabilizam por danos causados pelo uso indevido em sistemas de terceiros ou sem autorização. Sempre obtenha permissão antes de executar ferramentas de segurança em qualquer ambiente.
