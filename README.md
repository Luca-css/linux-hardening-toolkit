# linux-hardening-toolkit

Auditoria somente leitura, hardening interativo e relatório HTML para servidores Linux — em Bash e Python.

![CI](https://github.com/Luca-css/linux-hardening-toolkit/actions/workflows/ci.yml/badge.svg)
![Bash](https://img.shields.io/badge/Bash-4%2B-4EAA25?logo=gnubash&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-00d4ff)

## Visão geral

O toolkit cobre o ciclo **auditar → corrigir → validar** em servidores Linux:

| Componente            | Tipo     | O que faz                                                                    |
|-----------------------|----------|------------------------------------------------------------------------------|
| `audit.sh`            | Bash     | 12 verificações de segurança somente leitura; gera relatório `.txt` e score  |
| `hardening.sh`        | Bash     | Aplica correções de forma interativa, pedindo confirmação a cada etapa       |
| `report_generator.py` | Python 3 | Converte o `.txt` do `audit.sh` em um relatório HTML com remediações         |

## Funcionalidades

**audit.sh** (somente leitura)

| #  | Verificação                                         | Severidade máxima |
|----|-----------------------------------------------------|-------------------|
| 1  | Usuários com UID 0                                  | CRITICAL          |
| 2  | Contas com senha vazia ou bloqueada                 | HIGH              |
| 3  | Serviços inseguros habilitados no boot              | HIGH              |
| 4  | Portas abertas (`ss`)                               | HIGH              |
| 5  | Permissões e dono de arquivos críticos              | CRITICAL          |
| 6  | `sshd_config` (root login, senha, protocolo etc.)   | CRITICAL          |
| 7  | Firewall ativo (ufw, firewalld, iptables)           | CRITICAL          |
| 8  | Logins recentes e falhas (`last`/`lastb`)           | HIGH              |
| 9  | Crontabs com comandos suspeitos                     | HIGH              |
| 10 | Arquivos SUID/SGID fora de uma lista conhecida      | MEDIUM            |
| 11 | Atualizações pendentes e parâmetros `sysctl`        | HIGH              |
| 12 | fail2ban, auditd, AppArmor/SELinux                  | HIGH              |

Score de segurança (0–100): cada finding vale 10 pontos e perde 10 (CRITICAL), 5 (HIGH), 2 (MEDIUM) ou 1 (LOW). **80–100** Excelente · **60–79** Razoável · **0–59** Crítico.

**hardening.sh** (interativo, pergunta `Aplicar? [s/N]` antes de cada ação)

| #  | Ação                                            | Onde                               |
|----|-------------------------------------------------|------------------------------------|
| 1  | `PermitRootLogin no`                            | `/etc/ssh/sshd_config`             |
| 2  | `Protocol 2`                                    | `/etc/ssh/sshd_config`             |
| 3  | `ClientAliveInterval 300` / `ClientAliveCountMax 2` | `/etc/ssh/sshd_config`         |
| 4  | `MaxAuthTries 3`                                | `/etc/ssh/sshd_config`             |
| 5  | UFW: deny incoming, allow outgoing, 22/tcp (80/443 opcionais) | `ufw`                |
| 6  | Desabilitar telnet, rsh, rlogin, rexec, finger, vsftpd, xinetd, avahi | `systemctl`  |
| 7  | Parâmetros `sysctl` de rede e kernel            | `/etc/sysctl.d/99-hardening.conf`  |
| 8  | Política de senhas + `libpam-pwquality`         | `/etc/login.defs`                  |
| 9  | Instalar/ativar fail2ban com jail para SSH      | `/etc/fail2ban/jail.local`         |
| 10 | Corrigir permissões de arquivos críticos        | `chmod`/`chown`                    |
| 11 | Desabilitar IPv6 (opcional)                     | `sysctl`                           |

Arquivos alterados são copiados antes para `/root/hardening_backup_<timestamp>/` e todas as ações ficam registradas em log.

**report_generator.py**: gauge de score, cards por severidade, top 10 findings, seções recolhíveis por categoria e sugestão de remediação por palavra-chave. Todo o conteúdo vindo do relatório é escapado no HTML.

## Arquitetura

- Os dois scripts Bash são organizados em funções (`check_*` / `section_*`) chamadas por `main`. O `main` só é executado quando o arquivo é rodado diretamente, então os scripts podem ser carregados com `source` pelos testes.
- `finding()` centraliza a saída colorida, o arquivo `.txt` e os contadores; `compute_score()` calcula o score.
- Os caminhos auditados mais sensíveis (`PASSWD_FILE`, `SHADOW_FILE`, `SSHD_CONFIG`) podem ser sobrescritos por variável de ambiente, o que permite testar com fixtures.
- `report_generator.py` tem um parser (`AuditParser`) que lê o formato do `.txt`, `compute_score()` e `build_html()` sem dependências externas.

## Requisitos

- Bash 4+ e utilitários GNU (Ubuntu 20.04+, Debian 10+, RHEL/CentOS/AlmaLinux/Rocky 8+)
- `sudo`/root para `audit.sh` e `hardening.sh` (exceto `hardening.sh --dry-run`)
- Python 3.8+ para `report_generator.py` (somente biblioteca padrão)

## Uso

```bash
git clone https://github.com/Luca-css/linux-hardening-toolkit
cd linux-hardening-toolkit

# 1. Auditoria (somente leitura); relatório em ./audit_<host>_<data>.txt
sudo ./audit.sh
sudo ./audit.sh --output /var/log/audits

# 2. Relatório HTML (padrão: <arquivo>_report.html ao lado do .txt)
python3 report_generator.py audit_web01_20261202_100000.txt
python3 report_generator.py audit_web01_20261202_100000.txt --output relatorio.html

# 3. Simular o hardening sem alterar nada (pode rodar sem root)
./hardening.sh --dry-run

# 4. Hardening interativo, com log em outro diretório
sudo ./hardening.sh --log /var/log/hardening

# 5. Validar com uma nova auditoria
sudo ./audit.sh
```

Fluxo recomendado: snapshot/backup → `audit.sh` → relatório HTML → `hardening.sh` → `audit.sh` novamente → relatório final.

## Exemplo de saída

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
...
  Score de Segurança: 71/100

  CRITICAL : 1
  HIGH     : 2
  MEDIUM   : 4
  LOW      : 1
  OK       : 2
```

```
$ python3 report_generator.py audit_web01_20261202_100000.txt
[*] Lendo: audit_web01_20261202_100000.txt
[*] Analisando findings...
[*] Findings encontrados: 10
    CRITICAL  : 1
    HIGH      : 2
    MEDIUM    : 4
    LOW       : 1
    OK        : 2
[*] Score de segurança: 71/100
[*] Gerando HTML...
[✔] Relatório salvo em: audit_web01_20261202_100000_report.html
```

## Testes

```bash
# Shell
shellcheck audit.sh hardening.sh
bats tests/

# Python
python -m pip install -r requirements-dev.txt
ruff check .
pytest
```

- `tests/audit.bats` — `finding`, `compute_score`, `parse_args`, detecção de cron suspeito e as verificações de UID 0, senhas e `sshd_config` usando arquivos de fixture (sem root)
- `tests/hardening.bats` — `sshd_has`/`sshd_set` (com backup) em arquivo temporário, `ask_apply`, `--dry-run`/`--log` e `require_root`
- `tests/test_report_generator.py` — parser, categorias, remediações, score, HTML (incluindo escape) e a CLI, usando `tests/fixtures/sample_audit.txt`

O CI (GitHub Actions) executa ShellCheck, bats, ruff e pytest a cada push e pull request.

## Estrutura

```
linux-hardening-toolkit/
├── .github/workflows/ci.yml
├── audit.sh
├── hardening.sh
├── report_generator.py
├── tests/
│   ├── audit.bats
│   ├── hardening.bats
│   ├── test_report_generator.py
│   └── fixtures/sample_audit.txt
├── pyproject.toml          # configuração de pytest e ruff
├── requirements-dev.txt
├── LICENSE
└── README.md
```

## Aviso legal

Execute estas ferramentas **somente em sistemas que você administra ou para os quais possui autorização expressa**. O `hardening.sh` altera configurações do sistema operacional (SSH, firewall, sysctl, PAM, permissões) e pode interromper acessos remotos se usado sem planejamento: faça snapshot/backup e teste antes em ambiente de homologação. O software é fornecido sem garantias e o autor não se responsabiliza por danos decorrentes do uso.

## Licença

Distribuído sob a licença MIT. Consulte o arquivo [LICENSE](LICENSE).
