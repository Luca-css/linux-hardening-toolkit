#!/usr/bin/env python3
"""
report_generator.py — Gerador de Relatório HTML a partir do audit.sh
Lê o arquivo .txt de auditoria e gera um relatório HTML profissional.

Uso:
    python3 report_generator.py audit_hostname_20240101_120000.txt
    python3 report_generator.py audit_hostname_20240101_120000.txt --output report.html
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import defaultdict
from datetime import datetime
from html import escape
from pathlib import Path

# ── Categorias reconhecidas ────────────────────────────────────────────────
CATEGORIES = {
    "1.":  "Usuários UID 0",
    "2.":  "Contas sem Senha",
    "3.":  "Serviços no Boot",
    "4.":  "Portas Abertas",
    "5.":  "Permissões de Arquivos",
    "6.":  "Configuração SSH",
    "7.":  "Firewall",
    "8.":  "Logins",
    "9.":  "Crontabs",
    "10.": "SUID/SGID",
    "11.": "Kernel e Sysctl",
    "12.": "Ferramentas de Segurança",
}

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "OK"]
SEVERITY_ORDER = {sev: i for i, sev in enumerate(SEVERITIES)}

# Peso de cada severidade no score (mesma regra do audit.sh)
SEVERITY_PENALTY = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1, "OK": 0}

SEVERITY_META = {
    "CRITICAL": {"color": "#f85149", "bg": "rgba(248,81,73,0.12)",  "border": "rgba(248,81,73,0.35)",  "icon": "🔴", "label": "Crítico"},
    "HIGH":     {"color": "#ff7b72", "bg": "rgba(248,81,73,0.08)",  "border": "rgba(248,81,73,0.25)",  "icon": "🟠", "label": "Alto"},
    "MEDIUM":   {"color": "#e3b341", "bg": "rgba(227,179,65,0.10)", "border": "rgba(227,179,65,0.30)", "icon": "🟡", "label": "Médio"},
    "LOW":      {"color": "#79c0ff", "bg": "rgba(121,192,255,0.08)","border": "rgba(121,192,255,0.25)","icon": "🔵", "label": "Baixo"},
    "OK":       {"color": "#56d364", "bg": "rgba(86,211,100,0.08)", "border": "rgba(86,211,100,0.25)", "icon": "✅", "label": "OK"},
}

REMEDIATION = {
    "PermitRootLogin": "Edite /etc/ssh/sshd_config: PermitRootLogin no — reinicie o sshd.",
    "PasswordAuthentication": "Edite /etc/ssh/sshd_config: PasswordAuthentication no — use autenticação por chave.",
    "Protocol": "Edite /etc/ssh/sshd_config: Protocol 2 — nunca use Protocol 1.",
    "UFW": "Execute: ufw default deny incoming && ufw allow 22/tcp && ufw enable",
    "firewalld": "Execute: systemctl enable --now firewalld && firewall-cmd --permanent --add-service=ssh && firewall-cmd --reload",
    "fail2ban": "Execute: apt install fail2ban -y && systemctl enable --now fail2ban",
    "SUID": "Remova bits SUID desnecessários: chmod u-s /caminho/para/arquivo",
    "ip_forward": "Edite /etc/sysctl.d/99-hardening.conf: net.ipv4.ip_forward = 0 — execute sysctl -p",
    "syncookies": "Edite /etc/sysctl.d/99-hardening.conf: net.ipv4.tcp_syncookies = 1",
    "randomize_va_space": "Edite /etc/sysctl.d/99-hardening.conf: kernel.randomize_va_space = 2",
    "UID 0": "Remova o bit UID 0 de contas não-root: usermod -u <novo_uid> <usuario>",
    "senha vazia": "Defina uma senha: passwd <usuario> ou bloqueie a conta: passwd -l <usuario>",
    "telnet": "Execute: systemctl disable --now telnet",
    "AppArmor": "Execute: aa-enforce /etc/apparmor.d/* && systemctl enable --now apparmor",
    "SELinux": "Edite /etc/selinux/config: SELINUX=enforcing — reinicie o servidor",
}

# ── Parser ─────────────────────────────────────────────────────────────────
class AuditParser:
    FINDING_RE = re.compile(
        r"^\s*\[(CRITICAL|HIGH|MEDIUM|LOW|OK)\]\s+(.+?)(?:\s*$)",
        re.IGNORECASE
    )
    DETAIL_RE = re.compile(r"^\s{13}(.+)")
    SCORE_RE  = re.compile(r"Score de Segurança\s*[:\-]?\s*(\d+)\s*/\s*100", re.IGNORECASE)
    # Cabeçalho de seção: "1. ...", "10. ...", "11b. ..."
    SECTION_RE = re.compile(r"^(\d+)[a-z]?\.\s")

    def __init__(self):
        self.findings:   list[dict] = []
        self.score:      int | None = None
        self.host:       str = "Desconhecido"
        self.date:       str = ""
        self.kernel:     str = ""
        self.os:         str = ""
        self.current_section: str = "Geral"

    def parse(self, text: str) -> None:
        lines        = text.splitlines()
        last_finding = None

        for line in lines:
            # Metadados do cabeçalho
            if line.startswith("Host"):
                self.host   = line.split(":")[-1].strip()
            elif line.startswith("Data"):
                self.date   = line.split(":", 1)[-1].strip()
            elif line.startswith("Kernel"):
                self.kernel = line.split(":", 1)[-1].strip()
            elif line.startswith("OS"):
                self.os     = line.split(":", 1)[-1].strip()

            # Score
            m = self.SCORE_RE.search(line)
            if m:
                self.score = int(m.group(1))
                continue

            # Detecta cabeçalho de seção (o número exato evita que "10." case com "1.")
            m = self.SECTION_RE.match(line.strip())
            if m and f"{m.group(1)}." in CATEGORIES:
                self.current_section = CATEGORIES[f"{m.group(1)}."]

            # Finding
            m = self.FINDING_RE.match(line)
            if m:
                severity = m.group(1).upper()
                check    = m.group(2).strip()
                last_finding = {
                    "severity": severity,
                    "check":    check,
                    "detail":   "",
                    "category": self.current_section,
                }
                self.findings.append(last_finding)
                continue

            # Detalhe do finding anterior
            m = self.DETAIL_RE.match(line)
            if m and last_finding:
                last_finding["detail"] = m.group(1).strip()

    def counts(self) -> dict:
        c = defaultdict(int)
        for f in self.findings:
            c[f["severity"]] += 1
        return dict(c)

    def by_category(self) -> dict:
        result = defaultdict(list)
        for f in self.findings:
            result[f["category"]].append(f)
        return dict(result)

    def get_remediation(self, finding: dict) -> str:
        """Tenta encontrar uma sugestão de remediação baseada em palavras-chave."""
        text = f"{finding['check']} {finding['detail']}".lower()
        for kw, rem in REMEDIATION.items():
            if kw.lower() in text:
                return rem
        return ""

# ── Score ──────────────────────────────────────────────────────────────────
def compute_score(counts: dict) -> int:
    """Calcula o score 0–100 a partir das contagens por severidade.

    Cada finding vale 10 pontos; CRITICAL perde 10, HIGH 5, MEDIUM 2 e LOW 1.
    Sem nenhum finding o score é 100.
    """
    total = sum(counts.get(sev, 0) for sev in SEVERITIES)
    if total == 0:
        return 100
    issues = sum(counts.get(sev, 0) * SEVERITY_PENALTY[sev] for sev in SEVERITIES)
    max_pts = total * 10
    return max(0, int((max_pts - issues) / max_pts * 100))


def score_label(score: int) -> tuple[str, str]:
    """Retorna (cor, rótulo) para o score."""
    if score >= 80:
        return "#56d364", "Excelente"
    if score >= 60:
        return "#e3b341", "Razoável"
    return "#f85149", "Crítico"


def default_output_path(input_path: Path) -> Path:
    """audit_host_x.txt → audit_host_x_report.html (mesmo diretório)."""
    return input_path.with_name(f"{input_path.stem}_report.html")


# ── HTML Generator ─────────────────────────────────────────────────────────
def score_gauge_svg(score: int) -> str:
    """Gera SVG de gauge circular (0–100)."""
    radius    = 54
    cx, cy    = 70, 70
    circumf   = 2 * 3.14159 * radius
    dash      = (score / 100) * circumf
    gap       = circumf - dash
    color, label = score_label(score)

    return f"""<svg viewBox="0 0 140 140" width="140" height="140" style="display:block;margin:0 auto;">
  <circle cx="{cx}" cy="{cy}" r="{radius}" fill="none" stroke="#1e3a5f" stroke-width="10"/>
  <circle cx="{cx}" cy="{cy}" r="{radius}" fill="none" stroke="{color}" stroke-width="10"
    stroke-dasharray="{dash:.1f} {gap:.1f}"
    stroke-dashoffset="{circumf/4:.1f}"
    stroke-linecap="round"
    style="transition:stroke-dasharray 1s ease;"/>
  <text x="{cx}" y="{cy - 6}" text-anchor="middle" font-size="22" font-weight="bold" fill="{color}">{score}</text>
  <text x="{cx}" y="{cy + 14}" text-anchor="middle" font-size="9" fill="#8892a4">/ 100</text>
  <text x="{cx}" y="{cy + 32}" text-anchor="middle" font-size="9" fill="{color}">{label}</text>
</svg>"""


def build_html(parser: AuditParser, generated_at: str | None = None) -> str:
    """Gera o relatório HTML. Todo texto vindo do arquivo de auditoria é escapado."""
    counts   = parser.counts()
    by_cat   = parser.by_category()
    score    = parser.score or 0
    gen_time = generated_at or datetime.now().strftime("%d/%m/%Y %H:%M:%S")
    host     = escape(parser.host)

    # Cards de resumo
    summary_cards = ""
    for sev in SEVERITIES:
        m   = SEVERITY_META[sev]
        cnt = counts.get(sev, 0)
        summary_cards += f"""
        <div class="summary-card" style="border-top:3px solid {m['color']}">
          <div class="summary-icon">{m['icon']}</div>
          <div class="summary-value" style="color:{m['color']}">{cnt}</div>
          <div class="summary-label">{m['label']}</div>
        </div>"""

    # Seções de findings
    sections_html = ""
    for cat, findings in sorted(by_cat.items()):
        findings_sorted = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f["severity"], 99))
        items_html = ""
        for f in findings_sorted:
            m       = SEVERITY_META[f["severity"]]
            rem     = parser.get_remediation(f)
            detail  = f"<div class='finding-detail'>{escape(f['detail'])}</div>" if f["detail"] else ""
            rem_html= f"<div class='remediation'><strong>Remediação:</strong> {escape(rem)}</div>" if rem and f["severity"] != "OK" else ""
            items_html += f"""
            <div class="finding-item" style="background:{m['bg']};border-left:3px solid {m['color']}">
              <div class="finding-header">
                <span class="finding-badge" style="color:{m['color']};border-color:{m['border']}">{m['icon']} {f['severity']}</span>
                <span class="finding-check">{escape(f['check'])}</span>
              </div>
              {detail}
              {rem_html}
            </div>"""

        # Contagens da seção
        sec_counts = defaultdict(int)
        for f in findings:
            sec_counts[f["severity"]] += 1
        pills = []
        for s, n in sorted(sec_counts.items(), key=lambda x: SEVERITY_ORDER.get(x[0], 99)):
            meta = SEVERITY_META[s]
            pills.append(
                f"<span class='count-pill' style='color:{meta['color']};border-color:{meta['border']}'>{n} {s}</span>"
            )
        count_pills = "".join(pills)

        sections_html += f"""
        <details class="section-block" open>
          <summary class="section-summary">
            <span class="section-title">{escape(cat)}</span>
            <span class="section-counts">{count_pills}</span>
          </summary>
          <div class="section-body">{items_html}</div>
        </details>"""

    # Top findings (não-OK, ordenados por severidade)
    non_ok = [f for f in parser.findings if f["severity"] != "OK"]
    non_ok_sorted = sorted(non_ok, key=lambda f: SEVERITY_ORDER.get(f["severity"], 99))[:10]
    top_html = ""
    for f in non_ok_sorted:
        m = SEVERITY_META[f["severity"]]
        top_html += f"""<tr>
          <td><span style="color:{m['color']}">{m['icon']} {f['severity']}</span></td>
          <td>{escape(f['category'])}</td>
          <td>{escape(f['check'])}</td>
        </tr>"""

    gauge_svg = score_gauge_svg(score)

    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Relatório de Auditoria — {host}</title>
  <style>
    :root {{
      --bg:      #020c1b;
      --bg2:     #0a192f;
      --bg3:     #112240;
      --accent:  #00d4ff;
      --text:    #c9d1d9;
      --muted:   #8892a4;
      --bright:  #e6edf3;
      --border:  #1e3a5f;
      --radius:  8px;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    html {{ font-size: 14px; scroll-behavior: smooth; }}
    body {{
      font-family: 'Segoe UI', system-ui, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.6;
    }}
    ::-webkit-scrollbar {{ width: 6px; }}
    ::-webkit-scrollbar-thumb {{ background: var(--border); border-radius: 4px; }}

    /* ── HEADER ── */
    .report-header {{
      background: linear-gradient(135deg, #020c1b 0%, #0a1628 100%);
      border-bottom: 1px solid var(--border);
      padding: 2rem 2.5rem;
      display: flex;
      gap: 2rem;
      align-items: center;
      flex-wrap: wrap;
    }}
    .header-gauge {{ flex-shrink: 0; }}
    .header-meta h1 {{ font-size: 1.4rem; color: var(--accent); }}
    .header-meta p  {{ color: var(--muted); font-size: .85rem; margin-top: .3rem; }}
    .meta-row {{ display: flex; gap: 1.5rem; margin-top: .75rem; flex-wrap: wrap; }}
    .meta-item {{ font-size: .82rem; }}
    .meta-item strong {{ color: var(--bright); }}

    /* ── CONTAINER ── */
    .container {{ max-width: 1200px; margin: 0 auto; padding: 1.75rem 1.5rem; }}

    /* ── SUMMARY CARDS ── */
    .summary-grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: .75rem; margin-bottom: 1.75rem; }}
    @media (max-width: 700px) {{ .summary-grid {{ grid-template-columns: repeat(2, 1fr); }} }}
    .summary-card {{
      background: var(--bg3); border: 1px solid var(--border); border-radius: var(--radius);
      padding: 1rem; text-align: center;
    }}
    .summary-icon  {{ font-size: 1.4rem; }}
    .summary-value {{ font-size: 1.8rem; font-weight: 700; line-height: 1.2; }}
    .summary-label {{ font-size: .72rem; color: var(--muted); text-transform: uppercase; letter-spacing: .06em; }}

    /* ── TOP FINDINGS TABLE ── */
    .panel {{
      background: var(--bg3); border: 1px solid var(--border); border-radius: var(--radius);
      overflow: hidden; margin-bottom: 1.25rem;
    }}
    .panel-header {{
      background: var(--bg2); padding: .75rem 1rem; border-bottom: 1px solid var(--border);
      font-weight: 700; font-size: .9rem; color: var(--bright); display: flex; align-items: center; gap: .5rem;
    }}
    .data-table {{ width: 100%; border-collapse: collapse; font-size: .85rem; }}
    .data-table th {{
      background: var(--bg2); color: var(--muted); font-weight: 600;
      text-transform: uppercase; font-size: .72rem; letter-spacing: .06em;
      padding: .6rem 1rem; border-bottom: 1px solid var(--border); text-align: left;
    }}
    .data-table td {{ padding: .6rem 1rem; border-bottom: 1px solid rgba(30,58,95,.4); }}
    .data-table tr:last-child td {{ border-bottom: none; }}
    .data-table tr:hover td {{ background: rgba(0,212,255,.04); }}

    /* ── SECTIONS ── */
    .section-block {{
      background: var(--bg3); border: 1px solid var(--border); border-radius: var(--radius);
      margin-bottom: .75rem; overflow: hidden;
    }}
    .section-summary {{
      display: flex; align-items: center; gap: .75rem; padding: .85rem 1rem;
      cursor: pointer; user-select: none; background: var(--bg2); flex-wrap: wrap;
      list-style: none;
    }}
    .section-summary::-webkit-details-marker {{ display: none; }}
    details[open] .section-summary {{ border-bottom: 1px solid var(--border); }}
    .section-title {{ font-weight: 700; color: var(--bright); flex: 1; }}
    .section-counts {{ display: flex; gap: .4rem; flex-wrap: wrap; }}
    .count-pill {{
      font-size: .7rem; padding: 1px 7px; border-radius: 99px;
      border: 1px solid; font-weight: 600;
    }}
    .section-body {{ padding: .75rem 1rem; display: flex; flex-direction: column; gap: .5rem; }}

    /* ── FINDINGS ── */
    .finding-item {{
      border-radius: var(--radius); padding: .65rem .85rem;
      border: 1px solid transparent;
    }}
    .finding-header {{ display: flex; align-items: flex-start; gap: .6rem; flex-wrap: wrap; }}
    .finding-badge {{
      font-size: .7rem; font-weight: 700; padding: 1px 8px; border-radius: 99px;
      border: 1px solid; white-space: nowrap;
    }}
    .finding-check {{ font-size: .88rem; color: var(--bright); }}
    .finding-detail {{
      font-size: .8rem; color: var(--muted); margin-top: .3rem;
      padding-left: 1.5rem; font-family: 'Cascadia Code', 'Consolas', monospace;
    }}
    .remediation {{
      font-size: .78rem; color: #79c0ff; margin-top: .35rem; padding-left: 1.5rem;
      background: rgba(121,192,255,.06); border-radius: 4px; padding: .35rem .65rem .35rem 1rem;
      border-left: 2px solid rgba(121,192,255,.3); margin-top: .4rem;
    }}

    /* ── FOOTER ── */
    footer {{ text-align: center; color: var(--muted); font-size: .78rem; padding: 2rem 0 3rem; }}

    /* ── PRINT ── */
    @media print {{
      body {{ background: #fff; color: #000; font-size: 12px; }}
      header, footer {{ print-color-adjust: exact; }}
      details {{ open: true; }}
    }}
  </style>
</head>
<body>

<div class="report-header">
  <div class="header-gauge">
    {gauge_svg}
  </div>
  <div class="header-meta">
    <h1>Relatório de Auditoria de Segurança</h1>
    <p>Gerado pelo Linux Security Audit Toolkit — TrustIT</p>
    <div class="meta-row">
      <div class="meta-item">Host: <strong>{host}</strong></div>
      <div class="meta-item">OS: <strong>{escape(parser.os or 'N/A')}</strong></div>
      <div class="meta-item">Kernel: <strong>{escape(parser.kernel or 'N/A')}</strong></div>
      <div class="meta-item">Data auditoria: <strong>{escape(parser.date or 'N/A')}</strong></div>
      <div class="meta-item">Relatório gerado: <strong>{gen_time}</strong></div>
    </div>
  </div>
</div>

<div class="container">

  <!-- Summary -->
  <div class="summary-grid">
    {summary_cards}
  </div>

  <!-- Top Findings -->
  <div class="panel">
    <div class="panel-header">⚠️ Top Findings (Não-OK) — {len(non_ok_sorted)} de {len(non_ok)} issues mais críticos</div>
    <table class="data-table">
      <thead><tr><th>Severidade</th><th>Categoria</th><th>Finding</th></tr></thead>
      <tbody>{top_html}</tbody>
    </table>
  </div>

  <!-- Sections -->
  <h2 style="color:var(--accent);margin:1.5rem 0 .75rem;font-size:1.1rem;">
    📋 Findings por Categoria ({len(parser.findings)} total)
  </h2>

  {sections_html}

</div>

<footer>
  Linux Security Audit Toolkit — TrustIT &nbsp;|&nbsp;
  Gerado em {gen_time} &nbsp;|&nbsp;
  github.com/Luca-css
</footer>

</body>
</html>"""


# ── Main ───────────────────────────────────────────────────────────────────
def main():
    ap = argparse.ArgumentParser(
        description="Gera relatório HTML a partir do arquivo .txt do audit.sh"
    )
    ap.add_argument("input",  help="Arquivo .txt gerado pelo audit.sh")
    ap.add_argument("--output", "-o", help="Arquivo HTML de saída (padrão: input_report.html)", default=None)
    args = ap.parse_args()

    input_path = Path(args.input)
    if not input_path.exists():
        print(f"ERRO: Arquivo não encontrado: {input_path}", file=sys.stderr)
        sys.exit(1)

    output_path = Path(args.output) if args.output else default_output_path(input_path)

    print(f"[*] Lendo: {input_path}")
    text = input_path.read_text(encoding="utf-8", errors="replace")

    print("[*] Analisando findings...")
    parser = AuditParser()
    parser.parse(text)

    counts = parser.counts()
    total  = len(parser.findings)
    print(f"[*] Findings encontrados: {total}")
    for sev in SEVERITIES:
        c = counts.get(sev, 0)
        if c > 0:
            print(f"    {sev:<10}: {c}")

    if parser.score is not None:
        print(f"[*] Score de segurança: {parser.score}/100")
    else:
        # Calcula score se não encontrou no arquivo
        parser.score = compute_score(counts)
        print(f"[*] Score calculado: {parser.score}/100")

    print("[*] Gerando HTML...")
    html = build_html(parser)

    output_path.write_text(html, encoding="utf-8")
    print(f"[✔] Relatório salvo em: {output_path}")
    print(f"    Abra no navegador: file://{output_path.resolve()}")


if __name__ == "__main__":
    main()
