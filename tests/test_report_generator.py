"""Testes do report_generator.py (parser, score e geração de HTML)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

import report_generator as rg

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = Path(__file__).parent / "fixtures" / "sample_audit.txt"


@pytest.fixture()
def parser() -> rg.AuditParser:
    p = rg.AuditParser()
    p.parse(FIXTURE.read_text(encoding="utf-8"))
    return p


def test_parses_header_metadata(parser):
    assert parser.host == "web01"
    assert parser.date == "02/12/2026 10:00:00"
    assert parser.kernel == "6.8.0-45-generic"
    assert parser.os == "Ubuntu 24.04.1 LTS"
    assert parser.score == 71


def test_parses_findings_and_details(parser):
    assert len(parser.findings) == 10
    first_high = next(f for f in parser.findings if f["severity"] == "HIGH")
    assert first_high["check"] == "PermitRootLogin está habilitado ou não definido"
    assert first_high["detail"] == "Defina: PermitRootLogin no"
    assert first_high["category"] == "Configuração SSH"


def test_counts(parser):
    assert parser.counts() == {"OK": 2, "HIGH": 2, "MEDIUM": 4, "CRITICAL": 1, "LOW": 1}


def test_sections_10_to_12_are_not_confused_with_section_1(parser):
    categories = {f["check"]: f["category"] for f in parser.findings}
    assert categories["SUID/SGID incomum: /usr/local/bin/backup"] == "SUID/SGID"
    assert categories["net.ipv4.ip_forward = 1 (esperado: 0)"] == "Kernel e Sysctl"
    assert categories["fail2ban não instalado"] == "Ferramentas de Segurança"
    assert categories["Apenas root possui UID 0"] == "Usuários UID 0"


def test_by_category_groups_findings(parser):
    by_cat = parser.by_category()
    assert len(by_cat["Configuração SSH"]) == 3
    assert [f["severity"] for f in by_cat["Firewall"]] == ["CRITICAL"]


@pytest.mark.parametrize(
    ("check", "detail", "keyword"),
    [
        ("PermitRootLogin está habilitado", "", "PermitRootLogin no"),
        ("fail2ban não instalado", "", "fail2ban"),
        ("net.ipv4.ip_forward = 1", "", "ip_forward"),
        ("Algo sem remediação conhecida", "", None),
    ],
)
def test_remediation_lookup(parser, check, detail, keyword):
    rem = parser.get_remediation({"check": check, "detail": detail})
    if keyword is None:
        assert rem == ""
    else:
        assert keyword in rem


@pytest.mark.parametrize(
    ("counts", "expected"),
    [
        ({}, 100),
        ({"OK": 5}, 100),
        ({"CRITICAL": 1}, 0),
        ({"CRITICAL": 1, "HIGH": 2, "MEDIUM": 4, "LOW": 1, "OK": 2}, 71),
        ({"HIGH": 1, "OK": 1}, 75),
        ({"LOW": 3, "OK": 7}, 97),
    ],
)
def test_compute_score(counts, expected):
    assert rg.compute_score(counts) == expected


@pytest.mark.parametrize(
    ("score", "label"),
    [(100, "Excelente"), (80, "Excelente"), (79, "Razoável"), (60, "Razoável"), (59, "Crítico"), (0, "Crítico")],
)
def test_score_label(score, label):
    assert rg.score_label(score)[1] == label


def test_gauge_svg_shows_score_and_label():
    svg = rg.score_gauge_svg(65)
    assert svg.startswith("<svg")
    assert ">65<" in svg
    assert "Razoável" in svg


def test_build_html_summary(parser):
    html = rg.build_html(parser, generated_at="02/12/2026 11:00:00")
    assert html.startswith("<!DOCTYPE html>")
    assert "<title>Relatório de Auditoria — web01</title>" in html
    assert "Gerado em 02/12/2026 11:00:00" in html
    assert "Findings por Categoria (10 total)" in html
    assert "8 de 8 issues mais críticos" in html
    assert "Remediação:</strong> Edite /etc/ssh/sshd_config: PermitRootLogin no" in html


def test_build_html_escapes_audit_content(parser):
    html = rg.build_html(parser, generated_at="x")
    assert "http://example.com/<x>" not in html
    assert "http://example.com/&lt;x&gt;" in html


def test_default_output_path():
    assert rg.default_output_path(Path("out/audit_web01_1.txt")) == Path("out/audit_web01_1_report.html")


def test_cli_generates_report(tmp_path):
    src = tmp_path / "audit_web01.txt"
    src.write_text(FIXTURE.read_text(encoding="utf-8"), encoding="utf-8")
    result = subprocess.run(
        [sys.executable, str(ROOT / "report_generator.py"), str(src)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        check=False,
    )
    assert result.returncode == 0, result.stderr
    out = tmp_path / "audit_web01_report.html"
    assert out.exists()
    assert "web01" in out.read_text(encoding="utf-8")


def test_cli_missing_file(tmp_path):
    result = subprocess.run(
        [sys.executable, str(ROOT / "report_generator.py"), str(tmp_path / "nope.txt")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        check=False,
    )
    assert result.returncode == 1
    assert "Arquivo não encontrado" in result.stderr
