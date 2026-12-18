#!/usr/bin/env python3
"""
spoofcheck.py — ¿Pueden suplantar a tu empresa por email?

Revisa los registros DNS PÚBLICOS de un dominio (SPF, DMARC, DKIM, MTA-STS,
TLS-RPT y MX) y dice si alguien podría enviar correos haciéndose pasar por él.

Solo hace consultas DNS normales, las mismas que hace cualquier servidor de
correo del mundo al recibir un email. No escanea puertos, no se conecta a los
servidores de la empresa y no envía correos.

Uso:
    # Un solo dominio, con explicación en lenguaje claro
    python spoofcheck.py dominio miempresa.es

    # Lote de dominios para el estudio (CSV con columna "dominio")
    python spoofcheck.py lote dominios.csv --salida resultados.csv \
        --resumen resumen.md --agrupar sector isla
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field

__version__ = "0.1.0"

# Selectores DKIM habituales (Google Workspace, Microsoft 365, cPanel, etc.).
# DKIM no se puede enumerar: si no lo encontramos NO significa que no exista.
SELECTORES_DKIM = [
    "default", "google", "selector1", "selector2", "k1", "k2", "k3",
    "mail", "dkim", "s1", "s2", "smtp", "mx", "email", "key1",
]

SPF_MAX_LOOKUPS = 10  # límite del RFC 7208


class DNSError(Exception):
    """Fallo de la consulta (timeout, servidores caídos...), no 'no existe'."""


# --------------------------------------------------------------------------- #
# Cliente DNS (separado para poder sustituirlo por uno falso en los tests)
# --------------------------------------------------------------------------- #
class DNSClient:
    def __init__(self, timeout: float = 5.0, nameservers: list[str] | None = None):
        import dns.resolver  # import aquí para que los tests no lo necesiten

        self._dns = dns
        self.r = dns.resolver.Resolver()
        self.r.timeout = timeout
        self.r.lifetime = timeout * 2
        if nameservers:
            self.r.nameservers = nameservers

    def _resolve(self, name: str, rtype: str):
        import dns.exception
        import dns.resolver

        try:
            return list(self.r.resolve(name, rtype))
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except (dns.resolver.NoNameservers, dns.exception.Timeout,
                dns.resolver.LifetimeTimeout) as e:
            raise DNSError(f"{rtype} {name}: {e.__class__.__name__}") from e

    def txt(self, name: str) -> list[str]:
        return [
            b"".join(r.strings).decode("utf-8", "replace")
            for r in self._resolve(name, "TXT")
        ]

    def mx(self, name: str) -> list[str]:
        return [str(r.exchange).rstrip(".") for r in self._resolve(name, "MX")]

    def ns(self, name: str) -> list[str]:
        return [str(r.target).rstrip(".") for r in self._resolve(name, "NS")]


# Dominios que sabemos que publican DMARC: si no lo vemos, el DNS que usamos
# está filtrado o roto, y TODOS los resultados saldrían falsamente "suplantable".
CANARIOS = ["google.com", "microsoft.com", "paypal.com"]


def comprobar_dns_funciona(dns) -> bool:
    for d in CANARIOS:
        try:
            if any(t.lower().startswith("v=dmarc1") for t in dns.txt(f"_dmarc.{d}")):
                return True
        except DNSError:
            continue
    return False


# --------------------------------------------------------------------------- #
# Modelos de resultado
# --------------------------------------------------------------------------- #
@dataclass
class SPFResult:
    estado: str = "ausente"          # ausente | multiple | ok
    registro: str = ""
    all: str = ""                    # "-", "~", "?", "+" o "" (sin all)
    lookups: int = 0
    avisos: list[str] = field(default_factory=list)


@dataclass
class DMARCResult:
    estado: str = "ausente"          # ausente | multiple | invalido | ok
    registro: str = ""
    politica: str = ""               # none | quarantine | reject
    politica_subdominios: str = ""
    pct: int = 100
    rua: bool = False
    avisos: list[str] = field(default_factory=list)


@dataclass
class Resultado:
    dominio: str
    veredicto: str = ""              # protegido | parcial | suplantable | error
    tiene_mx: bool = False
    mx: list[str] = field(default_factory=list)
    spf: SPFResult = field(default_factory=SPFResult)
    dmarc: DMARCResult = field(default_factory=DMARCResult)
    dkim_selectores: list[str] = field(default_factory=list)
    mta_sts: bool = False
    tls_rpt: bool = False
    avisos: list[str] = field(default_factory=list)
    error: str = ""


# --------------------------------------------------------------------------- #
# Utilidades
# --------------------------------------------------------------------------- #
_DOMINIO_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def normalizar_dominio(texto: str) -> str | None:
    """'https://www.Empresa.es/contacto' -> 'empresa.es'. None si no es válido."""
    d = (texto or "").strip().lower()
    d = re.sub(r"^[a-z]+://", "", d)
    d = d.split("/")[0].split("?")[0].split("#")[0].split(":")[0]
    d = d.split("@")[-1]  # por si nos pasan un email
    if d.startswith("www."):
        d = d[4:]
    d = d.rstrip(".")
    try:
        d = d.encode("idna").decode("ascii")  # dominios con ñ o tildes
    except UnicodeError:
        return None
    return d if _DOMINIO_RE.match(d) else None


def _tags(registro: str) -> dict[str, str]:
    tags = {}
    for parte in registro.split(";"):
        if "=" in parte:
            k, v = parte.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


def _registros_spf(txts: list[str]) -> list[str]:
    return [t for t in txts if re.match(r"^v=spf1(\s|$)", t.strip(), re.I)]


# --------------------------------------------------------------------------- #
# SPF
# --------------------------------------------------------------------------- #
def contar_lookups_spf(dns, registro: str, profundidad: int = 0,
                       vistos: set[str] | None = None) -> int:
    """Cuenta (recursivamente) los mecanismos SPF que generan consultas DNS."""
    vistos = vistos if vistos is not None else set()
    total = 0
    for termino in registro.split()[1:]:
        t = termino.lstrip("+-~?").lower()
        destino = None
        if t.startswith("include:"):
            destino = termino.split(":", 1)[1]
        elif t.startswith("redirect="):
            destino = termino.split("=", 1)[1]
        elif (t in ("a", "mx", "ptr")
              or t.startswith(("a:", "a/", "mx:", "mx/", "ptr:", "exists:"))):
            total += 1
            continue
        else:
            continue

        total += 1
        destino = destino.lower().rstrip(".")
        if profundidad >= 10 or destino in vistos or "%{" in destino:
            continue
        vistos.add(destino)
        try:
            sub = _registros_spf(dns.txt(destino))
        except DNSError:
            continue
        if len(sub) == 1:
            total += contar_lookups_spf(dns, sub[0], profundidad + 1, vistos)
    return total


def analizar_spf(dns, dominio: str, txts: list[str]) -> SPFResult:
    res = SPFResult()
    spf = _registros_spf(txts)
    if not spf:
        return res
    if len(spf) > 1:
        res.estado = "multiple"
        res.registro = " || ".join(spf)
        res.avisos.append("Hay varios registros SPF: el SPF queda inválido (permerror).")
        return res

    res.estado = "ok"
    res.registro = spf[0]
    m = re.search(r"(^|\s)([+\-~?]?)all(\s|$)", spf[0], re.I)
    if m:
        res.all = m.group(2) or "+"
    res.lookups = contar_lookups_spf(dns, spf[0], vistos={dominio})

    if res.all == "+":
        res.avisos.append("SPF termina en '+all': autoriza a CUALQUIER servidor a enviar como el dominio.")
    elif res.all == "?":
        res.avisos.append("SPF termina en '?all' (neutral): no protege nada.")
    elif res.all == "" and "redirect=" not in spf[0].lower():
        res.avisos.append("SPF sin mecanismo 'all' final: equivale a neutral.")
    if res.lookups > SPF_MAX_LOOKUPS:
        res.avisos.append(
            f"SPF necesita {res.lookups} consultas DNS (máximo {SPF_MAX_LOOKUPS}): "
            "muchos servidores lo darán por inválido."
        )
    return res


# --------------------------------------------------------------------------- #
# DMARC
# --------------------------------------------------------------------------- #
def analizar_dmarc(txts: list[str]) -> DMARCResult:
    res = DMARCResult()
    dmarc = [t for t in txts if t.strip().lower().startswith("v=dmarc1")]
    if not dmarc:
        return res
    if len(dmarc) > 1:
        res.estado = "multiple"
        res.registro = " || ".join(dmarc)
        res.avisos.append("Hay varios registros DMARC: los receptores lo ignoran.")
        return res

    res.registro = dmarc[0]
    tags = _tags(dmarc[0])
    p = tags.get("p", "").lower()
    if p not in ("none", "quarantine", "reject"):
        res.estado = "invalido"
        res.avisos.append("Registro DMARC sin política 'p=' válida: se ignora.")
        return res

    res.estado = "ok"
    res.politica = p
    res.politica_subdominios = tags.get("sp", "").lower() or p
    try:
        res.pct = max(0, min(100, int(tags.get("pct", "100"))))
    except ValueError:
        res.pct = 100
    res.rua = bool(tags.get("rua"))

    if p == "none":
        res.avisos.append("DMARC en 'p=none': solo observa, no bloquea correos falsos.")
    if res.pct < 100 and p != "none":
        res.avisos.append(f"DMARC solo se aplica al {res.pct}% de los correos falsos.")
    if res.politica_subdominios == "none" and p != "none":
        res.avisos.append("Los subdominios tienen 'sp=none': se pueden suplantar.")
    if not res.rua:
        res.avisos.append("DMARC sin 'rua': la empresa no recibe informes de quién envía en su nombre.")
    return res


# --------------------------------------------------------------------------- #
# Veredicto
# --------------------------------------------------------------------------- #
def calcular_veredicto(dmarc: DMARCResult) -> str:
    """La protección real contra la suplantación del remitente visible
    (el 'De:' que ve la víctima) depende de DMARC. SPF y DKIM solos no la dan."""
    if dmarc.estado != "ok" or dmarc.politica == "none":
        return "suplantable"
    if dmarc.politica == "reject" and dmarc.pct == 100:
        return "protegido"
    return "parcial"


# --------------------------------------------------------------------------- #
# Análisis de un dominio
# --------------------------------------------------------------------------- #
def analizar_dominio(dns, dominio: str, probar_dkim: bool = True) -> Resultado:
    res = Resultado(dominio=dominio)
    try:
        if not dns.ns(dominio):
            res.veredicto = "error"
            res.error = "El dominio no existe o no tiene servidores DNS (NS)."
            return res
        res.mx = dns.mx(dominio)
        res.tiene_mx = bool(res.mx)
        res.spf = analizar_spf(dns, dominio, dns.txt(dominio))
        res.dmarc = analizar_dmarc(dns.txt(f"_dmarc.{dominio}"))
        res.mta_sts = any(t.lower().startswith("v=stsv1") for t in dns.txt(f"_mta-sts.{dominio}"))
        res.tls_rpt = any(t.lower().startswith("v=tlsrptv1") for t in dns.txt(f"_smtp._tls.{dominio}"))
        if probar_dkim:
            for sel in SELECTORES_DKIM:
                try:
                    txt = dns.txt(f"{sel}._domainkey.{dominio}")
                except DNSError:
                    continue
                if any("p=" in t and ("v=dkim1" in t.lower() or "k=" in t.lower() or len(t) > 100)
                       for t in txt):
                    res.dkim_selectores.append(sel)
    except DNSError as e:
        res.veredicto = "error"
        res.error = str(e)
        return res

    res.veredicto = calcular_veredicto(res.dmarc)
    res.avisos = res.spf.avisos + res.dmarc.avisos
    if res.spf.estado == "ausente":
        res.avisos.append("Sin SPF: no declara qué servidores pueden enviar su correo.")
    if not res.tiene_mx:
        res.avisos.append(
            "El dominio no recibe correo (sin MX). Aun así se puede suplantar: "
            "debería tener 'v=spf1 -all' y DMARC 'p=reject'."
        )
    return res


# --------------------------------------------------------------------------- #
# Salida: un dominio, en lenguaje claro
# --------------------------------------------------------------------------- #
ICONOS = {"protegido": "🟢", "parcial": "🟡", "suplantable": "🔴", "error": "⚪"}
FRASES = {
    "protegido": "Protegido: los correos falsos con este dominio se rechazan.",
    "parcial": "Protección parcial: los correos falsos pueden acabar en spam, pero no siempre se bloquean.",
    "suplantable": "Suplantable: cualquiera puede enviar correos que parezcan de este dominio y llegarán a la bandeja de entrada en muchos casos.",
    "error": "No se ha podido comprobar (error de DNS).",
}


def informe_texto(r: Resultado) -> str:
    l = [f"\n{ICONOS[r.veredicto]}  {r.dominio}", f"   {FRASES[r.veredicto]}"]
    if r.error:
        l.append(f"   Error: {r.error}")
        return "\n".join(l)
    l.append("")
    l.append(f"   MX       : {', '.join(r.mx) if r.mx else 'ninguno'}")
    l.append(f"   SPF      : {r.spf.estado}" + (f"  ({r.spf.registro})" if r.spf.registro else ""))
    if r.spf.estado == "ok":
        l.append(f"              all='{r.spf.all or '—'}'  consultas DNS={r.spf.lookups}/{SPF_MAX_LOOKUPS}")
    l.append(f"   DMARC    : {r.dmarc.estado}" + (f"  ({r.dmarc.registro})" if r.dmarc.registro else ""))
    l.append(f"   DKIM     : {', '.join(r.dkim_selectores) if r.dkim_selectores else 'no encontrado en selectores comunes (no concluyente)'}")
    l.append(f"   MTA-STS  : {'sí' if r.mta_sts else 'no'}    TLS-RPT: {'sí' if r.tls_rpt else 'no'}")
    if r.avisos:
        l.append("\n   Qué revisar:")
        l += [f"    - {a}" for a in r.avisos]
    return "\n".join(l)


# --------------------------------------------------------------------------- #
# Salida: lote (CSV privado + resumen agregado publicable)
# --------------------------------------------------------------------------- #
COLUMNAS_CSV = [
    "dominio", "veredicto", "tiene_mx", "spf_estado", "spf_all", "spf_lookups",
    "dmarc_estado", "dmarc_politica", "dmarc_sp", "dmarc_pct", "dmarc_rua",
    "dkim_selectores", "mta_sts", "tls_rpt", "avisos", "error",
]


def fila_csv(r: Resultado, extra: dict[str, str]) -> dict[str, str]:
    fila = dict(extra)
    fila.update({
        "dominio": r.dominio, "veredicto": r.veredicto, "tiene_mx": r.tiene_mx,
        "spf_estado": r.spf.estado, "spf_all": r.spf.all, "spf_lookups": r.spf.lookups,
        "dmarc_estado": r.dmarc.estado, "dmarc_politica": r.dmarc.politica,
        "dmarc_sp": r.dmarc.politica_subdominios, "dmarc_pct": r.dmarc.pct,
        "dmarc_rua": r.dmarc.rua, "dkim_selectores": " ".join(r.dkim_selectores),
        "mta_sts": r.mta_sts, "tls_rpt": r.tls_rpt,
        "avisos": " | ".join(r.avisos), "error": r.error,
    })
    return fila


def _pct(n: int, total: int) -> str:
    return f"{(100 * n / total):.1f} %" if total else "—"


def resumen_markdown(filas: list[dict], agrupar: list[str], min_grupo: int = 5) -> str:
    validas = [f for f in filas if f["veredicto"] != "error"]
    n = len(validas)
    v = Counter(f["veredicto"] for f in validas)
    out = [
        "# Resumen agregado — suplantación de email",
        "",
        f"Dominios analizados: **{n}** (errores de DNS excluidos: {len(filas) - n})",
        "",
        "> Datos agregados a partir de registros DNS públicos. No se publica ningún",
        "> resultado de una empresa concreta.",
        "",
        "## Veredicto general",
        "",
        "| Veredicto | Dominios | % |",
        "|---|---:|---:|",
    ]
    for k in ("suplantable", "parcial", "protegido"):
        out.append(f"| {ICONOS[k]} {k.capitalize()} | {v[k]} | {_pct(v[k], n)} |")

    spf = Counter(f["spf_estado"] for f in validas)
    spf_all = Counter(f["spf_all"] for f in validas if f["spf_estado"] == "ok")
    exceso = sum(1 for f in validas if int(f["spf_lookups"] or 0) > SPF_MAX_LOOKUPS)
    dm = Counter((f["dmarc_politica"] if f["dmarc_estado"] == "ok" else f["dmarc_estado"])
                 for f in validas)
    rua = sum(1 for f in validas if str(f["dmarc_rua"]) == "True")
    sts = sum(1 for f in validas if str(f["mta_sts"]) == "True")
    sin_mx = sum(1 for f in validas if str(f["tiene_mx"]) == "False")

    out += [
        "", "## SPF", "",
        "| Situación | Dominios | % |", "|---|---:|---:|",
        f"| Sin SPF | {spf['ausente']} | {_pct(spf['ausente'], n)} |",
        f"| Varios SPF (inválido) | {spf['multiple']} | {_pct(spf['multiple'], n)} |",
        f"| SPF '-all' (estricto) | {spf_all['-']} | {_pct(spf_all['-'], n)} |",
        f"| SPF '~all' (suave) | {spf_all['~']} | {_pct(spf_all['~'], n)} |",
        f"| SPF '?all' / sin all | {spf_all['?'] + spf_all['']} | {_pct(spf_all['?'] + spf_all[''], n)} |",
        f"| SPF '+all' (peligroso) | {spf_all['+']} | {_pct(spf_all['+'], n)} |",
        f"| Más de {SPF_MAX_LOOKUPS} consultas DNS | {exceso} | {_pct(exceso, n)} |",
        "", "## DMARC", "",
        "| Situación | Dominios | % |", "|---|---:|---:|",
    ]
    for k, etiqueta in [("ausente", "Sin DMARC"), ("multiple", "Varios DMARC (inválido)"),
                        ("invalido", "DMARC mal formado"), ("none", "p=none (solo observa)"),
                        ("quarantine", "p=quarantine (a spam)"), ("reject", "p=reject (rechaza)")]:
        out.append(f"| {etiqueta} | {dm[k]} | {_pct(dm[k], n)} |")
    out += [
        f"| Con informes (rua) | {rua} | {_pct(rua, n)} |",
        "", "## Otros", "",
        f"- MTA-STS publicado: {sts} ({_pct(sts, n)})",
        f"- Dominios sin MX (no reciben correo): {sin_mx} ({_pct(sin_mx, n)})",
    ]

    for col in agrupar:
        grupos = defaultdict(list)
        for f in validas:
            grupos[(f.get(col) or "sin dato").strip() or "sin dato"].append(f)
        out += ["", f"## Por {col}", "",
                f"| {col.capitalize()} | Dominios | 🔴 Suplantable | 🟡 Parcial | 🟢 Protegido |",
                "|---|---:|---:|---:|---:|"]
        pequenos = 0
        for nombre, fs in sorted(grupos.items(), key=lambda kv: -len(kv[1])):
            if len(fs) < min_grupo:  # grupos pequeños podrían identificar empresas
                pequenos += len(fs)
                continue
            c = Counter(f["veredicto"] for f in fs)
            out.append(f"| {nombre} | {len(fs)} | {_pct(c['suplantable'], len(fs))} | "
                       f"{_pct(c['parcial'], len(fs))} | {_pct(c['protegido'], len(fs))} |")
        if pequenos:
            out.append(f"\n_{pequenos} dominios en grupos de menos de {min_grupo} no se "
                       "muestran por separado para no identificar empresas._")
    out.append("")
    return "\n".join(out)


def leer_csv(ruta: str) -> list[dict[str, str]]:
    with open(ruta, newline="", encoding="utf-8-sig") as fh:
        muestra = fh.read(4096)
        fh.seek(0)
        try:
            dialecto = csv.Sniffer().sniff(muestra, delimiters=",;\t")
        except csv.Error:
            dialecto = csv.excel
        lector = csv.DictReader(fh, dialect=dialecto)
        filas = [{(k or "").strip().lower(): (v or "").strip() for k, v in f.items()} for f in lector]
    if filas and "dominio" not in filas[0]:
        sys.exit("El CSV necesita una columna llamada 'dominio'.")
    return filas


def ejecutar_lote(dns, filas_in, hilos: int, pausa: float, probar_dkim: bool):
    vistos, trabajos = set(), []
    for f in filas_in:
        d = normalizar_dominio(f["dominio"])
        if not d:
            print(f"  [omitido] dominio no válido: {f['dominio']!r}", file=sys.stderr)
            continue
        if d in vistos:
            continue
        vistos.add(d)
        trabajos.append((d, {k: v for k, v in f.items() if k != "dominio"}))

    resultados = []
    with ThreadPoolExecutor(max_workers=hilos) as ex:
        futuros = {}
        for d, extra in trabajos:
            futuros[ex.submit(analizar_dominio, dns, d, probar_dkim)] = extra
            if pausa:
                time.sleep(pausa)
        for i, fut in enumerate(as_completed(futuros), 1):
            r = fut.result()
            resultados.append(fila_csv(r, futuros[fut]))
            print(f"\r  {i}/{len(trabajos)} dominios analizados", end="", file=sys.stderr)
    print(file=sys.stderr)
    resultados.sort(key=lambda f: f["dominio"])
    return resultados


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def _lista_dns(valor: str) -> list[str]:
    """Convierte '1.1.1.1,9.9.9.9' en ['1.1.1.1', '9.9.9.9'].

    Usamos comas (y no nargs="*") para que --dns no se trague el subcomando
    que va detrás, como en: --dns 1.1.1.1 dominio ejemplo.es
    """
    servidores = [x.strip() for x in valor.split(",") if x.strip()]
    if not servidores:
        raise argparse.ArgumentTypeError("indica al menos un servidor DNS")
    return servidores


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="¿Pueden suplantar a tu empresa por email?")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    ap.add_argument("--dns", type=_lista_dns, action="extend", default=None,
                    help="Servidores DNS separados por comas (p. ej. 1.1.1.1,9.9.9.9). "
                         "También se puede repetir: --dns 1.1.1.1 --dns 9.9.9.9")
    ap.add_argument("--timeout", type=float, default=5.0)
    ap.add_argument("--sin-canario", action="store_true",
                    help="No comprobar al inicio que el DNS responde bien")
    sub = ap.add_subparsers(dest="modo", required=True)

    p1 = sub.add_parser("dominio", help="Comprobar uno o varios dominios y explicarlo")
    p1.add_argument("dominios", nargs="+")
    p1.add_argument("--json", action="store_true", help="Salida en JSON")

    p2 = sub.add_parser("lote", help="Analizar un CSV de dominios para el estudio")
    p2.add_argument("csv", help="CSV con columna 'dominio' (y opcionales: sector, isla...)")
    p2.add_argument("--salida", default="resultados.csv", help="CSV por dominio (PRIVADO)")
    p2.add_argument("--resumen", default="resumen.md", help="Resumen agregado (publicable)")
    p2.add_argument("--agrupar", nargs="*", default=[], help="Columnas para agrupar: sector isla")
    p2.add_argument("--min-grupo", type=int, default=5)
    p2.add_argument("--hilos", type=int, default=8)
    p2.add_argument("--pausa", type=float, default=0.05, help="Segundos entre dominios")
    p2.add_argument("--sin-dkim", action="store_true", help="No probar selectores DKIM (más rápido)")

    a = ap.parse_args(argv)
    dns = DNSClient(timeout=a.timeout, nameservers=a.dns)
    if not a.sin_canario and not comprobar_dns_funciona(dns):
        print("ERROR: el DNS no devuelve registros DMARC de dominios conocidos "
              f"({', '.join(CANARIOS)}).\nTu red puede estar filtrando DNS; prueba con "
              "--dns 1.1.1.1,9.9.9.9. Sin esto, todos los resultados serían falsos.",
              file=sys.stderr)
        return 3

    if a.modo == "dominio":
        salida_json, peor = [], 0
        for bruto in a.dominios:
            d = normalizar_dominio(bruto)
            if not d:
                print(f"Dominio no válido: {bruto}", file=sys.stderr)
                peor = max(peor, 2)
                continue
            r = analizar_dominio(dns, d)
            peor = max(peor, {"protegido": 0, "parcial": 1, "suplantable": 1, "error": 2}[r.veredicto])
            if a.json:
                salida_json.append(asdict(r))
            else:
                print(informe_texto(r))
        if a.json:
            print(json.dumps(salida_json, ensure_ascii=False, indent=2))
        return peor

    filas = ejecutar_lote(dns, leer_csv(a.csv), a.hilos, a.pausa, not a.sin_dkim)
    extra_cols = [c for c in (filas[0].keys() if filas else []) if c not in COLUMNAS_CSV]
    with open(a.salida, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNAS_CSV + extra_cols)
        w.writeheader()
        w.writerows(filas)
    with open(a.resumen, "w", encoding="utf-8") as fh:
        fh.write(resumen_markdown(filas, a.agrupar, a.min_grupo))
    print(f"Resultados por dominio (NO publicar): {a.salida}")
    print(f"Resumen agregado (publicable):        {a.resumen}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
