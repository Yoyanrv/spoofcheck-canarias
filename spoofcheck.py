#!/usr/bin/env python3
"""
spoofcheck.py — ¿Pueden suplantar a tu empresa por email?

Revisa los registros DNS PÚBLICOS de un dominio (SPF, DMARC, DKIM, MTA-STS,
TLS-RPT, BIMI y MX) y dice si alguien podría enviar correos haciéndose pasar por él.

Solo hace consultas DNS normales, las mismas que hace cualquier servidor de
correo del mundo al recibir un email. No escanea puertos, no se conecta a los
servidores de la empresa y no envía correos.

Uso:
    # Un solo dominio, con explicación en lenguaje claro
    python spoofcheck.py dominio miempresa.es

    # Lo mismo, guardando además un informe HTML para abrir en el navegador
    python spoofcheck.py dominio miempresa.es --html informe.html

    # Lote de dominios para el estudio (CSV con columna "dominio")
    python spoofcheck.py lote dominios.csv --salida resultados.csv \
        --resumen resumen.md --agrupar sector isla
"""

from __future__ import annotations

import argparse
import base64
import binascii
import csv
import html
import json
import re
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import date
from pathlib import Path

__version__ = "0.2.1"

# Selectores DKIM habituales (Google Workspace, Microsoft 365, cPanel, etc.).
# DKIM no se puede enumerar: si no lo encontramos NO significa que no exista.
SELECTORES_DKIM = [
    # Genéricos y de hosting (cPanel, Plesk...)
    "default", "dkim", "dkim1", "mail", "email", "smtp", "mx", "key1", "s1", "s2",
    "s1024", "s2048",
    # Google Workspace y Microsoft 365
    "google", "selector1", "selector2",
    # Servicios de envío y otros proveedores de correo
    "k1", "k2", "k3",                                   # Mailchimp y otros
    "mandrill", "mailjet", "hs1", "hs2",                # Mandrill, Mailjet, HubSpot
    "zoho", "zmail",                                    # Zoho Mail
    "protonmail", "protonmail2", "protonmail3",         # Proton Mail
    "everlytickey1", "everlytickey2", "mxvault",        # Everlytic, MXroute
]
DKIM_MIN_BITS = 1024  # RFC 8301: las claves RSA más cortas se deben ignorar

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
class DKIMClave:
    selector: str
    tipo: str = "rsa"                # rsa | ed25519
    bits: int = 0                    # 0 = no se ha podido medir


@dataclass
class Resultado:
    dominio: str
    veredicto: str = ""              # protegido | parcial | suplantable | error
    tiene_mx: bool = False
    mx: list[str] = field(default_factory=list)
    spf: SPFResult = field(default_factory=SPFResult)
    dmarc: DMARCResult = field(default_factory=DMARCResult)
    dkim_selectores: list[str] = field(default_factory=list)
    dkim_claves: list[DKIMClave] = field(default_factory=list)
    mta_sts: bool = False
    tls_rpt: bool = False
    bimi: bool = False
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
# DKIM
# --------------------------------------------------------------------------- #
def _leer_der(datos: bytes, pos: int = 0):
    """Lee un elemento DER (tipo, contenido, siguiente posición).

    DER es el formato binario en el que va la clave pública dentro del
    registro DKIM: una lista de bloques "tipo + longitud + contenido".
    """
    tipo = datos[pos]
    largo = datos[pos + 1]
    pos += 2
    if largo & 0x80:                      # longitud en varios bytes
        n = largo & 0x7F
        largo = int.from_bytes(datos[pos:pos + n], "big")
        pos += n
    if pos + largo > len(datos):
        raise ValueError("DER truncado")
    return tipo, datos[pos:pos + largo], pos + largo


def _entero_mas_grande(datos: bytes) -> int:
    """Recorre el DER y devuelve el INTEGER más grande (el módulo RSA)."""
    mayor, pos = 0, 0
    while pos < len(datos):
        tipo, contenido, pos = _leer_der(datos, pos)
        if tipo == 0x02:                                   # INTEGER
            mayor = max(mayor, int.from_bytes(contenido, "big"))
        elif tipo == 0x30:                                 # SEQUENCE
            mayor = max(mayor, _entero_mas_grande(contenido))
        elif tipo == 0x03 and contenido:                   # BIT STRING
            try:
                mayor = max(mayor, _entero_mas_grande(contenido[1:]))
            except (ValueError, IndexError):
                pass
    return mayor


def analizar_clave_dkim(selector: str, registro: str) -> DKIMClave | None:
    """Devuelve la clave del registro DKIM, o None si no es DKIM o está revocada
    (una 'p=' vacía significa que esa clave ya no se usa)."""
    tags = _tags(registro)
    p = re.sub(r"\s+", "", tags.get("p", ""))
    es_dkim = "v=dkim1" in registro.lower().replace(" ", "") or "k" in tags or len(p) > 100
    if not es_dkim or not p:
        return None
    tipo = tags.get("k", "rsa").lower() or "rsa"
    if tipo == "ed25519":
        return DKIMClave(selector, "ed25519", 256)
    try:
        der = base64.b64decode(p + "=" * (-len(p) % 4))
        bits = _entero_mas_grande(der).bit_length()
    except (binascii.Error, ValueError, IndexError):
        bits = 0
    return DKIMClave(selector, tipo, bits)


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
        res.bimi = any(t.lower().replace(" ", "").startswith("v=bimi1")
                       for t in dns.txt(f"default._bimi.{dominio}"))
        if probar_dkim:
            for sel in SELECTORES_DKIM:
                try:
                    txt = dns.txt(f"{sel}._domainkey.{dominio}")
                except DNSError:
                    continue
                for t in txt:
                    clave = analizar_clave_dkim(sel, t)
                    if clave:
                        res.dkim_selectores.append(sel)
                        res.dkim_claves.append(clave)
                        break
    except DNSError as e:
        res.veredicto = "error"
        res.error = str(e)
        return res

    res.veredicto = calcular_veredicto(res.dmarc)
    res.avisos = res.spf.avisos + res.dmarc.avisos
    if res.spf.estado == "ausente":
        res.avisos.append("Sin SPF: no declara qué servidores pueden enviar su correo.")
    for c in res.dkim_claves:
        if c.tipo == "rsa" and 0 < c.bits < DKIM_MIN_BITS:
            res.avisos.append(
                f"La clave DKIM '{c.selector}' es de {c.bits} bits: es débil y muchos "
                f"receptores la ignoran (mínimo {DKIM_MIN_BITS}, recomendado 2048)."
            )
    if res.bimi and res.veredicto != "protegido":
        res.avisos.append("Publica BIMI (logo en el correo), pero BIMI solo funciona con "
                          "DMARC en 'quarantine' o 'reject'.")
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
    for c in r.dkim_claves:
        l.append(f"              {c.selector}: {c.tipo} {c.bits or '?'} bits")
    l.append(f"   MTA-STS  : {'sí' if r.mta_sts else 'no'}    TLS-RPT: {'sí' if r.tls_rpt else 'no'}"
             f"    BIMI: {'sí' if r.bimi else 'no'}")
    if r.avisos:
        l.append("\n   Qué revisar:")
        l += [f"    - {a}" for a in r.avisos]
    return "\n".join(l)


# --------------------------------------------------------------------------- #
# Salida: informe HTML (un archivo que se abre en el navegador)
# --------------------------------------------------------------------------- #
COLORES = {"protegido": "#1a7f37", "parcial": "#b58100", "suplantable": "#cf222e", "error": "#6e7781"}

PASOS_ARREGLO = {
    "spf": "SPF: publica un único registro con todos los servicios que envían correo "
           "en tu nombre, acabado en ~all o -all.",
    "dkim": "DKIM: actívalo en tu proveedor de correo (Microsoft 365, Google Workspace, "
            "tu hosting...) con una clave de 2048 bits.",
    "dmarc_empezar": "DMARC: empieza con v=DMARC1; p=none; rua=mailto:dmarc@tudominio y "
                     "revisa los informes durante 2-4 semanas.",
    "dmarc_subir": "DMARC: cuando los informes estén limpios, sube a p=quarantine y "
                   "después a p=reject.",
}


def _pasos(r: Resultado) -> list[str]:
    pasos = []
    if r.spf.estado != "ok" or r.spf.all in ("+", "?", ""):
        pasos.append(PASOS_ARREGLO["spf"])
    if not r.dkim_claves or any(c.tipo == "rsa" and 0 < c.bits < 2048 for c in r.dkim_claves):
        pasos.append(PASOS_ARREGLO["dkim"])
    if r.dmarc.estado != "ok":
        pasos.append(PASOS_ARREGLO["dmarc_empezar"])
    if r.veredicto in ("suplantable", "parcial") and r.dmarc.estado == "ok":
        pasos.append(PASOS_ARREGLO["dmarc_subir"])
    return pasos


def _tarjeta_html(r: Resultado) -> str:
    e = html.escape
    color = COLORES[r.veredicto]
    partes = [
        f'<section class="tarjeta" style="border-left-color:{color}">',
        f'<h2>{ICONOS[r.veredicto]} {e(r.dominio)}</h2>',
        f'<p class="veredicto" style="color:{color}">{e(FRASES[r.veredicto])}</p>',
    ]
    if r.error:
        partes += [f"<p>Error: {e(r.error)}</p>", "</section>"]
        return "\n".join(partes)

    def fila(nombre: str, valor: str, detalle: str = "") -> str:
        extra = f"<br><code>{e(detalle)}</code>" if detalle else ""
        return f"<tr><th>{nombre}</th><td>{e(valor)}{extra}</td></tr>"

    if r.dkim_claves:
        dkim = ", ".join(f"{c.selector} ({c.tipo} {c.bits or '?'} bits)" for c in r.dkim_claves)
    else:
        dkim = "No encontrado en selectores habituales (no concluyente)"
    spf = r.spf.estado
    if r.spf.estado == "ok":
        spf += f" · all='{r.spf.all or '—'}' · {r.spf.lookups}/{SPF_MAX_LOOKUPS} consultas DNS"
    dmarc = r.dmarc.estado + (f" · p={r.dmarc.politica}" if r.dmarc.politica else "")
    partes += [
        "<table>",
        fila("MX", ", ".join(r.mx) if r.mx else "ninguno"),
        fila("SPF", spf, r.spf.registro),
        fila("DMARC", dmarc, r.dmarc.registro),
        fila("DKIM", dkim),
        fila("MTA-STS", "sí" if r.mta_sts else "no"),
        fila("TLS-RPT", "sí" if r.tls_rpt else "no"),
        fila("BIMI", "sí" if r.bimi else "no"),
        "</table>",
    ]
    if r.avisos:
        partes.append("<h3>Qué revisar</h3><ul>")
        partes += [f"<li>{e(a)}</li>" for a in r.avisos]
        partes.append("</ul>")
    pasos = _pasos(r)
    if pasos:
        partes.append("<h3>Cómo arreglarlo</h3><ol>")
        partes += [f"<li>{e(p)}</li>" for p in pasos]
        partes.append("</ol>")
    partes.append("</section>")
    return "\n".join(partes)


def informe_html(resultados: list[Resultado], fecha: str | None = None) -> str:
    """Página HTML autónoma (sin enlaces externos) con el resultado de cada dominio."""
    fecha = fecha or date.today().isoformat()
    tarjetas = "\n".join(_tarjeta_html(r) for r in resultados)
    return f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Informe spoofcheck · {fecha}</title>
<style>
  body {{ font-family: system-ui, sans-serif; max-width: 860px; margin: 2rem auto;
         padding: 0 1rem; color: #1f2328; background: #f6f8fa; }}
  .tarjeta {{ background: #fff; border: 1px solid #d0d7de; border-left: 6px solid;
             border-radius: 8px; padding: 1rem 1.5rem; margin: 1.5rem 0; }}
  .veredicto {{ font-weight: 600; }}
  table {{ border-collapse: collapse; width: 100%; }}
  th, td {{ text-align: left; vertical-align: top; padding: .4rem .6rem;
           border-bottom: 1px solid #eaeef2; }}
  th {{ width: 7rem; }}
  code {{ font-size: .85em; color: #57606a; word-break: break-all; }}
  footer {{ color: #57606a; font-size: .85em; margin-top: 2rem; }}
</style>
</head>
<body>
<h1>¿Pueden suplantar este dominio por email?</h1>
<p>Informe generado el {fecha} con spoofcheck {__version__}.</p>
{tarjetas}
<footer>
  Solo se han hecho consultas DNS públicas: no se ha escaneado ni contactado ningún servidor.
  DKIM no se puede enumerar, así que «no encontrado» no significa que no exista.
</footer>
</body>
</html>
"""


# --------------------------------------------------------------------------- #
# Salida: lote (CSV privado + resumen agregado publicable)
# --------------------------------------------------------------------------- #
COLUMNAS_CSV = [
    "dominio", "veredicto", "tiene_mx", "spf_estado", "spf_all", "spf_lookups",
    "dmarc_estado", "dmarc_politica", "dmarc_sp", "dmarc_pct", "dmarc_rua",
    "dkim_selectores", "dkim_bits_min", "mta_sts", "tls_rpt", "bimi", "avisos", "error",
]


def fila_csv(r: Resultado, extra: dict[str, str]) -> dict[str, str]:
    fila = dict(extra)
    fila.update({
        "dominio": r.dominio, "veredicto": r.veredicto, "tiene_mx": r.tiene_mx,
        "spf_estado": r.spf.estado, "spf_all": r.spf.all, "spf_lookups": r.spf.lookups,
        "dmarc_estado": r.dmarc.estado, "dmarc_politica": r.dmarc.politica,
        "dmarc_sp": r.dmarc.politica_subdominios, "dmarc_pct": r.dmarc.pct,
        "dmarc_rua": r.dmarc.rua, "dkim_selectores": " ".join(r.dkim_selectores),
        "dkim_bits_min": min((c.bits for c in r.dkim_claves if c.bits), default=""),
        "mta_sts": r.mta_sts, "tls_rpt": r.tls_rpt, "bimi": r.bimi,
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
    dkim = sum(1 for f in validas if f.get("dkim_selectores"))
    dkim_debil = sum(1 for f in validas
                     if str(f.get("dkim_bits_min") or "").isdigit()
                     and int(f["dkim_bits_min"]) < DKIM_MIN_BITS)
    bimi = sum(1 for f in validas if str(f.get("bimi")) == "True")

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
        f"- DKIM encontrado en selectores habituales: {dkim} ({_pct(dkim, n)})",
        f"- Claves DKIM débiles (menos de {DKIM_MIN_BITS} bits): {dkim_debil} ({_pct(dkim_debil, n)})",
        f"- MTA-STS publicado: {sts} ({_pct(sts, n)})",
        f"- BIMI publicado: {bimi} ({_pct(bimi, n)})",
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


def ruta_salida(ruta: str, extensiones: tuple[str, ...]) -> Path:
    """Comprueba una ruta de salida antes de escribir en ella.

    Solo acepta las extensiones esperadas (así un error al escribir, como
    --html spoofcheck.py, no machaca el propio programa ni otros archivos)
    y exige que la carpeta de destino ya exista.
    """
    destino = Path(ruta).expanduser().resolve()
    if destino.suffix.lower() not in extensiones:
        raise SystemExit(f"La salida '{ruta}' debe terminar en {' o '.join(extensiones)}.")
    if destino.is_dir() or not destino.parent.is_dir():
        raise SystemExit(f"No se puede escribir en '{ruta}': revisa la carpeta.")
    return destino


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="spoofcheck", description="¿Pueden suplantar a tu empresa por email?")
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
    p1.add_argument("--html", metavar="ARCHIVO",
                    help="Guardar además un informe HTML (p. ej. informe.html)")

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
    # Validar las rutas de salida antes de hacer ninguna consulta DNS
    if a.modo == "dominio" and a.html:
        a.html = ruta_salida(a.html, (".html", ".htm"))
    if a.modo == "lote":
        a.salida = ruta_salida(a.salida, (".csv",))
        a.resumen = ruta_salida(a.resumen, (".md",))
    dns = DNSClient(timeout=a.timeout, nameservers=a.dns)
    if not a.sin_canario and not comprobar_dns_funciona(dns):
        print("ERROR: el DNS no devuelve registros DMARC de dominios conocidos "
              f"({', '.join(CANARIOS)}).\nTu red puede estar filtrando DNS; prueba con "
              "--dns 1.1.1.1,9.9.9.9. Sin esto, todos los resultados serían falsos.",
              file=sys.stderr)
        return 3

    if a.modo == "dominio":
        salida_json, resultados, peor = [], [], 0
        for bruto in a.dominios:
            d = normalizar_dominio(bruto)
            if not d:
                print(f"Dominio no válido: {bruto}", file=sys.stderr)
                peor = max(peor, 2)
                continue
            r = analizar_dominio(dns, d)
            resultados.append(r)
            peor = max(peor, {"protegido": 0, "parcial": 1, "suplantable": 1, "error": 2}[r.veredicto])
            if a.json:
                salida_json.append(asdict(r))
            else:
                print(informe_texto(r))
        if a.json:
            print(json.dumps(salida_json, ensure_ascii=False, indent=2))
        if a.html and resultados:
            with open(a.html, "w", encoding="utf-8") as fh:
                fh.write(informe_html(resultados))
            print(f"Informe HTML guardado en: {a.html}", file=sys.stderr)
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
