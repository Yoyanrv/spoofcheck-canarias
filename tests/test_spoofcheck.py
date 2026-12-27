import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import spoofcheck as sc  # noqa: E402


class FakeDNS:
    """Resolver falso: {nombre: [txt, ...]} y {nombre: [mx, ...]}."""

    def __init__(self, txt=None, mx=None, fallos=(), inexistentes=()):
        self._txt, self._mx, self._fallos = txt or {}, mx or {}, set(fallos)
        self._inexistentes = set(inexistentes)

    def ns(self, name):
        if name in self._fallos:
            raise sc.DNSError("timeout")
        return [] if name in self._inexistentes else ["ns1.proveedor.es"]

    def txt(self, name):
        if name in self._fallos:
            raise sc.DNSError("timeout")
        return self._txt.get(name, [])

    def mx(self, name):
        if name in self._fallos:
            raise sc.DNSError("timeout")
        return self._mx.get(name, [])


def test_normalizar():
    assert sc.normalizar_dominio("https://www.Empresa.es/contacto?x=1") == "empresa.es"
    assert sc.normalizar_dominio("info@hotel-ejemplo.com") == "hotel-ejemplo.com"
    assert sc.normalizar_dominio("piñas.es") == "xn--pias-hqa.es"
    assert sc.normalizar_dominio("no es un dominio") is None
    assert sc.normalizar_dominio("") is None


def test_protegido():
    dns = FakeDNS(
        txt={
            "ej.es": ["v=spf1 include:_spf.google.com -all"],
            "_spf.google.com": ["v=spf1 include:_netblocks.google.com ~all"],
            "_dmarc.ej.es": ["v=DMARC1; p=reject; rua=mailto:d@ej.es"],
            "google._domainkey.ej.es": ["v=DKIM1; k=rsa; p=MIIBIjAN"],
        },
        mx={"ej.es": ["aspmx.l.google.com"]},
    )
    r = sc.analizar_dominio(dns, "ej.es")
    assert r.veredicto == "protegido"
    assert r.spf.all == "-"
    assert r.spf.lookups == 2
    assert r.dkim_selectores == ["google"]
    assert r.dmarc.rua is True


def test_sin_dmarc_es_suplantable_aunque_spf_estricto():
    dns = FakeDNS(txt={"ej.es": ["v=spf1 mx -all"]}, mx={"ej.es": ["mail.ej.es"]})
    r = sc.analizar_dominio(dns, "ej.es")
    assert r.veredicto == "suplantable"


def test_p_none_suplantable_y_quarantine_parcial():
    base = {"ej.es": ["v=spf1 -all"]}
    r = sc.analizar_dominio(FakeDNS(txt={**base, "_dmarc.ej.es": ["v=DMARC1; p=none"]}), "ej.es")
    assert r.veredicto == "suplantable"
    r = sc.analizar_dominio(FakeDNS(txt={**base, "_dmarc.ej.es": ["v=DMARC1; p=quarantine"]}), "ej.es")
    assert r.veredicto == "parcial"
    r = sc.analizar_dominio(FakeDNS(txt={**base, "_dmarc.ej.es": ["v=DMARC1; p=reject; pct=50"]}), "ej.es")
    assert r.veredicto == "parcial"


def test_dmarc_invalido_y_multiple():
    r = sc.analizar_dmarc(["v=DMARC1; rua=mailto:x@y.es"])
    assert r.estado == "invalido"
    r = sc.analizar_dmarc(["v=DMARC1; p=reject", "v=DMARC1; p=none"])
    assert r.estado == "multiple"
    assert sc.calcular_veredicto(r) == "suplantable"


def test_spf_problemas():
    dns = FakeDNS()
    assert sc.analizar_spf(dns, "x.es", ["v=spf1 +all"]).all == "+"
    assert sc.analizar_spf(dns, "x.es", ["v=spf1 a", "v=spf1 mx"]).estado == "multiple"
    assert sc.analizar_spf(dns, "x.es", ["v=spf1 a mx"]).all == ""
    assert sc.analizar_spf(dns, "x.es", ["google-site-verification=abc"]).estado == "ausente"
    # 'v=spf10' no es SPF
    assert sc.analizar_spf(dns, "x.es", ["v=spf10 -all"]).estado == "ausente"


def test_spf_demasiados_lookups_y_bucle():
    txt = {f"i{i}.es": [f"v=spf1 include:i{i + 1}.es a mx"] for i in range(6)}
    txt["i6.es"] = ["v=spf1 include:i0.es -all"]  # bucle
    dns = FakeDNS(txt=txt)
    r = sc.analizar_spf(dns, "x.es", ["v=spf1 include:i0.es -all"])
    assert r.lookups > sc.SPF_MAX_LOOKUPS
    assert any("consultas DNS" in a for a in r.avisos)


def test_error_dns():
    r = sc.analizar_dominio(FakeDNS(fallos={"ej.es"}), "ej.es")
    assert r.veredicto == "error"


def test_resumen_no_muestra_grupos_pequenos():
    filas = []
    for i in range(6):
        r = sc.analizar_dominio(FakeDNS(), f"a{i}.es")
        filas.append(sc.fila_csv(r, {"sector": "hosteleria"}))
    r = sc.analizar_dominio(FakeDNS(), "solo.es")
    filas.append(sc.fila_csv(r, {"sector": "naviera"}))
    md = sc.resumen_markdown(filas, ["sector"], min_grupo=5)
    assert "hosteleria" in md
    assert "naviera" not in md
    assert "solo.es" not in md and "a0.es" not in md


def test_dominio_inexistente_es_error_no_suplantable():
    r = sc.analizar_dominio(FakeDNS(inexistentes={"nada.es"}), "nada.es")
    assert r.veredicto == "error"


def test_canario_detecta_dns_roto():
    assert sc.comprobar_dns_funciona(FakeDNS()) is False
    ok = FakeDNS(txt={"_dmarc.google.com": ["v=DMARC1; p=reject"]})
    assert sc.comprobar_dns_funciona(ok) is True


def test_opcion_dns_no_se_come_el_subcomando(monkeypatch):
    usados = {}

    class DNSFalso(FakeDNS):
        def __init__(self, timeout=5.0, nameservers=None):
            super().__init__()
            usados["ns"] = nameservers

    monkeypatch.setattr(sc, "DNSClient", DNSFalso)
    monkeypatch.setattr(sc, "comprobar_dns_funciona", lambda dns: True)
    sc.main(["--dns", "1.1.1.1,9.9.9.9", "--dns", "8.8.8.8",
             "dominio", "ejemplo.es", "--json"])
    assert usados["ns"] == ["1.1.1.1", "9.9.9.9", "8.8.8.8"]


# --------------------------------------------------------------------------- #
# Novedades de la versión 0.2: claves DKIM, BIMI e informe HTML
# --------------------------------------------------------------------------- #
# Claves públicas RSA reales generadas con OpenSSL solo para los tests.
CLAVE_512 = "MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAMxd018sTxZHKjstcA/ImMbbsy8DWjXdUBdAgmyXalQ+kaFXEdptMih8tno/FuKIrtTGPf97MIruYs6djHVXtUsCAwEAAQ=="
CLAVE_2048 = (
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwNDQl5DSZfQPiDH7llOX"
    "Be77GKIxTSqJpdRwNe1J+JR4e0c66SKxU1Cc4yQF85Rork+9yBbyrOWvEUf02I2N"
    "F7v+LD/EcTfJ+4OZcoPsCGVimHIJxns+iO14hixHFxmFNBMJTRTovI+PukTWa92y"
    "AWFR+tyqKO98vQ/NRuyNWEvY3kookmGT28PNZY11iahWbcb2Z+kREHcGnAOUBisx"
    "oJgY36MpdaSOK7xg3o63+dSnn9+6Xe7IN3Sr71DSYufQ5OUewAImt2YyjwNy/PW8"
    "ADF5X368ZV2aHjrPS3OU3C2XW722T8wptQKxuFGx+KyHxZbdu+ZcCSOzknU4uSsC"
    "qQIDAQAB"
)


def test_bits_de_la_clave_dkim():
    c = sc.analizar_clave_dkim("s1", f"v=DKIM1; k=rsa; p={CLAVE_2048}")
    assert (c.tipo, c.bits) == ("rsa", 2048)
    c = sc.analizar_clave_dkim("s1", f"v=DKIM1; k=rsa; p={CLAVE_512}")
    assert c.bits == 512
    c = sc.analizar_clave_dkim("s1", "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=")
    assert (c.tipo, c.bits) == ("ed25519", 256)
    # Clave partida en trozos con espacios, como la publican algunos paneles
    con_espacios = " ".join(CLAVE_2048[i:i + 50] for i in range(0, len(CLAVE_2048), 50))
    assert sc.analizar_clave_dkim("s1", f"v=DKIM1; p={con_espacios}").bits == 2048


def test_clave_dkim_revocada_o_rota():
    assert sc.analizar_clave_dkim("s1", "v=DKIM1; p=") is None          # revocada
    assert sc.analizar_clave_dkim("s1", "google-site-verification=x") is None
    c = sc.analizar_clave_dkim("s1", "v=DKIM1; k=rsa; p=MIIBIjAN")      # truncada
    assert c is not None and c.bits == 0


def test_aviso_clave_dkim_debil():
    dns = FakeDNS(txt={
        "ej.es": ["v=spf1 -all"],
        "_dmarc.ej.es": ["v=DMARC1; p=reject; rua=mailto:d@ej.es"],
        "default._domainkey.ej.es": [f"v=DKIM1; k=rsa; p={CLAVE_512}"],
        "selector1._domainkey.ej.es": ["v=DKIM1; p="],                    # revocada
    })
    r = sc.analizar_dominio(dns, "ej.es")
    assert r.dkim_selectores == ["default"]
    assert any("512 bits" in a for a in r.avisos)
    assert sc.fila_csv(r, {})["dkim_bits_min"] == 512


def test_bimi():
    dns = FakeDNS(txt={
        "ej.es": ["v=spf1 -all"],
        "_dmarc.ej.es": ["v=DMARC1; p=none"],
        "default._bimi.ej.es": ["v=BIMI1; l=https://ej.es/logo.svg"],
    })
    r = sc.analizar_dominio(dns, "ej.es")
    assert r.bimi is True
    assert any("BIMI" in a for a in r.avisos)


def test_informe_html_escapa_y_explica():
    dns = FakeDNS(txt={"ej.es": ['v=spf1 include:<script>x</script> ~all']})
    r = sc.analizar_dominio(dns, "ej.es")
    pagina = sc.informe_html([r], fecha="2026-12-22")
    assert pagina.startswith("<!DOCTYPE html>")
    assert "<script>" not in pagina and "&lt;script&gt;" in pagina
    assert "Suplantable" in pagina and "Cómo arreglarlo" in pagina
    assert "2026-12-22" in pagina


def test_opcion_html_guarda_el_archivo(monkeypatch, tmp_path):
    class DNSFalso(FakeDNS):
        def __init__(self, timeout=5.0, nameservers=None):
            super().__init__(txt={"_dmarc.ejemplo.es": ["v=DMARC1; p=reject"]})

    monkeypatch.setattr(sc, "DNSClient", DNSFalso)
    monkeypatch.setattr(sc, "comprobar_dns_funciona", lambda dns: True)
    destino = tmp_path / "informe.html"
    codigo = sc.main(["dominio", "ejemplo.es", "--html", str(destino)])
    assert codigo == 0
    assert "ejemplo.es" in destino.read_text(encoding="utf-8")


def test_resumen_cuenta_dkim_y_bimi():
    dns = FakeDNS(txt={
        "_dmarc.a.es": ["v=DMARC1; p=reject"],
        "default._domainkey.a.es": [f"v=DKIM1; k=rsa; p={CLAVE_512}"],
        "default._bimi.a.es": ["v=BIMI1; l=https://a.es/l.svg"],
    })
    filas = [sc.fila_csv(sc.analizar_dominio(dns, "a.es"), {})]
    md = sc.resumen_markdown(filas, [])
    assert "DKIM encontrado en selectores habituales: 1" in md
    assert "Claves DKIM débiles (menos de 1024 bits): 1" in md
    assert "BIMI publicado: 1" in md


def test_rutas_de_salida_se_validan(tmp_path):
    import pytest
    assert sc.ruta_salida(str(tmp_path / "informe.html"), (".html",)).name == "informe.html"
    with pytest.raises(SystemExit):
        sc.ruta_salida(str(tmp_path / "spoofcheck.py"), (".html",))   # extensión no válida
    with pytest.raises(SystemExit):
        sc.ruta_salida(str(tmp_path / "no-existe" / "x.html"), (".html",))
    with pytest.raises(SystemExit):
        sc.main(["--sin-canario", "dominio", "ejemplo.es", "--html", "informe.txt"])


def test_version_muestra_nombre_corto(capsys):
    import pytest
    with pytest.raises(SystemExit):
        sc.main(["--version"])
    assert capsys.readouterr().out.strip() == f"spoofcheck {sc.__version__}"
