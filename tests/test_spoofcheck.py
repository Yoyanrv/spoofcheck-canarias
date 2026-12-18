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
