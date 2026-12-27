# SpoofCheck Canarias 🔴🟡🟢

[![Tests](https://github.com/Yoyanrv/spoofcheck-canarias/actions/workflows/tests.yml/badge.svg)](https://github.com/Yoyanrv/spoofcheck-canarias/actions/workflows/tests.yml) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue) ![Licencia MIT](https://img.shields.io/badge/licencia-MIT-green)

**¿Pueden suplantar a tu empresa por email?**

Herramienta en Python que revisa los registros DNS públicos de un dominio (SPF, DMARC, DKIM, MTA-STS, TLS-RPT y BIMI) y te dice, en lenguaje claro, si alguien podría enviar correos haciéndose pasar por esa empresa.

El fraude del CEO, las facturas falsas con un IBAN cambiado y el phishing "de tu banco" o "de tu proveedor" funcionan porque muchos dominios no tienen una política DMARC que bloquee los correos falsos.

📊 **Resultados:** 8 de cada 10 empresas con sede o tienda en Canarias (4.277 analizadas, 14 sectores) pueden ser suplantadas por email. [Ver el estudio de diciembre de 2026](docs/resultados/estudio-2026-12.md) · [Piloto de 60 empresas](docs/resultados/piloto-2026-12.md).

> **Solo hace consultas DNS públicas.** Son las mismas que hace cualquier servidor de correo al recibir un email. No escanea puertos, no se conecta a los servidores de la empresa y no envía correos.

---

## Instalación

Con pip, directamente desde GitHub. Se instala el comando `spoofcheck`:

```bash
pip install git+https://github.com/Yoyanrv/spoofcheck-canarias.git
spoofcheck dominio miempresa.es
```

O clonando el repositorio:

```bash
git clone https://github.com/Yoyanrv/spoofcheck-canarias.git
cd spoofcheck-canarias
pip install -r requirements.txt
python spoofcheck.py dominio miempresa.es
```

En los ejemplos de abajo, si lo instalaste con pip, puedes escribir `spoofcheck` en lugar de `python spoofcheck.py`.

## Uso

### Comprobar tu dominio

```bash
python spoofcheck.py dominio miempresa.es
```

```
🔴  miempresa.es
   Suplantable: cualquiera puede enviar correos que parezcan de este dominio...

   MX       : miempresa-es.mail.protection.outlook.com
   SPF      : ok  (v=spf1 include:spf.protection.outlook.com ~all)
   DMARC    : ok  (v=DMARC1; p=none)
   ...
   Qué revisar:
    - DMARC en 'p=none': solo observa, no bloquea correos falsos.
    - DMARC sin 'rua': la empresa no recibe informes de quién envía en su nombre.
```

Opciones útiles: `--html informe.html` para guardar además un informe que se abre en el navegador, con lo que hay que revisar y cómo arreglarlo; `--json` para obtener JSON; y `--dns 1.1.1.1,9.9.9.9` si tu red filtra el DNS (va antes del subcomando: `python spoofcheck.py --dns 1.1.1.1,9.9.9.9 dominio miempresa.es`).

### Analizar un lote (para estudios)

```bash
python spoofcheck.py lote dominios.csv --agrupar sector isla \
    --salida resultados_privado.csv --resumen resumen.md
```

- `dominios.csv` necesita una columna `dominio`. El resto de columnas (`sector`, `isla`...) se conservan y sirven para agrupar. Acepta URLs, emails o dominios con `www.`, y los normaliza.
- `resultados_privado.csv` contiene el detalle por dominio. **No lo publiques.**
- `resumen.md` contiene solo estadísticas agregadas. Los grupos con menos de 5 dominios se ocultan para no identificar a nadie (`--min-grupo`).

Antes de empezar, la herramienta comprueba que tu DNS devuelve el DMARC de dominios conocidos. Si tu red filtra el DNS, se detiene, porque si no todos los resultados saldrían falsamente "suplantables".

## Cómo se decide el veredicto

| Veredicto | Condición |
|---|---|
| 🟢 **Protegido** | DMARC `p=reject` aplicado al 100 % |
| 🟡 **Parcial** | DMARC `p=quarantine` o `pct` < 100 (los correos falsos pueden acabar en spam) |
| 🔴 **Suplantable** | Sin DMARC, DMARC inválido o `p=none` |

**¿Por qué no basta con SPF?** SPF valida el remitente técnico del sobre (`MAIL FROM`), no el `De:` que ve la víctima. Lo que enlaza ese `De:` con SPF/DKIM y le dice al receptor qué hacer con los correos falsos es DMARC.

Además, la herramienta avisa de:

- SPF ausente, duplicado, con `+all`, `?all` o sin `all`.
- SPF con más de 10 consultas DNS (RFC 7208), que muchos receptores dan por inválido.
- DMARC sin informes (`rua`) o con subdominios desprotegidos (`sp=none`).
- Dominios sin MX que, aunque no reciban correo, se pueden suplantar igual.
- Claves DKIM RSA de menos de 1024 bits, que los receptores deben ignorar (RFC 8301). También mide el tamaño de cada clave y no cuenta las claves revocadas (`p=` vacío).
- BIMI (el logo de la empresa en el buzón) publicado sin DMARC en `quarantine` o `reject`, que es cuando no funciona.

**Limitación:** DKIM no se puede enumerar. Se prueban unos 30 selectores habituales (`google`, `selector1`, `default`, `k1`, `zoho`...), así que "no encontrado" no significa "no existe".

## Cómo arreglarlo (resumen)

1. **SPF:** un único registro con todos los servicios que envían correo en tu nombre, acabado en `~all` o `-all`.
2. **DKIM:** actívalo en tu proveedor (Microsoft 365, Google Workspace, tu hosting...).
3. **DMARC:** empieza con `v=DMARC1; p=none; rua=mailto:dmarc@tudominio.es`. Revisa los informes durante 2–4 semanas, pasa a `p=quarantine` y después a `p=reject`.
4. **Dominios que no envían correo:** `v=spf1 -all` y `v=DMARC1; p=reject;`.

## Uso responsable

- Usa solo información DNS pública y publica resultados **agregados**, nunca señalando a una empresa concreta.
- Si contactas con una empresa por su resultado, hazlo en privado, sin presionar y ofreciendo ayuda.
- Esta herramienta no está pensada para pruebas activas. Cualquier prueba sobre sistemas de terceros requiere autorización por escrito.

## Tests

```bash
pip install pytest
python -m pytest -q
```

Las versiones exactas de las dependencias están fijadas en `uv.lock` (y, con hashes, en `requirements-ci.txt` para la CI).

## Autor

**Johan Rodríguez Velázquez**, técnico de ciberseguridad en Gran Canaria. [LinkedIn](https://www.linkedin.com/in/johanrove/) · [GitHub](https://github.com/Yoyanrv)

Licencia MIT.
