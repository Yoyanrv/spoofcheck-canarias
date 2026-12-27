# Cambios

## 0.2.1 (diciembre 2026)

- `spoofcheck --version` y la ayuda muestran solo `spoofcheck`, sin la ruta completa de Python (se veía así en Windows).

## 0.2.0 (diciembre 2026)

- **DKIM:** mide el tamaño de cada clave (RSA o Ed25519) y avisa si es de menos de 1024 bits. Las claves revocadas (`p=` vacío) ya no cuentan como DKIM activo. Pasa de 15 a 30 selectores probados (Zoho, Proton, Mailjet, HubSpot...).
- **BIMI:** comprueba si el dominio publica BIMI y avisa si lo hace sin una política DMARC que lo haga funcionar.
- **Informe HTML:** `spoofcheck dominio miempresa.es --html informe.html` genera una página con el resultado, lo que hay que revisar y los pasos para arreglarlo.
- **Instalación con pip:** `pip install git+https://github.com/Yoyanrv/spoofcheck-canarias.git` instala el comando `spoofcheck`.
- Las rutas de salida (`--html`, `--salida`, `--resumen`) se validan: solo se aceptan las extensiones esperadas y una carpeta que exista.
- `uv.lock` con las versiones exactas de las dependencias.
- El CSV del modo `lote` añade las columnas `dkim_bits_min` y `bimi`, y el resumen cuenta DKIM, claves débiles y BIMI.

## 0.1.0 (diciembre 2026)

- Primera versión: SPF, DMARC, DKIM, MTA-STS y TLS-RPT; modos `dominio` y `lote`; comprobación de que el DNS funciona; CI en Linux y Windows.
