# Estudio ampliado: 4.277 empresas canarias (diciembre de 2026)

**8 de cada 10 empresas con sede o tienda en Canarias (el 79 %) pueden ser suplantadas por email.** Solo 361 de 4.277 bloquean por completo los correos falsos que usan su nombre.

![Gráfico: el 79 % de las 4.277 empresas analizadas son suplantables, por sector](estudio-2026-12.png)

> Todos los resultados están agrupados. No se publica ni se señala a ninguna empresa concreta.

Este estudio amplía el [piloto de 60 empresas](piloto-2026-12.md) a 14 sectores, entre ellos el turismo. Qué significa "suplantable" y cómo se decide cada veredicto está explicado en el piloto y en el [README](../../README.md#cómo-se-decide-el-veredicto).

## Cifras principales

| Veredicto | Empresas | % |
|---|---:|---:|
| 🔴 Suplantable | 3.398 | 79,4 % |
| 🟡 Parcial (el correo falso va a spam, pero llega) | 518 | 12,1 % |
| 🟢 Protegido | 361 | 8,4 % |

- **El 86 % tiene SPF**, pero SPF por sí solo no protege el remitente que ve el cliente.
- **El 44 % no tiene DMARC**, y otro **35 % lo tiene en `p=none`**, un modo que solo observa y no bloquea nada.
- Solo el **20 %** recibe informes DMARC (`rua`), así que la mayoría no sabe quién está enviando correo en su nombre.
- Solo **17 empresas** (el 0,4 %) publican MTA-STS.

| DMARC | Empresas | % |
|---|---:|---:|
| Sin DMARC | 1.902 | 44,5 % |
| DMARC inválido (duplicado o mal escrito) | 9 | 0,2 % |
| `p=none` (solo observa) | 1.487 | 34,8 % |
| `p=quarantine` (a spam) | 515 | 12,0 % |
| `p=reject` (rechaza) | 364 | 8,5 % |

| SPF | Empresas | % |
|---|---:|---:|
| Sin SPF | 592 | 13,8 % |
| Varios SPF (inválido) | 20 | 0,5 % |
| `-all` (estricto) | 1.115 | 26,1 % |
| `~all` (suave) | 2.298 | 53,7 % |
| `?all` o sin `all` | 251 | 5,9 % |
| `+all` (permite a cualquiera) | 1 | 0,0 % |

## Por sector

Banca y seguros es el único sector donde la mayoría está protegida. En los demás, entre el 73 % y el 86 % de las empresas son suplantables.

| Sector | Empresas | 🔴 Suplantable | 🟡 Parcial | 🟢 Protegido |
|---|---:|---:|---:|---:|
| Asesorías y despachos | 95 | 86 % | 9 % | 4 % |
| Turismo: alojamiento (vacacional, extrahotelero) | 291 | 85 % | 10 % | 5 % |
| Turismo: agencias y excursiones | 706 | 84 % | 10 % | 5 % |
| Salud | 332 | 84 % | 10 % | 7 % |
| Servicios personales y formación | 196 | 84 % | 9 % | 8 % |
| Ocio y deporte | 113 | 83 % | 12 % | 5 % |
| Hostelería y restauración | 220 | 82 % | 13 % | 5 % |
| Otros servicios | 226 | 79 % | 14 % | 7 % |
| Construcción e inmobiliaria | 359 | 78 % | 13 % | 9 % |
| Transporte y automoción | 311 | 77 % | 14 % | 10 % |
| Comercio | 1.003 | 76 % | 14 % | 10 % |
| Turismo: hoteles | 158 | 74 % | 15 % | 11 % |
| Industria y alimentación | 202 | 73 % | 14 % | 13 % |
| Banca y seguros | 65 | 45 % | 12 % | 43 % |

## Por isla

| Isla | Empresas | 🔴 Suplantable |
|---|---:|---:|
| Tenerife | 3.503 | 78 % |
| Gran Canaria | 109 | 86 % |
| Lanzarote | 48 | 83 % |
| Fuerteventura | 23 | 83 % |
| La Palma | 22 | 91 % |

No se muestran por separado La Gomera ni El Hierro, porque tienen menos de 10 empresas. Tampoco se muestran 563 empresas turísticas de venta online cuya isla no consta en el registro. Todas ellas sí cuentan en el total y en su sector.

## Actualización del 27 de diciembre: claves DKIM (spoofcheck 0.2)

Las 4.277 empresas se volvieron a analizar el 27 de diciembre de 2026 con la versión 0.2 de spoofcheck, que además mide el tamaño de las claves DKIM. El veredicto general apenas cambió en esos seis días: 79 % suplantable, 12 % parcial y 8 % protegido. Solo 5 empresas cambiaron de grupo y 8 dominios no respondieron.

| DKIM | Empresas | % |
|---|---:|---:|
| DKIM encontrado en los selectores habituales | 1.631 | 38 % del total |
| Clave más corta de 2.048 bits o más | 818 | 50 % de las que tienen DKIM |
| Clave más corta de 1.024 bits (el mínimo aceptado) | 800 | 49 % de las que tienen DKIM |
| Clave de menos de 1.024 bits (débil, se ignora) | 2 | 0,1 % de las que tienen DKIM |

- En 11 empresas con DKIM no se pudo medir la clave.
- DKIM no se puede enumerar: que no se encuentre en los 30 selectores habituales no significa que no exista. El 38 % es un mínimo.
- La mitad de las empresas con DKIM firma con claves de 1.024 bits. Siguen siendo válidas, pero hoy se recomiendan 2.048.
- Solo 40 empresas (0,9 %) publican BIMI, el logo de la marca en el buzón.

## Método

1. **De dónde salen las webs** (todas son fuentes públicas):
   - [Datos abiertos del Cabildo de Tenerife](https://datos.tenerife.es): 14 listados de comercios, industria, servicios, salud, hostelería, transporte, alojamiento, ocio y formación privada, con la web y el email de cada empresa.
   - [Registro General Turístico de Canarias](https://datos.canarias.es): los intermediarios y las agencias de viaje online.
   - Un directorio público de empresas, recorrido por categoría e isla.
   - Cadenas hoteleras con sede en Canarias.
2. **Limpieza:**
   - Si la empresa tiene un email con dominio propio, se analiza ese dominio. Si no, se analiza el de su web.
   - Se quitaron los organismos públicos, los colegios públicos, las asociaciones, las ONG, los correos gratuitos (Gmail, Hotmail…), las redes sociales y las plataformas de reservas.
   - Las cadenas nacionales con tienda en Canarias cuentan una sola vez.
   - De 6.169 dominios, 1.892 ya no existían (empresas cerradas o dominios caducados) y no cuentan.
3. **Análisis:** `spoofcheck.py lote`, el 21 de diciembre de 2026. Solo se hicieron consultas DNS públicas (SPF, DMARC, DKIM, MTA-STS y TLS-RPT) a través de los resolvedores públicos de Google y Cloudflare. No se escaneó ninguna web ni ningún servidor.
4. **Privacidad:** la lista de dominios y los resultados por empresa se guardan en privado y no se publican.

## Límites

- **El peso de Tenerife.** El Cabildo de Tenerife es el único que publica sus listados de empresas con la web de cada una, así que el 82 % de las empresas con isla conocida son de Tenerife. Las cifras por sector son sólidas, pero la comparación entre islas es solo orientativa.
- La muestra solo incluye empresas que tienen web o email con dominio propio y que aparecen en esas fuentes. No es una muestra aleatoria.
- El veredicto mide la configuración DNS de ese día. Cualquier empresa puede corregirla en cualquier momento.
