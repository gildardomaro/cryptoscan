# CryptoGuard AML Scanner

Aplicación web de **escaneo de billeteras y auditoría de riesgo on-chain** para seis redes. Funciona sin backend: consulta APIs públicas de blockchain directamente desde el navegador.

---

## Qué hace realmente

### Datos que consulta en vivo

| Red | Fuente |
|---|---|
| TRON | TronGrid (`/v1/accounts`, `balanceOf` al contrato USDT, `getBlackListStatus`) y Tronscan |
| Ethereum / BNB / Polygon | Blockscout + RPCs públicos (varios, con timeout y reintento) |
| Bitcoin | Blockstream Esplora |
| Solana | RPC público de Solana |

Se obtienen saldos, historial de transferencias, contrapartes y el estado de congelamiento del contrato Tether.

### Cómo se calcula el nivel de riesgo

El puntaje se compone de tres cosas, en este orden de peso:

1. **Sanciones OFAC (dato verificable).** Comparación exacta contra un snapshot local de la lista **OFAC SDN** (`sanctions-data.js`). Una coincidencia lleva el riesgo a **100% / Crítico**.
2. **Lista negra del contrato Tether (dato on-chain).** Consulta directa de `getBlackListStatus` en USDT TRC-20 y ERC-20. Si la billetera está congelada: **95% / Crítico**.
3. **Heurística de volumen y actividad** sobre los saldos observados (`>100k` → 42%, `>20k` → 36%, `>1k` → 22%, `>0` → 15%, sin datos → 20%).

> ⚠️ **No es trazabilidad AML completa.** No sigue saltos de fondos, no hace clustering de mezcladores, no analiza exposición indirecta y no sustituye a un proveedor AML ni a un dictamen de cumplimiento. Las etiquetas de contrapartes desconocidas dicen explícitamente "no identificada": el sistema no inventa identidades de exchanges.

---

## Base de sanciones OFAC

`sanctions-data.js` es un **snapshot** de las direcciones de criptomonedas de la lista SDN de la OFAC. Se guarda en local para no depender de CORS ni de terceros, y la interfaz siempre muestra **cuántas direcciones** y **de qué fecha** es el snapshot.

### Actualizarla

```powershell
node tools/build-sanctions.js
```

El script descarga el CSV oficial de OFAC, extrae las direcciones por divisa y reescribe `sanctions-data.js`. Después haz commit del archivo actualizado.

- Fuente: <https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.CSV>
- Cobertura actual: EVM 94 · TRON 99 · Bitcoin 253 · Solana 2
- Si el snapshot no carga, la app lo advierte en pantalla y **no** afirma que la billetera esté limpia.

> Un snapshot caduca. La OFAC publica cambios con frecuencia: si usas esto para decisiones reales, actualízalo de forma programada y no confíes en la fecha que muestra la interfaz sin verificarla.

---

## Estructura

| Archivo | Rol |
|---|---|
| `index.html` | Interfaz y plantilla del PDF (A4, una página) |
| `app.js` | Motor: detección de red, consultas on-chain, screening, scoring, render |
| `styles.css` | Diseño oscuro y adaptación a móvil |
| `sanctions-data.js` | Snapshot OFAC (generado, no editar a mano) |
| `tools/build-sanctions.js` | Generador del snapshot |
| `sw.js` | Service Worker: HTML siempre desde la red, APIs on-chain nunca en caché |

Sin dependencias de build. Las librerías externas (Chart.js, jsQR, html2pdf) se cargan bajo demanda y **todas tienen respaldo**: sin Chart.js el gráfico se dibuja en canvas 2D, y sin html2pdf el informe cae a impresión del sistema.

---

## Ejecutarlo en local

```powershell
# Con Node.js
npx serve "c:\Users\darku\OneDrive - imssmx\SCAN BLOCKCHAIN"

# O con Python
python -m http.server 8080 --directory "c:\Users\darku\OneDrive - imssmx\SCAN BLOCKCHAIN"
```

Luego abre `http://localhost:8080`.

> Servirlo por HTTP (no con doble clic) es necesario para que el Service Worker y las llamadas a las APIs funcionen correctamente.

## Publicación

- GitHub Pages: <https://gildardomaro.github.io/cryptoscan/>
- Vercel: <https://cryptoscan-brown.vercel.app/>

Ambos publican desde `main`. Tras un despliegue, una recarga forzada (`Ctrl + Shift + R`) asegura que el Service Worker tome la versión nueva.
