/**
 * Genera sanctions-data.js a partir de la lista oficial OFAC SDN.
 *
 * Uso:  node tools/build-sanctions.js
 *
 * Descarga el CSV consolidado de OFAC, extrae las direcciones de criptomonedas
 * sancionadas y escribe un snapshot local que la app carga sin depender de CORS
 * ni de terceros. El snapshot lleva fecha y conteo para que la interfaz pueda
 * mostrar su antigüedad de forma honesta. Vuelve a ejecutarlo para actualizar.
 */
import fs from 'node:fs/promises';
import path from 'node:path';

const SDN_CSV_URL = 'https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.CSV';
const OUTPUT = path.resolve(process.cwd(), 'sanctions-data.js');

// Familias de direcciones que la app sabe comparar
const EVM_CURRENCIES = new Set(['ETH', 'USDT', 'USDC', 'BNB', 'ETC', 'BSC', 'MATIC', 'POL']);

const normalizeEvm = (a) => a.toLowerCase();

async function main() {
  console.log('Descargando lista OFAC SDN…');
  const res = await fetch(SDN_CSV_URL, { headers: { 'User-Agent': 'cryptoguard-sanctions-builder/1.0' } });
  if (!res.ok) throw new Error(`OFAC respondió HTTP ${res.status}`);
  const raw = Buffer.from(await res.arrayBuffer()).toString('latin1');
  console.log(`  ${raw.length.toLocaleString('es-ES')} caracteres`);

  const re = /Digital Currency Address\s*-\s*([A-Z0-9]+)\s+([A-Za-z0-9]{20,100})/g;
  const buckets = { evm: new Set(), tron: new Set(), bitcoin: new Set(), solana: new Set(), other: {} };
  const perCurrency = {};
  let total = 0;

  for (const match of raw.matchAll(re)) {
    const currency = match[1];
    const address = match[2].trim();
    if (!address) continue;
    total++;
    perCurrency[currency] = (perCurrency[currency] || 0) + 1;

    if (EVM_CURRENCIES.has(currency)) {
      if (/^0x[0-9a-fA-F]{40}$/.test(address)) buckets.evm.add(normalizeEvm(address));
      else (buckets.other[currency] ||= new Set()).add(address);
    } else if (currency === 'TRX') {
      buckets.tron.add(address);
    } else if (currency === 'XBT') {
      buckets.bitcoin.add(address);
    } else if (currency === 'SOL') {
      buckets.solana.add(address);
    } else {
      (buckets.other[currency] ||= new Set()).add(address);
    }
  }

  if (total === 0) throw new Error('No se extrajo ninguna dirección; formato de OFAC inesperado.');

  const otherObj = {};
  for (const [k, v] of Object.entries(buckets.other)) otherObj[k] = [...v].sort();

  const payload = {
    generatedAt: new Date().toISOString().slice(0, 10),
    source: 'OFAC SDN (sanctionslistservice.ofac.treas.gov)',
    sourceUrl: SDN_CSV_URL,
    totalExtracted: total,
    perCurrency,
    addresses: {
      evm: [...buckets.evm].sort(),
      tron: [...buckets.tron].sort(),
      bitcoin: [...buckets.bitcoin].sort(),
      solana: [...buckets.solana].sort(),
      other: otherObj
    }
  };

  const counts = {
    evm: payload.addresses.evm.length,
    tron: payload.addresses.tron.length,
    bitcoin: payload.addresses.bitcoin.length,
    solana: payload.addresses.solana.length
  };

  const body = `/**
 * Base de sanciones OFAC (snapshot local).
 * GENERADO AUTOMÁTICAMENTE por tools/build-sanctions.js — no editar a mano.
 * Fuente: ${payload.source}
 * Fecha del snapshot: ${payload.generatedAt}
 * Direcciones: EVM ${counts.evm} · TRON ${counts.tron} · Bitcoin ${counts.bitcoin} · Solana ${counts.solana}
 */
window.SANCTIONS_DB = ${JSON.stringify(payload, null, 2)};
`;

  await fs.writeFile(OUTPUT, body, 'utf8');
  console.log(`Escrito ${OUTPUT}`);
  console.log(`  EVM: ${counts.evm} · TRON: ${counts.tron} · Bitcoin: ${counts.bitcoin} · Solana: ${counts.solana} · Otras divisas: ${Object.keys(otherObj).length}`);
  console.log(`  Total extraído: ${total}`);
}

main().catch((err) => {
  console.error('ERROR:', err.message);
  process.exit(1);
});
