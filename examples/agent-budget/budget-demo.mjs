// Run with: node budget-demo.mjs 5
// Local teaching example. The client and server share a simulated channel.
// The HTTP requests and Keccak checks are real. Weather and balances are fixtures.
// Node with native keccak-256 (tested on 24.24.0), or the repo's @noble/hashes.
import assert from 'node:assert/strict';
import { createHash, getHashes, randomBytes, timingSafeEqual } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';

const budgetArg = process.argv[2] ?? '5';
if (!/^([0-9]|[1-9][0-9])$/.test(budgetArg)) {
  console.error('Usage: node budget-demo.mjs [whole test TAKT from 0 to 99]');
  process.exit(1);
}

const keccak = getHashes().includes('keccak-256')
  ? bytes => createHash('keccak-256').update(bytes).digest()
  : (await import('@noble/hashes/sha3.js')).keccak_256;

const pulse = 10n ** 12n;
const price = 2n * pulse;
const budget = BigInt(budgetArg) * pulse;
const weather = new Map([['Istanbul', 18], ['London', 12], ['Berlin', 9]]);
const channel = randomBytes(32).toString('hex');

// Only the client knows future proofs. The provider starts with the root.
const proofs = [randomBytes(32)];
for (let i = 0; i < weather.size; i++) {
  proofs.unshift(Buffer.from(keccak(proofs[0])));
}
let expectedHash = proofs[0];
let accepted = 0;
const provider = createServer((request, response) => {
  const city = request.url.slice(1);
  if (request.method !== 'GET' || !weather.has(city)) {
    response.writeHead(404).end();
    return;
  }
  const headers = request.headers;
  const proof = headers['x-takt-preimage'];
  if (!proof) {
    response.writeHead(402, {
      'X-TAKT-Protocol': 'v1',
      'X-TAKT-Unit-Price': String(price),
      'X-TAKT-Recipient': 'local-weather-demo'
    }).end();
    return;
  }
  if (headers['x-takt-channel-id'] !== channel ||
      headers['x-takt-step'] !== String(accepted + 1) ||
      accepted >= weather.size || !/^[0-9a-f]{64}$/.test(proof)) {
    response.writeHead(403).end();
    return;
  }
  const preimage = Buffer.from(proof, 'hex');
  if (!timingSafeEqual(keccak(preimage), expectedHash)) {
    response.writeHead(403).end();
    return;
  }
  expectedHash = preimage;
  accepted++;
  response.writeHead(200, { 'Content-Type': 'application/json' });
  response.end(JSON.stringify({ city, celsius: weather.get(city) }));
});

provider.listen(0, '127.0.0.1');
await once(provider, 'listening');
const origin = 'http://127.0.0.1:' + provider.address().port;
let spent = 0n;
let step = 1;
console.log('TAKT / Local demo • Sample weather • Budget ' + budgetArg + ' test TAKT');
try {
  for (const city of weather.keys()) {
    const url = origin + '/' + city;
    const quote = await fetch(url);
    await quote.text();
    assert.equal(quote.status, 402);
    assert.equal(quote.headers.get('X-TAKT-Recipient'), 'local-weather-demo');
    const cost = BigInt(quote.headers.get('X-TAKT-Unit-Price'));
    assert.equal(cost, price);
    console.log(city + ' | HTTP 402 | Price ' + cost / pulse + ' TAKT');
    if (spent + cost > budget) {
      console.log('  STOP | Over budget. No proof sent.');
      continue;
    }

    const result = await fetch(url, {
      headers: {
        'X-TAKT-Channel-Id': channel,
        'X-TAKT-Step': String(step),
        'X-TAKT-Preimage': proofs[step].toString('hex')
      }
    });
    assert.equal(result.status, 200);
    const data = await result.json();
    assert.equal(data.city, city);
    assert.equal(data.celsius, weather.get(city));
    spent += cost;
    step++;
    console.log('  HTTP 200 | ' + data.celsius + ' °C | Remaining ' + (budget - spent) / pulse + ' TAKT');
  }
  assert.equal(accepted, Math.min(weather.size, Number(budget / price)));
  assert.equal(spent, BigInt(accepted) * price);
  assert.ok(spent <= budget);
  console.log('Verified ' + accepted + ' proofs | Spent ' + spent / pulse + ' test TAKT');
} finally {
  provider.close();
}
