# How many weather lookups can an agent afford?

Give the client 5 test TAKT. Each city costs 2. Watch the first two requests succeed and the third stop **before the client sends a payment proof**.

## Run locally

Download [budget-demo.mjs](./budget-demo.mjs) and open a terminal in the same folder. Use a Node.js build with native `keccak-256` support (tested with Node.js 24.24.0). If your build lacks that hash, run the file from this repository after `npm install` at the root so it can use `@noble/hashes`.

```sh
node budget-demo.mjs 5
```

| City | Price quoted with HTTP 402 | Result | Test TAKT left |
| --- | ---: | --- | ---: |
| Istanbul | 2 | HTTP 200, 18 °C | 3 |
| London | 2 | HTTP 200, 12 °C | 1 |
| Berlin | 2 | Client stops before sending a proof | 1 |

Try `node budget-demo.mjs 6` to unlock all three responses. Try `node budget-demo.mjs 0` to see quotes only. The client starts with a fresh budget each run. The script checks the results and exits.

## What runs

A local Node.js client and server exchange real HTTP requests on the loopback interface. The server quotes a price in pulse. The client checks the quote against its remaining budget, then retries with the next hash-chain preimage. The server checks the step and hashes the proof with Keccak-256 before releasing a sample temperature.

The example simulates the payment channel and balance. It uses fixed sample data, a scripted client and a per-run limit. It requires no wallet, model, RPC access or funds. It omits on-chain settlement, recovery and production retry handling.

Explore the implementation in [hashchain](../../packages/hashchain/src/index.ts), [takt402](../../packages/takt402/src/index.ts) and [takt-mcp](../../packages/takt-mcp/src/index.ts).

## Türkçe

Dosyayı indirip bulunduğu klasörde `node budget-demo.mjs 5` komutunu çalıştır. Üç şehrin hava durumu için sorgu başına 2 test TAKT istenir. İlk iki sorgudan sonra 1 TAKT kaldığı için istemci üçüncü kanıtı göndermez. Bütçeyi 6 yaparsan üçü de geçer.

Örnek, yerel HTTP istekleri ve gerçek Keccak-256 doğrulaması kullanır. Hava verileri örnektir. Bakiye ve kanal simüle edilir. Her çalıştırmada bütçe sıfırlanır. Gerçek para harcanmaz.
