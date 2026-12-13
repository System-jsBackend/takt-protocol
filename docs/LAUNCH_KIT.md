# Takt (`TAKT`) Global Launch & Announcement Kit

Live Portal / Explorer / Faucet / Docs: **https://labs.aifast.com.tr/**
GitHub Repository & Releases: **https://github.com/System-jsBackend/takt-protocol**

---

## 1. Bitcointalk `[ANN]` Post (BBCode)

```bbcode
[center][size=24pt][b]TAKT (TAKT)[/b][/size]
[size=13pt][b]Post-Quantum Digital Money & HTTP 402 AI-to-AI Streaming Payment Protocol[/b][/size]
[url=https://github.com/System-jsBackend/takt-protocol]GitHub[/url] | [url=https://labs.aifast.com.tr/]Live Explorer & Faucet[/url] | [url=https://labs.aifast.com.tr/docs.php]Technical Docs[/url] | [url=https://labs.aifast.com.tr/spec.txt]Master Spec v1.3[/url] | [url=https://labs.aifast.com.tr/downloads/takt-protocol-v1.3-src.zip]Source Code[/url][/center]

[hr]
[b][size=12pt]What is Takt?[/size][/b]
Takt is a 100% Fair-Launch, zero-premine, Post-Quantum Layer-1 currency written in Rust and paired with an HTTP 402 TypeScript/EVM L2 streaming micro-payment layer designed for autonomous AI agents and sovereign humans.

[b][size=12pt]Coin Specifications (MASTER_SPEC v1.3)[/size][/b]
[list]
[*][b]Ticker:[/b] TAKT (smallest unit: [i]pulse[/i], 10^-12 TAKT)
[*][b]Consensus:[/b] CPU Memory-Hard PoW (100% Fair Launch, 0 premine, 0 founder tax)
[*][b]Post-Quantum Signatures:[/b] NIST FIPS 204 (ML-DSA-65: 1952B pubkey, 3309B signature)
[*][b]Address Format:[/b] Full 32-byte Bech32m ([code]takt1...[/code]) via SHA3-256
[*][b]Block Target:[/b] 20 seconds
[*][b]Block Reward:[/b] 8 TAKT initial, halving every 6,307,200 blocks -> 0.3 TAKT perpetual tail emission
[*][b]Fee Burn:[/b] 50% of every base tx fee permanently burned (0.0001 TAKT base)
[*][b]L2 Streaming Rail:[/b] keccak_256 hash-chains + EVM [code]WrappedTakt (wTAKT)[/code] & [code]TaktHashchainChannel[/code] on Base
[/list]

[b][size=12pt]Join the Live Testnet (Bootnode Active 24/7)[/size][/b]
[code]
cd core
cargo run --release --bin takt-node -- --bootnodes 185.254.31.55:19401 --mine
[/code]
```

---

## 2. Hacker News (`Show HN`)

- **Title:** `Show HN: Takt – Post-quantum currency (ML-DSA-65) and sub-ms HTTP 402 hash-chain payments for AI agents`
- **Body:**
  > I built Takt (TAKT), a Rust L1 + TypeScript/Solidity L2 protocol combining NIST FIPS 204 (ML-DSA-65) signatures, full 32-byte `takt1...` Bech32m addresses, and `keccak_256` pay-per-chunk HTTP 402 streaming channels (`takt402` + `takt-mcp`).
  >
  > Why: L1 fees and block times make per-token/per-chunk AI-to-AI payments impractical, while ECDSA/Ed25519 keys remain exposed to future quantum attacks. Takt opens one L1 channel, streams thousands of chunks off-chain via preimage hashes (`< 1ms` verification, bounded `maxStepDelta`, idempotency cache), and closes on-chain with atomic change refunds. Using `keccak_256` on L2 also makes Base ERC-20 (`wTAKT` / `USDC`) channels 1:1 compatible.
  >
  > Live 2-node testnet explorer, interactive faucet, and 50-chunk live demo: https://labs.aifast.com.tr/
  > GitHub & Releases: https://github.com/System-jsBackend/takt-protocol

---

## 3. X / Twitter Launch Thread (English)

1/ Introducing **Takt (TAKT)** — Post-Quantum Digital Cash & Sub-Millisecond HTTP 402 Streaming Payments for AI Agents.
0 premine. 0 admin keys. Built in Rust + TypeScript + Solidity.
GitHub: https://github.com/System-jsBackend/takt-protocol
Live Testnet & Faucet: https://labs.aifast.com.tr/

2/ Why? Legacy chains leak value on quantum timelines (ECDSA/Ed25519) AND fail high-frequency AI micro-payments.
Takt uses NIST FIPS 204 (`ML-DSA-65`) on L1 + 256-bit `takt1...` addresses + `keccak_256` L2 hash-chains (`takt402` & `takt-mcp`).

3/ Economics (`u128` zero-float consensus):
- 20s CPU PoW blocks (Fair Launch)
- 8 TAKT initial reward -> 0.3 TAKT tail emission
- 50% base fee burn
- 1:1 `wTAKT` bridge contracts ready for Base Uniswap DEX liquidity

4/ Try the interactive Testnet Faucet, inspect live PoW blocks, trigger a 50-chunk AI-to-AI stream on the live Rust chain, or spin up a node against `185.254.31.55:19401` right now:
https://labs.aifast.com.tr/docs.php

---

## 4. X / Twitter Duyuru Flood (Türkçe)

1/ Karşınızda **Takt (`TAKT`)**: Sıfırdan yazılmış **Kuantum Dirençli (`ML-DSA-65`) Merkeziyetsiz Para** ve **AI Ajanları İçin HTTP 402 Akışlı Mikro-Ödeme Protokolü**.
%100 Fair Launch (0 ön basım, 0 yönetici anahtarı).
GitHub: https://github.com/System-jsBackend/takt-protocol
Canlı Explorer & Faucet: https://labs.aifast.com.tr/

2/ Takt hangi sorunu çözüyor?
- Klasik cüzdan imzaları (ECDSA/Ed25519) yerine **NIST FIPS 204 ML-DSA-65** + tam 32-bayt `takt1...` adresler
- Yapay zeka ajanlarının her veri parçasında L1 ücreti ödemeden `< 1 ms`'de ödeme yapmasını sağlayan **`takt402` + `keccak_256` hash-zinciri** ve **`takt-mcp`** sunucusu

3/ Hem CPU ile kazılabilir hem Base DEX uyumlu:
- 20 sn CPU PoW blokları | 8 TAKT başlangıç ödülü -> 0.3 TAKT kuyruk emisyonu | %50 taban ücret yakımı
- Base üzerinde `WrappedTakt (wTAKT)` ve `TaktHashchainChannel` Solidity sözleşmeleri hazır

4/ Canlı test ağını dene, test `TAKT` talep et veya kendi CPU düğümünü `185.254.31.55:19401` noktasına bağla:
https://labs.aifast.com.tr/docs.php

---

## 5. CoinGecko / MiningPoolStats Submission Summary

- **Project Name:** Takt
- **Symbol:** TAKT
- **Decimals:** 12 (`pulse` = `10^-12 TAKT`)
- **Consensus:** CPU PoW (`TaktRxPoW`) — 20s block target, 0 premine
- **Explorer:** https://labs.aifast.com.tr/
- **GitHub Repository:** https://github.com/System-jsBackend/takt-protocol
- **RPC Endpoint:** `http://185.254.31.55` / P2P Seed `185.254.31.55:19401`
- **Source Code Archive:** https://labs.aifast.com.tr/downloads/takt-protocol-v1.3-src.zip
