<div align="center">

<img src="./brand/takt-logo-256.png" width="110" alt="TAKT logo" />

# TAKT (`TAKT`)

**Kuantum Dirençli Merkeziyetsiz Para & Otonom Yapay Zeka Ajanları İçin Milisaniye Altı HTTP 402 Ödeme Protokolü**

[![Lisans: MIT](https://img.shields.io/badge/Lisans-MIT-10b981.svg)](./LICENSE)
[![Şartname](https://img.shields.io/badge/Master%20Spec-v1.3-38bdf8.svg)](./docs/MASTER_SPEC_v1.3.txt)
[![İmzalar](https://img.shields.io/badge/Kuantum%20Kripto-NIST%20FIPS%20204%20ML--DSA--65-818cf8.svg)](#kriptografik-garantiler)
[![Konsensüs](https://img.shields.io/badge/Konsens%C3%BCs-Fair%20Launch%20CPU%20PoW-f59e0b.svg)](#para-politikası)

[English](./README.md) · [Türkçe](./README.tr.md) · [Telegram Topluluğu](https://t.me/taktglobal) · [Lansman & Canlı Al-Sat](https://labs.aifast.com.tr/) · [Blok Gezgini](https://labs.aifast.com.tr/explorer.php) · [Kuantum Web Cüzdanı](https://labs.aifast.com.tr/wallet.php) · [Master Şartname v1.3](./docs/MASTER_SPEC_v1.3.txt)

</div>

---

## Canlı Ağ & Doğrulanmış Kontratlar

- **Lansman & Canlı Takas Portalı:** https://labs.aifast.com.tr/
- **1:1 Rezerv Kanıtı & Çift Yönlü Köprü (`takt164sy...rxjxrs`):** https://labs.aifast.com.tr/bridge.php
- **Canlı HTTP 402 & `<1 ms` Benchmark Vitrini:** https://labs.aifast.com.tr/402.php · `https://labs.aifast.com.tr/takt402-api.php?endpoint=telemetry`
- **Hazır Tek-Tık CPU Madenci Paketleri (`v1.3.4`):** [Windows 64-bit (`.zip`)](https://labs.aifast.com.tr/downloads/takt-miner-v1.3.4-win64.zip) · [Linux x64 (`.tar.gz`)](https://labs.aifast.com.tr/downloads/takt-miner-v1.3.4-linux-x64.tar.gz) · [SHA256SUMS.txt](https://labs.aifast.com.tr/downloads/SHA256SUMS.txt)
- **Resmi Paylaşımlı CPU Madencilik Havuzu (PPLNS, %1 Komisyon):** https://labs.aifast.com.tr/mining-pool.php · [Havuz API](https://labs.aifast.com.tr/mining-pool-api.php?action=stats) · [Havuz Madencisi (.mjs)](https://labs.aifast.com.tr/downloads/takt-pool-miner.mjs)
- **Kuantum L1 Mainnet (`chain_id = 71400`) Genel HTTPS RPC:** `https://labs.aifast.com.tr/rpc.php`
- **P2P Seed Düğümü:** `185.254.31.55:19401`
- **Base Mainnet `wTAKT` (12 Ondalık ERC-20):** `0x3A139a78a979355913e6929A0891Ad62ADEe4E53` ([Basescan Doğrulandı](https://basescan.org/address/0x3A139a78a979355913e6929A0891Ad62ADEe4E53#code))
- **Base Mainnet `TaktHashchainChannel`:** `0xC3F19993aCF422257044f0211306D3D74EB31639` ([Basescan Doğrulandı](https://basescan.org/address/0xC3F19993aCF422257044f0211306D3D74EB31639#code))
- **Uniswap v3 Canlı Havuz (`wTAKT / ETH`, %1):** `0x1b72d96A7fBb22aE0B4BAfC921A47CEA68B075a4`

---

## Takt Nedir?

**Takt (`TAKT`)**, %100 açık kaynaklı, emanetsiz (*non-custodial*), **sıfır ön basımlı** bir **Kuantum Sonrası (Post-Quantum) Layer-1 dijital para** ve yapay zeka ajanlarının birbirine veri parçası başına ödeme yapmasını sağlayan **HTTP `402` akışlı mikro-ödeme protokolüdür (`takt402` + `takt-mcp`)**.

Takt iki temel problemi tek mimaride çözer:

1. **Kuantum Bilgisayar Tehdidi:** Klasik blokzincirlerin kullandığı ECDSA ve Ed25519 imzaları gelecekteki kuantum bilgisayarlara karşı savunmasızdır. Takt, Blok 0'dan itibaren **NIST FIPS 204 (`ML-DSA-65`)** imzaları ve kırpılmamış tam **32-bayt `SHA3-256` Bech32m adresler (`takt1...`)** kullanır.
2. **Yapay Zeka Ekonomisinde L1 Tıkanıklığı:** Yapay zeka ajanları token, API çağrısı veya veri parçası başına anlık mikro ödemeler yapar. Takt, L1'de **tek** kanal açar, `keccak_256` hash-zinciriyle zincir dışında **binlerce parçayı `< 1 ms` sürede** öder ve kapanışta **tek** L1 işlemiyle atomik para üstü iadesi yapar.

---

## 3 Katmanlı Mimari

- **Katman 1 — Rust Post-Quantum Çekirdek (`core/takt-core`, `core/takt-node`):**
  `ML-DSA-65` imzaları, `u128` tamsayı durum makinesi, saf CPU PoW madenciliği, TCP P2P senkronizasyon, Sled veritabanı ve JSON-RPC 2.0.
- **Katman 2 — Kuantum Güvenli `keccak_256` Akış & Base EVM (`packages/hashchain`, `contracts/`):**
  Hem Takt L1 hem Base ağı üzerinde birebir aynı `keccak_256` özetini kullanan ödeme kanalları (`TaktHashchainChannel.sol`) ve Uniswap/Base DEX likiditesi için 12 ondalıklı **`WrappedTakt (wTAKT)`** köprü sözleşmesi.
- **Katman 3 — AI Geçidi (`packages/takt402`, `packages/takt-mcp`, `packages/settlement-adapter`):**
  HTTP `402` middleware (CPU DoS adım sınırı, idempotency önbelleği, 300 sn kapanış penceresi) ve Claude / Cursor / Antigravity ajanları için 5 araçlık resmi MCP sunucusu.

---

## Kriptografik Garantiler

- **Sıfır Yönetici Anahtarı:** Keyfi mint, kara liste, durdurma veya gizli vergi yoktur.
- **TS ↔ Rust Bayt-Bayt Uyum:** Kanonik ikili imza formatı (`"TAKT1" || chain_id || tx_type || nonce || payload`) her iki dilde çapraz test vektörleriyle (`v1_3_vectors.json`) doğrulanır.
- **Tam 256-Bit Adresler:** 20 baytlık kısaltma yerine tam 32 bayt `SHA3-256` özeti kullanılır.

---

## Para Politikası

| Parametre | Kesin Tamsayı Değer (`u128`) |
|---|---|
| **Birim / Bölünebilirlik** | `1 TAKT = 10^12 pulse` (12 ondalık) |
| **Dağıtım** | %100 Fair Launch CPU PoW (**0 ön basım**) |
| **Blok Hedef Süresi** | `20 saniye` |
| **Başlangıç Blok Ödülü** | `8 TAKT` (`8_000_000_000_000 pulse`) |
| **Yarılanma Aralığı** | `6_307_200` blok (~4 konsensüs yılı) |
| **Kuyruk Emisyonu** | `0.3 TAKT / blok` (sürekli güvenlik bütçesi) |
| **Ücret Yakımı** | Taban ücretin (`0.0001 TAKT`) tam **%50'si kalıcı olarak yakılır** |

---

## Hızlı Başlangıç

```bash
# 1) TypeScript paketleri & Base EVM sözleşme testleri
npm install
npm run build
npm test
npm run demo

# 2) Rust Post-Quantum L1 çekirdek testleri ve düğüm derleme
cd core
cargo test --release
cargo build --release --bin takt-node

# 3) Kendi CPU madenci düğümünü başlat
./target/release/takt-node --data-dir ./takt-testnet --mine --threads 2
```

---

## Lisans

[MIT Lisansı](./LICENSE) — %100 açık kaynak.
