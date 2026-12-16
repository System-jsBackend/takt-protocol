use std::net::SocketAddr;
use takt_core::TESTNET_CHAIN_ID;
use takt_node::p2p::{run_bootnode_connector, run_p2p_listener};
use takt_node::rpc::build_router;
use takt_node::{run_miner_loop, NodeConfig, NodeShared};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut rpc_listen = "127.0.0.1:19400".to_string();
    let mut p2p_listen = "0.0.0.0:19401".to_string();
    let mut data_dir = "./takt-data".to_string();
    let mut bootnodes: Vec<String> = Vec::new();
    let mut mine = false;
    let mut miner_threads: usize = std::env::var("TAKT_MINER_THREADS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(1)
        .clamp(1, 64);
    let mut miner_seed_hex: Option<String> = std::env::var("TAKT_MINER_SEED_HEX")
        .or_else(|_| std::env::var("TAKT_MAINNET_SEED"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    // Guvenlik: seed'i argv'de tasimak yerine dosyadan okumak tercih edilir
    // (surec argumanlari `ps`/Task Manager ile gorulebilir).
    if miner_seed_hex.is_none() {
        if let Ok(path) = std::env::var("TAKT_MINER_SEED_FILE") {
            if let Ok(contents) = std::fs::read_to_string(path.trim()) {
                let trimmed = contents.trim().to_string();
                if !trimmed.is_empty() {
                    miner_seed_hex = Some(trimmed);
                }
            }
        }
    }
    let mut miner_address: Option<String> = None;
    let mut chain_id = TESTNET_CHAIN_ID;
    let mut block_pace_secs = 20u64;
    let mut experimental_core2_rpc = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--rpc-listen" if i + 1 < args.len() => {
                rpc_listen = args[i + 1].clone();
                i += 2;
            }
            "--p2p-listen" if i + 1 < args.len() => {
                p2p_listen = args[i + 1].clone();
                i += 2;
            }
            "--data-dir" if i + 1 < args.len() => {
                data_dir = args[i + 1].clone();
                i += 2;
            }
            "--bootnodes" if i + 1 < args.len() => {
                bootnodes = args[i + 1]
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                i += 2;
            }
            "--mine" => {
                mine = true;
                i += 1;
            }
            "--miner-seed-hex" if i + 1 < args.len() => {
                miner_seed_hex = Some(args[i + 1].clone());
                i += 2;
            }
            "--miner-seed-file" if i + 1 < args.len() => {
                if let Ok(contents) = std::fs::read_to_string(&args[i + 1]) {
                    let trimmed = contents.trim().to_string();
                    if !trimmed.is_empty() {
                        miner_seed_hex = Some(trimmed);
                    }
                }
                i += 2;
            }
            "--miner-address" if i + 1 < args.len() => {
                miner_address = Some(args[i + 1].clone());
                i += 2;
            }
            "--chain-id" if i + 1 < args.len() => {
                chain_id = args[i + 1].parse().unwrap_or(TESTNET_CHAIN_ID);
                i += 2;
            }
            "--block-pace" if i + 1 < args.len() => {
                block_pace_secs = args[i + 1].parse().unwrap_or(20);
                i += 2;
            }
            "--threads" if i + 1 < args.len() => {
                miner_threads = args[i + 1].parse::<usize>().unwrap_or(1).clamp(1, 64);
                i += 2;
            }
            "--experimental-core2-rpc" => {
                experimental_core2_rpc = true;
                i += 1;
            }
            other => {
                eprintln!("Unknown argument ignored: {other}");
                i += 1;
            }
        }
    }

    // Genesis YALNIZCA tek basina (bootnode yokken) olusturulur.
    // Aksi halde --mine + --bootnodes ile baslayan dugum kendi genesis'ini uretip agdan ayrilir.
    let init_genesis = bootnodes.is_empty();
    if experimental_core2_rpc && chain_id == takt_core::MAINNET_CHAIN_ID {
        eprintln!(
            "WARNING: --experimental-core2-rpc is permanently disabled on Mainnet (chain_id=71400); ignoring flag."
        );
        experimental_core2_rpc = false;
    }
    let shared = NodeShared::from_config(NodeConfig {
        data_dir: data_dir.clone(),
        chain_id,
        miner_seed_hex,
        miner_address_override: miner_address,
        init_genesis,
        is_mining: mine,
        experimental_core2_rpc,
    })
    .expect("failed to initialize NodeShared");

    println!(
        "takt-node v{} starting | chain_id={} | rpc={} | p2p={} | mining={} | threads={} | address={}",
        env!("CARGO_PKG_VERSION"),
        chain_id,
        rpc_listen,
        p2p_listen,
        mine,
        miner_threads,
        shared.miner_address
    );

    let p2p_addr: SocketAddr = p2p_listen.parse().expect("invalid --p2p-listen");
    let p2p_listener = TcpListener::bind(p2p_addr)
        .await
        .expect("failed to bind P2P listener");
    tokio::spawn(run_p2p_listener(p2p_listener, shared.clone()));

    tokio::spawn(async {
        let current = env!("CARGO_PKG_VERSION");
        loop {
            if let Ok(out) =
                tokio::process::Command::new(if cfg!(windows) { "curl.exe" } else { "curl" })
                    .args([
                        "-fsSL",
                        "--max-time",
                        "4",
                        "https://labs.aifast.com.tr/version.json",
                    ])
                    .output()
                    .await
            {
                if out.status.success() {
                    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                        if let Some(latest) = v.get("nodeVersion").and_then(|x| x.as_str()) {
                            if latest != current {
                                let url = v
                                    .get("releaseUrl")
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("https://labs.aifast.com.tr/releases.php");
                                println!("[UPDATE] New takt-node version v{} available (running v{}): {}", latest, current, url);
                            }
                        }
                        if let Some(notice) = v.get("notice").and_then(|x| x.as_str()) {
                            if !notice.trim().is_empty() {
                                println!("[NETWORK NOTICE] {}", notice);
                            }
                        }
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(1800)).await;
        }
    });

    if !bootnodes.is_empty() {
        println!("Connecting to bootnodes: {:?}", bootnodes);
        tokio::spawn(run_bootnode_connector(bootnodes, shared.clone()));
    }

    if mine {
        tokio::spawn(run_miner_loop(
            shared.clone(),
            block_pace_secs,
            miner_threads,
        ));
    }

    let rpc_addr: SocketAddr = rpc_listen.parse().expect("invalid --rpc-listen");
    let rpc_listener = TcpListener::bind(rpc_addr)
        .await
        .expect("failed to bind RPC listener");
    let router = build_router(shared);
    axum::serve(rpc_listener, router)
        .await
        .expect("RPC server exited");
}
