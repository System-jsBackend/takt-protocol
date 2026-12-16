use crate::NodeShared;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use takt_core::{Block, SignedTransaction};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tokio::time::{sleep, Duration};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum P2pMessage {
    Hello {
        chain_id: u64,
        height: u64,
        tip_hash: String,
    },
    GetBlocks {
        from_height: u64,
    },
    Blocks {
        blocks: Vec<Block>,
    },
    NewBlock {
        block: Block,
    },
    NewTx {
        tx: SignedTransaction,
    },
}

#[derive(Debug, Clone)]
pub enum OutboundGossip {
    Block(Block),
    Tx(SignedTransaction),
}

/// P2P sertlestirme: tek bir cercevenin ust siniri (JSON blok/islem).
pub const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;
/// P2P sertlestirme: ayni anda kabul edilen en fazla baglanti (inbound + outbound).
pub const MAX_P2P_CONNECTIONS: usize = 64;

async fn write_frame(stream: &mut TcpStream, msg: &P2pMessage) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(msg)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let len = (bytes.len() as u32).to_be_bytes();
    stream.write_all(&len).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_frame(stream: &mut TcpStream) -> std::io::Result<P2pMessage> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid frame size",
        ));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    serde_json::from_slice(&buf)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

async fn handle_peer_stream(
    mut stream: TcpStream,
    peer_label: String,
    shared: Arc<NodeShared>,
    mut rx: broadcast::Receiver<OutboundGossip>,
) {
    {
        let st = shared.chain.lock().await;
        let hello = P2pMessage::Hello {
            chain_id: st.state.chain_id,
            height: st.state.height,
            tip_hash: st.state.tip_hash.clone(),
        };
        if write_frame(&mut stream, &hello).await.is_err() {
            return;
        }
    }

    shared.mark_peer_connected(&peer_label, true).await;
    let (mut reader, writer) = stream.into_split();

    let shared_for_read = shared.clone();
    let writer_shared = Arc::new(tokio::sync::Mutex::new(writer));
    let writer_for_read = writer_shared.clone();

    let read_task = tokio::spawn(async move {
        let mut fork_probe: u64 = 0;
        loop {
            let mut len_buf = [0u8; 4];
            if reader.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let len = u32::from_be_bytes(len_buf) as usize;
            if len == 0 || len > MAX_FRAME_BYTES {
                break;
            }
            let mut buf = vec![0u8; len];
            if reader.read_exact(&mut buf).await.is_err() {
                break;
            }
            let Ok(msg) = serde_json::from_slice::<P2pMessage>(&buf) else {
                continue;
            };
            match msg {
                P2pMessage::Hello {
                    chain_id, height, ..
                } => {
                    shared_for_read
                        .best_known_height
                        .fetch_max(height, Ordering::Relaxed);
                    let my_height = {
                        let st = shared_for_read.chain.lock().await;
                        if chain_id != st.state.chain_id {
                            break;
                        }
                        if st.has_any_blocks() {
                            Some(st.state.height + 1)
                        } else {
                            Some(0)
                        }
                    };
                    if let Some(next_h) = my_height {
                        if height >= next_h || next_h == 0 {
                            let req = P2pMessage::GetBlocks {
                                from_height: next_h,
                            };
                            let bytes = serde_json::to_vec(&req).unwrap_or_default();
                            let mut w = writer_for_read.lock().await;
                            let _ = w.write_all(&(bytes.len() as u32).to_be_bytes()).await;
                            let _ = w.write_all(&bytes).await;
                            let _ = w.flush().await;
                        }
                    }
                }
                P2pMessage::GetBlocks { from_height } => {
                    let blocks = {
                        let st = shared_for_read.chain.lock().await;
                        st.get_blocks_from(from_height, 64)
                    };
                    let resp = P2pMessage::Blocks { blocks };
                    let bytes = serde_json::to_vec(&resp).unwrap_or_default();
                    let mut w = writer_for_read.lock().await;
                    if w.write_all(&(bytes.len() as u32).to_be_bytes())
                        .await
                        .is_err()
                    {
                        break;
                    }
                    if w.write_all(&bytes).await.is_err() {
                        break;
                    }
                    let _ = w.flush().await;
                }
                P2pMessage::Blocks { blocks } => {
                    if !blocks.is_empty() {
                        if let Some(last) = blocks.last() {
                            shared_for_read
                                .best_known_height
                                .fetch_max(last.header.height, Ordering::Relaxed);
                        }
                        let batch_meta: Vec<(u64, String)> = blocks
                            .iter()
                            .map(|b| (b.header.height, b.hash.clone()))
                            .collect();
                        let applied = shared_for_read.accept_blocks(blocks).await;
                        if applied > 0 {
                            fork_probe = 0;
                            // Kismi uygulamada bile dogru yerden devam et.
                            let next_h = {
                                let st = shared_for_read.chain.lock().await;
                                if st.has_any_blocks() {
                                    st.state.height.saturating_add(1)
                                } else {
                                    0
                                }
                            };
                            let req = P2pMessage::GetBlocks {
                                from_height: next_h,
                            };
                            let bytes = serde_json::to_vec(&req).unwrap_or_default();
                            let mut w = writer_for_read.lock().await;
                            let _ = w.write_all(&(bytes.len() as u32).to_be_bytes()).await;
                            let _ = w.write_all(&bytes).await;
                            let _ = w.flush().await;
                        } else {
                            // a) Demet tamamen bildigimiz bloklardan olusuyorsa ileri sayfa ac.
                            // b) Aksi halde catallanma olabilir: geriye dogru daha derin iste.
                            let (local_h, all_known) = {
                                let st = shared_for_read.chain.lock().await;
                                let h = if st.has_any_blocks() {
                                    st.state.height
                                } else {
                                    0
                                };
                                let all_known = !batch_meta.is_empty()
                                    && batch_meta.iter().all(|(bh, bhash)| {
                                        *bh <= h
                                            && st
                                                .get_block(*bh)
                                                .map(|l| l.hash == *bhash)
                                                .unwrap_or(false)
                                    });
                                (h, all_known)
                            };
                            let from = if all_known {
                                fork_probe = 0;
                                batch_meta
                                    .last()
                                    .map(|(h, _)| h.saturating_add(1))
                                    .unwrap_or(local_h)
                            } else if fork_probe <= 4096 {
                                fork_probe = if fork_probe == 0 {
                                    128
                                } else {
                                    fork_probe.saturating_mul(4).min(4096)
                                };
                                local_h.saturating_sub(fork_probe)
                            } else {
                                // Gecersiz/uyumsuz dal icin sonsuz "geriye sorma" dongusunu kes:
                                // 4096'ya kadar denedikten sonra bekle, periyodik senkron (10 sn)
                                // devralsin. Aksi halde her yanitta genesis'ten replay tetiklenir.
                                fork_probe = 0;
                                local_h.saturating_add(1)
                            };
                            let req = P2pMessage::GetBlocks { from_height: from };
                            let bytes = serde_json::to_vec(&req).unwrap_or_default();
                            let mut w = writer_for_read.lock().await;
                            let _ = w.write_all(&(bytes.len() as u32).to_be_bytes()).await;
                            let _ = w.write_all(&bytes).await;
                            let _ = w.flush().await;
                        }
                    }
                }
                P2pMessage::NewBlock { block } => {
                    let h = block.header.height;
                    shared_for_read
                        .best_known_height
                        .fetch_max(h, Ordering::Relaxed);
                    let expected = {
                        let st = shared_for_read.chain.lock().await;
                        if st.has_any_blocks() {
                            st.state.height + 1
                        } else {
                            0
                        }
                    };
                    if h > expected {
                        let req = P2pMessage::GetBlocks {
                            from_height: expected,
                        };
                        let bytes = serde_json::to_vec(&req).unwrap_or_default();
                        let mut w = writer_for_read.lock().await;
                        let _ = w.write_all(&(bytes.len() as u32).to_be_bytes()).await;
                        let _ = w.write_all(&bytes).await;
                        let _ = w.flush().await;
                    } else {
                        let _ = shared_for_read.accept_block_from_peer(block).await;
                    }
                }
                P2pMessage::NewTx { tx } => {
                    // Alinan islemi yeniden duyur: islemler tum aga yayilsin (dongu yok,
                    // cunku ayni tx_hash ikinci kez submit edilirse seen_txs ile kesilir).
                    let _ = shared_for_read.submit_tx(tx, true).await;
                }
            }
        }
    });

    // Periyodik senkron: ilk Hello kacirilirsa veya baglanti tikanirsa zincir geride kalmasin.
    let sync_shared = shared.clone();
    let sync_writer = writer_shared.clone();
    let sync_task = tokio::spawn(async move {
        loop {
            sleep(Duration::from_secs(10)).await;
            let next_h = {
                let st = sync_shared.chain.lock().await;
                if st.has_any_blocks() {
                    st.state.height.saturating_add(1)
                } else {
                    0
                }
            };
            let req = P2pMessage::GetBlocks {
                from_height: next_h,
            };
            let Ok(bytes) = serde_json::to_vec(&req) else {
                break;
            };
            let mut w = sync_writer.lock().await;
            if w.write_all(&(bytes.len() as u32).to_be_bytes())
                .await
                .is_err()
            {
                break;
            }
            if w.write_all(&bytes).await.is_err() {
                break;
            }
            let _ = w.flush().await;
        }
    });

    let write_task = tokio::spawn(async move {
        while let Ok(item) = rx.recv().await {
            let msg = match item {
                OutboundGossip::Block(block) => P2pMessage::NewBlock { block },
                OutboundGossip::Tx(tx) => P2pMessage::NewTx { tx },
            };
            let Ok(bytes) = serde_json::to_vec(&msg) else {
                continue;
            };
            let mut w = writer_shared.lock().await;
            if w.write_all(&(bytes.len() as u32).to_be_bytes())
                .await
                .is_err()
            {
                break;
            }
            if w.write_all(&bytes).await.is_err() {
                break;
            }
            let _ = w.flush().await;
        }
    });

    tokio::select! {
        _ = read_task => {},
        _ = write_task => {},
    }
    sync_task.abort();
    shared.mark_peer_connected(&peer_label, false).await;
}

pub async fn run_p2p_listener(listener: TcpListener, shared: Arc<NodeShared>) {
    loop {
        if let Ok((stream, addr)) = listener.accept().await {
            // Baglanti limiti: asiri baglanti ile bellek/fd tuketimini engeller.
            if shared.active_connections.fetch_add(1, Ordering::Relaxed) >= MAX_P2P_CONNECTIONS {
                shared.active_connections.fetch_sub(1, Ordering::Relaxed);
                drop(stream);
                continue;
            }
            let rx = shared.gossip_tx.subscribe();
            let s = shared.clone();
            tokio::spawn(async move {
                handle_peer_stream(stream, addr.to_string(), s.clone(), rx).await;
                s.active_connections.fetch_sub(1, Ordering::Relaxed);
            });
        }
    }
}

pub async fn run_bootnode_connector(bootnodes: Vec<String>, shared: Arc<NodeShared>) {
    for peer in bootnodes {
        let s = shared.clone();
        tokio::spawn(async move {
            loop {
                if s.active_connections.load(Ordering::Relaxed) >= MAX_P2P_CONNECTIONS {
                    sleep(Duration::from_secs(5)).await;
                    continue;
                }
                if let Ok(stream) = TcpStream::connect(&peer).await {
                    s.active_connections.fetch_add(1, Ordering::Relaxed);
                    let rx = s.gossip_tx.subscribe();
                    handle_peer_stream(stream, peer.clone(), s.clone(), rx).await;
                    s.active_connections.fetch_sub(1, Ordering::Relaxed);
                }
                sleep(Duration::from_secs(5)).await;
            }
        });
    }
}

pub async fn probe_once_and_hello(addr: SocketAddr, chain_id: u64) -> Option<(u64, String)> {
    let mut stream = TcpStream::connect(addr).await.ok()?;
    let msg = read_frame(&mut stream).await.ok()?;
    match msg {
        P2pMessage::Hello {
            chain_id: c,
            height,
            tip_hash,
        } if c == chain_id => Some((height, tip_hash)),
        _ => None,
    }
}
