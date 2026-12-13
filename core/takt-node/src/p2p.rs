use crate::NodeShared;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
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
    if len == 0 || len > 16 * 1024 * 1024 {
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
    let (mut reader, mut writer) = stream.into_split();

    let shared_for_read = shared.clone();
    let writer_shared = Arc::new(tokio::sync::Mutex::new(writer));
    let writer_for_read = writer_shared.clone();

    let read_task = tokio::spawn(async move {
        loop {
            let mut len_buf = [0u8; 4];
            if reader.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let len = u32::from_be_bytes(len_buf) as usize;
            if len == 0 || len > 16 * 1024 * 1024 {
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
                            let req = P2pMessage::GetBlocks { from_height: next_h };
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
                    if w.write_all(&(bytes.len() as u32).to_be_bytes()).await.is_err() {
                        break;
                    }
                    if w.write_all(&bytes).await.is_err() {
                        break;
                    }
                    let _ = w.flush().await;
                }
                P2pMessage::Blocks { blocks } => {
                    if !blocks.is_empty() {
                        let last_h = blocks.last().map(|b| b.header.height).unwrap_or(0);
                        let applied = shared_for_read.accept_blocks(blocks).await;
                        if applied > 0 {
                            let req = P2pMessage::GetBlocks {
                                from_height: last_h + 1,
                            };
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
                    let _ = shared_for_read.submit_tx(tx, false).await;
                }
            }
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
            if w.write_all(&(bytes.len() as u32).to_be_bytes()).await.is_err() {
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
    shared.mark_peer_connected(&peer_label, false).await;
}

pub async fn run_p2p_listener(listener: TcpListener, shared: Arc<NodeShared>) {
    loop {
        if let Ok((stream, addr)) = listener.accept().await {
            let rx = shared.gossip_tx.subscribe();
            let s = shared.clone();
            tokio::spawn(handle_peer_stream(stream, addr.to_string(), s, rx));
        }
    }
}

pub async fn run_bootnode_connector(bootnodes: Vec<String>, shared: Arc<NodeShared>) {
    for peer in bootnodes {
        let s = shared.clone();
        tokio::spawn(async move {
            loop {
                match TcpStream::connect(&peer).await {
                    Ok(stream) => {
                        let rx = s.gossip_tx.subscribe();
                        handle_peer_stream(stream, peer.clone(), s.clone(), rx).await;
                    }
                    Err(_) => {}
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
