//! A reusable stream for public chain chunks only. An incomplete or
//! invalid frame poisons this stream. No other route receives a retry.
use super::*;
use harbor_control::archive::{Asset, Lease, Query};
use std::sync::{Arc, atomic::Ordering};
use tokio::{runtime::Runtime, task::JoinSet};

trait Stream: AsyncRead + AsyncWrite + Unpin {}
impl<S: AsyncRead + AsyncWrite + Unpin> Stream for S {}

pub struct Reader {
    stream: Option<Box<dyn Stream>>,
    _driver: JoinSet<io::Result<()>>,
    node: Option<harbor_i2p::Node>,
    gate: Gate,
    pub route: &'static str,
    runtime: Arc<Runtime>,
}
impl Reader {
    pub(super) fn request(mut self, request: &[u8]) -> io::Result<Vec<u8>> {
        let mut stream = self.stream.take().ok_or_else(denied)?;
        wait(
            &self.runtime,
            &self.gate,
            TIMEOUT,
            send_frame(&mut stream, &self.gate, request, self.node.is_none()),
        )
    }
    pub fn local(access: &Access, mode: Mode, gate: &Gate) -> io::Result<Option<Self>> {
        gate.check()?;
        check(access)?;
        if !mode.allows_onion_fallback() {
            if !access.supports(mode) {
                return Err(denied());
            }
            let port = public_port(access.member.role);
            if mode == Mode::Peer {
                let ip = access.routes.wireguard.ok_or_else(denied)?;
                return Self::local_at(access, mode, gate, (ip, port).into())?
                    .map(Some)
                    .ok_or_else(denied);
            }
            let runtime = Arc::new(
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?,
            );
            let (stream, node, route): (Box<dyn Stream>, _, _) = match mode {
                Mode::Clearnet => {
                    let ip = access.routes.clearnet.ok_or_else(denied)?;
                    let stream = wait(&runtime, gate, TIMEOUT, async {
                        let tcp = tokio::net::TcpStream::connect((ip, port)).await?;
                        tcp.set_nodelay(true)?;
                        authenticate(tcp, access, CLEAR).await
                    })?;
                    (Box::new(stream), None, "Clearnet · pinned TLS")
                }
                Mode::I2p => {
                    let host = access.routes.i2p.as_deref().ok_or_else(denied)?;
                    let (node, raw) = wait(
                        &runtime,
                        gate,
                        crate::i2p::START,
                        crate::i2p::client(gate, host),
                    )?;
                    let stream = wait(&runtime, gate, TIMEOUT, authenticate(raw, access, I2P))?;
                    (Box::new(stream), Some(node), "I2P")
                }
                _ => return Err(denied()),
            };
            return Ok(Some(Self {
                runtime,
                stream: Some(stream),
                node,
                gate: gate.clone(),
                route,
                _driver: JoinSet::new(),
            }));
        }
        if mode == Mode::Tor || !gate.0.local_wifi.load(Ordering::Acquire) {
            return Ok(None);
        }
        let Some(ip) = access.lan else {
            return Ok(None);
        };
        Self::local_at(access, mode, gate, (ip, port(access.member.role)).into())
    }
    pub(super) fn local_at(
        access: &Access,
        mode: Mode,
        gate: &Gate,
        addr: std::net::SocketAddr,
    ) -> io::Result<Option<Self>> {
        let runtime = Arc::new(
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?,
        );
        let pair = wait(&runtime, gate, TIMEOUT, async {
            let Some((driver, route)) = lan::route_driver(access, mode, gate, addr).await? else {
                return Ok(None);
            };
            let (app, bridge) = tokio::io::duplex(16384);
            let mut tasks = JoinSet::new();
            tasks.spawn(driver.pump(bridge));
            let stream = authenticate(app, access, SERVICE).await?;
            Ok(Some((stream, tasks, route)))
        })?;
        Ok(pair.map(|(stream, tasks, route)| Self {
            stream: Some(Box::new(stream)),
            _driver: tasks,
            node: None,
            gate: gate.clone(),
            route,
            runtime,
        }))
    }
    pub fn onion(router: &mut Router, access: &Access) -> io::Result<Self> {
        check(access)?;
        let socket = router.dial(role(access.member.role), &access.member.onion, 443)?;
        let stream = wait(
            &router.runtime,
            &router.gate,
            TIMEOUT,
            authenticate(socket.raw, access, SERVICE),
        )?;
        Ok(Self {
            stream: Some(Box::new(stream)),
            _driver: JoinSet::new(),
            node: None,
            gate: router.gate.clone(),
            route: "Tor",
            runtime: router.runtime.clone(),
        })
    }
    pub fn fetch(
        &mut self,
        lease: &Lease,
        asset: Asset,
        offset: u64,
        count: u32,
    ) -> io::Result<(u64, Vec<u8>)> {
        let raw = lease.query(asset, offset, count)?;
        let query = Query::decode(&raw)?;
        let mut stream = self.stream.take().ok_or_else(denied)?;
        let reply = wait(
            &self.runtime,
            &self.gate,
            TIMEOUT,
            send_frame(&mut stream, &self.gate, &raw, self.node.is_none()),
        )?;
        let (total, bytes) = query.parse_reply(&reply)?;
        self.stream = Some(stream);
        Ok((total, bytes.to_vec()))
    }
    /// Best effort. A finished read stream cannot become a tower channel.
    pub fn finish(mut self) {
        if let Some(mut stream) = self.stream.take() {
            let _ = wait(
                &self.runtime,
                &self.gate,
                Duration::from_millis(800),
                async {
                    stream.write_u32(0).await?;
                    stream.flush().await?;
                    let _ = stream.read_u8().await;
                    Ok(())
                },
            );
        }
    }
}
