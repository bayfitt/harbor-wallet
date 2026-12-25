//! Emissary 0.4 Tokio runtime. SAM is an in-memory stream pair. No real
//! listener, local proxy, UDP session, telemetry or port mapping exists.
//! This runtime is dedicated to an outbound-only NTCP2 router.
use emissary_core::{Error, runtime as rt};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use futures::Stream;
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::Mutex,
    task::{Context, Poll, Waker},
    time::{Duration, SystemTime},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf},
    sync::mpsc,
    task::JoinSet,
    time::{Instant, Sleep},
};

thread_local! {
    // Each embedded router has a dedicated current-thread Tokio runtime.
    // Only its NTCP2 sockets use this meter. SAM traffic is internal.
    static METER:std::cell::OnceCell<crate::Meter> = const { std::cell::OnceCell::new() };
}
pub(crate) fn metering(m: crate::Meter) {
    let _ = METER.with(|meter| meter.set(m));
}
fn permitted(rx: usize, tx: usize) -> bool {
    METER.with(|m| m.get().is_some_and(|callback| callback(rx, tx)))
}
pub(crate) const SAM: u16 = 7656;
tokio::task_local! {
    static ACCEPT:Mutex<Option<mpsc::Receiver<DuplexStream>>>;
}
pub(crate) async fn bridge<T>(f: impl Future<Output = T>) -> (mpsc::Sender<DuplexStream>, T) {
    let (tx, rx) = mpsc::channel(8);
    (tx, ACCEPT.scope(Mutex::new(Some(rx)), f).await)
}

#[derive(Clone)]
pub struct Runtime;
trait Io: AsyncRead + AsyncWrite + Unpin + Send + Sync {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync> Io for T {}
pub struct Link(Box<dyn Io>, bool);
fn lost(_: std::io::Error) -> Error {
    Error::Custom("I2P transport closed".into())
}
impl rt::AsyncRead for Link {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<emissary_core::Result<usize>> {
        if self.1 && !permitted(0, 0) {
            return Poll::Ready(Err(Error::Custom("I2P paused".into())));
        }
        let mut rb = ReadBuf::new(buf);
        Pin::new(&mut self.0).poll_read(cx, &mut rb).map(|r| {
            r.map(|_| {
                let n = rb.filled().len();
                if self.1 {
                    permitted(n, 0);
                }
                n
            })
            .map_err(lost)
        })
    }
}
impl rt::AsyncWrite for Link {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<emissary_core::Result<usize>> {
        if self.1 && !permitted(0, 0) {
            return Poll::Ready(Err(Error::Custom("I2P paused".into())));
        }
        let r = Pin::new(&mut self.0).poll_write(cx, buf).map_err(lost);
        if self.1
            && let Poll::Ready(Ok(n)) = &r
        {
            permitted(0, *n);
        }
        r
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<emissary_core::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx).map_err(lost)
    }
    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<emissary_core::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx).map_err(lost)
    }
}
fn public(addr: SocketAddr) -> bool {
    let SocketAddr::V4(v4) = addr else {
        return false;
    };
    let ip = v4.ip();
    v4.port() >= 1024
        && !ip.is_private()
        && !ip.is_documentation()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !matches!(
            ip.octets(),
            [0 | 224..=255, _, _, _]
                | [100, 64..=127, _, _]
                | [192, 0, 0, _]
                | [192, 88, 99, _]
                | [198, 18 | 19, _, _]
        )
}
impl rt::TcpStream for Link {
    async fn connect(address: SocketAddr) -> Option<Self> {
        if !public(address) || !permitted(0, 0) {
            return None;
        }
        let s = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::net::TcpStream::connect(address),
        )
        .await
        .ok()?
        .ok()?;
        s.set_nodelay(true).ok()?;
        Some(Self(Box::new(s), true))
    }
}
pub struct Listener {
    receiver: Option<mpsc::Receiver<DuplexStream>>,
    address: SocketAddr,
}
impl rt::TcpListener<Link> for Listener {
    async fn bind(address: SocketAddr) -> Option<Self> {
        if address == SocketAddr::from((Ipv4Addr::LOCALHOST, SAM)) {
            let rx = ACCEPT.try_with(|slot| slot.lock().ok()?.take()).ok()??;
            return Some(Self {
                receiver: Some(rx),
                address,
            });
        }
        address.ip().is_unspecified().then_some(Self {
            receiver: None,
            address,
        })
    }
    fn poll_accept(&mut self, cx: &mut Context<'_>) -> Poll<Option<(Link, SocketAddr)>> {
        let Some(rx) = self.receiver.as_mut() else {
            return Poll::Pending;
        };
        rx.poll_recv(cx).map(|s| {
            s.map(|stream| {
                (
                    Link(Box::new(stream), false),
                    (Ipv4Addr::LOCALHOST, SAM).into(),
                )
            })
        })
    }
    fn local_address(&self) -> Option<SocketAddr> {
        Some(self.address)
    }
}
/// Emissary creates a SAM datagram listener even for a STREAM-only SAM
/// session. Disable that API completely. SSU2 is not requested.
#[derive(Clone)]
pub struct NoDatagrams(SocketAddr);
impl rt::UdpSocket for NoDatagrams {
    async fn bind(address: SocketAddr) -> Option<Self> {
        (address == SocketAddr::from((Ipv4Addr::LOCALHOST, SAM - 1))).then_some(Self(address))
    }
    async fn bind_with_mtu(_: SocketAddr, _: usize) -> Option<Self> {
        None
    }
    async fn send_to(&mut self, _: &[u8], _: SocketAddr) -> Option<usize> {
        None
    }
    async fn recv_from(&mut self, _: &mut [u8]) -> Option<(usize, SocketAddr)> {
        std::future::pending().await
    }
    fn poll_send_to(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &[u8],
        _: SocketAddr,
    ) -> Poll<Option<usize>> {
        Poll::Ready(None)
    }
    fn poll_recv_from(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut [u8],
    ) -> Poll<Option<(usize, SocketAddr)>> {
        Poll::Pending
    }
    fn local_address(&self) -> Option<SocketAddr> {
        Some(self.0)
    }
    fn mtu(&self) -> usize {
        1280
    }
}

pub struct Jobs<T>(JoinSet<T>, Option<Waker>);
impl<T: Send + 'static> rt::JoinSet<T> for Jobs<T> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    fn len(&self) -> usize {
        self.0.len()
    }
    fn push<F: Future<Output = T> + Send + 'static>(&mut self, f: F) {
        self.0.spawn(f);
        if let Some(waker) = self.1.take() {
            waker.wake()
        }
    }
}
impl<T: Send + 'static> Stream for Jobs<T> {
    type Item = T;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<T>> {
        match self.0.poll_join_next(cx) {
            Poll::Ready(Some(result)) => Poll::Ready(result.ok()),
            _ => {
                self.1 = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Clock(Instant);
impl rt::Instant for Clock {
    fn elapsed(&self) -> Duration {
        self.0.elapsed()
    }
}
#[derive(Clone)]
pub struct NoMetrics;
impl rt::Counter for NoMetrics {
    fn increment(&mut self, _: usize) {}
    fn increment_with_label(&mut self, _: usize, _: &'static str, _: &'static str) {}
}
impl rt::Gauge for NoMetrics {
    fn increment(&mut self, _: usize) {}
    fn decrement(&mut self, _: usize) {}
}
impl rt::Histogram for NoMetrics {
    fn record(&mut self, _: f64) {}
}
impl rt::MetricsHandle for NoMetrics {
    fn counter(&self, _: &'static str) -> impl rt::Counter {
        NoMetrics
    }
    fn gauge(&self, _: &'static str) -> impl rt::Gauge {
        NoMetrics
    }
    fn histogram(&self, _: &'static str) -> impl rt::Histogram {
        NoMetrics
    }
}

impl rt::Runtime for Runtime {
    type TcpStream = Link;
    type TcpListener = Listener;
    type UdpSocket = NoDatagrams;
    type JoinSet<T: Send + 'static> = Jobs<T>;
    type MetricsHandle = NoMetrics;
    type Instant = Clock;
    type Timer = Pin<Box<Sleep>>;
    fn spawn<F: Future + Send + 'static>(f: F)
    where
        F::Output: Send,
    {
        tokio::spawn(f);
    }
    fn time_since_epoch() -> Duration {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
    }
    fn now() -> Clock {
        Clock(Instant::now())
    }
    fn rng() -> impl rand::CryptoRng + rand::RngExt {
        rand::rng()
    }
    fn join_set<T: Send + 'static>() -> Jobs<T> {
        Jobs(JoinSet::new(), None)
    }
    fn register_metrics(_: Vec<rt::MetricType>, _: Option<u16>) -> NoMetrics {
        NoMetrics
    }
    fn timer(duration: Duration) -> Self::Timer {
        Box::pin(tokio::time::sleep(duration))
    }
    async fn delay(duration: Duration) {
        tokio::time::sleep(duration).await
    }
    fn gzip_compress(bytes: impl AsRef<[u8]>) -> Option<Vec<u8>> {
        let mut e = GzEncoder::new(Vec::new(), Compression::fast());
        e.write_all(bytes.as_ref()).ok()?;
        e.finish().ok()
    }
    fn gzip_decompress(bytes: impl AsRef<[u8]>) -> Option<Vec<u8>> {
        const MAX: usize = 256 * 1024;
        let mut out = Vec::new();
        GzDecoder::new(bytes.as_ref())
            .take(MAX as u64 + 1)
            .read_to_end(&mut out)
            .ok()?;
        (out.len() <= MAX).then_some(out)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use emissary_core::runtime::Runtime as _;
    #[test]
    fn ntcp_never_connects_to_private_routers() {
        for ip in [
            "0.0.0.0:1234",
            "10.0.1.2:4051",
            "172.31.0.2:6000",
            "192.168.0.3:9999",
            "100.100.100.100:65535",
            "169.254.2.3:9944",
            "[::1]:5001",
            "8.8.8.8:25",
        ] {
            assert!(!public(ip.parse().unwrap()))
        }
        assert!(public("1.1.1.1:12345".parse().unwrap()));
    }
    #[test]
    fn gzip_is_bounded() {
        let raw = vec![1; 262145];
        assert!(Runtime::gzip_decompress(Runtime::gzip_compress(&raw).unwrap()).is_none());
        assert_eq!(
            Runtime::gzip_decompress(Runtime::gzip_compress(&raw[..4096]).unwrap()).unwrap(),
            &raw[..4096]
        );
    }
}
