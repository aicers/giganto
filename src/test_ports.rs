//! Loopback addresses that a test has to name before a listener is bound to
//! them, for example in a configuration file.
//!
//! Their ports are never ones that the kernel hands out by itself. A port that
//! it chose for port 0 and that was released again can go to any other socket
//! before the test binds it.

use std::{
    net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket},
    process,
    sync::atomic::{AtomicU32, Ordering},
};

/// The ports to choose from. The ones that the kernel hands out begin above
/// them, at 32768 on Linux and at 49152 on macOS.
const FIRST_PORT: u16 = 20_000;
const PORT_COUNT: u16 = 12_000;

/// How far apart processes with neighboring ids begin. It has no factor in
/// common with `PORT_COUNT`, so that no two of them begin at the same port.
const PROCESS_STRIDE: u32 = 199;

/// How many ports this process has looked at.
static LOOKED_AT: AtomicU32 = AtomicU32::new(0);

/// Returns an address that is free for TCP and UDP and that no other caller in
/// this process gets.
pub(crate) fn free_addr() -> SocketAddr {
    let begin = process::id() % u32::from(PORT_COUNT) * PROCESS_STRIDE;
    for _ in 0..PORT_COUNT {
        let step = LOOKED_AT.fetch_add(1, Ordering::Relaxed);
        let offset = u16::try_from((begin + step) % u32::from(PORT_COUNT)).expect("below u16::MAX");
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, FIRST_PORT + offset));
        if TcpListener::bind(addr).is_ok() && UdpSocket::bind(addr).is_ok() {
            return addr;
        }
    }
    panic!(
        "no free port from {FIRST_PORT} to {}",
        FIRST_PORT + PORT_COUNT - 1
    );
}

#[cfg(test)]
mod tests {
    use std::{
        cell::Cell,
        collections::HashSet,
        io::{self, ErrorKind},
        thread,
        time::{Duration, Instant},
    };

    use super::*;

    fn bind_eventually<T>(
        addr: SocketAddr,
        protocol: &str,
        bind: impl Fn(SocketAddr) -> io::Result<T>,
    ) {
        const TIMEOUT: Duration = Duration::from_secs(5);
        const RETRY_INTERVAL: Duration = Duration::from_millis(10);

        let start = Instant::now();
        loop {
            match bind(addr) {
                Ok(_socket) => return,
                Err(error) if error.kind() == ErrorKind::AddrInUse && start.elapsed() < TIMEOUT => {
                    // An unrelated process can briefly take a port after free_addr releases it.
                    thread::sleep(RETRY_INTERVAL);
                }
                Err(error) => panic!("{addr} is not free for {protocol}: {error}"),
            }
        }
    }

    #[test]
    fn bind_eventually_retries_the_same_address_after_addr_in_use() {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let attempts = Cell::new(0);
        bind_eventually(addr, "UDP", |attempted_addr| {
            assert_eq!(attempted_addr, addr);
            attempts.set(attempts.get() + 1);
            if attempts.get() == 1 {
                Err(io::Error::from(ErrorKind::AddrInUse))
            } else {
                Ok(())
            }
        });
        assert_eq!(attempts.get(), 2);
    }

    #[test]
    #[should_panic(expected = "is not free for UDP")]
    fn bind_eventually_fails_if_a_socket_stays_bound() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = socket.local_addr().unwrap();
        bind_eventually(addr, "UDP", UdpSocket::bind);
    }

    #[test]
    #[should_panic(expected = "bind denied")]
    fn bind_eventually_fails_without_retrying_other_errors() {
        let attempted = Cell::new(false);
        bind_eventually(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), "UDP", |_| {
            assert!(!attempted.replace(true), "unexpected retry");
            Err::<(), _>(io::Error::new(ErrorKind::PermissionDenied, "bind denied"))
        });
    }

    #[test]
    fn every_caller_gets_a_port_of_its_own_that_the_kernel_never_hands_out() {
        let addrs: Vec<_> = thread::scope(|scope| {
            let callers: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| (0..25).map(|_| free_addr()).collect::<Vec<_>>()))
                .collect();
            callers
                .into_iter()
                .flat_map(|caller| caller.join().expect("no caller panics"))
                .collect()
        });
        assert_eq!(addrs.iter().collect::<HashSet<_>>().len(), 200);
        for addr in &addrs {
            assert!((FIRST_PORT..FIRST_PORT + PORT_COUNT).contains(&addr.port()));
        }

        // The kernel hands out ports in the meantime, and none of these.
        let handed_out: Vec<_> = (0..200)
            .map(|_| UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind any port"))
            .collect();
        for socket in &handed_out {
            let port = socket.local_addr().expect("local address").port();
            assert!(port >= FIRST_PORT + PORT_COUNT, "{port}");
        }
        for addr in addrs {
            bind_eventually(addr, "UDP", UdpSocket::bind);
            bind_eventually(addr, "TCP", TcpListener::bind);
        }
    }
}
