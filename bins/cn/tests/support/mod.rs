use std::{
    io,
    net::{Ipv4Addr, TcpListener, UdpSocket},
};

// Keep both transports reserved: a child binding TCP port 0 must not be assigned
// the address of its UDP upstream and trip the runtime's self-loop protection.
pub fn upstream_pair() -> io::Result<(UdpSocket, TcpListener)> {
    const WSAEACCES: i32 = 10013;
    let mut retries = 7;
    loop {
        // On Windows an entire TCP ephemeral range can be excluded for UDP
        // (or vice versa). Switch the allocator, not the exclusive reservation.
        let pair = if cfg!(windows) && retries % 2 == 0 {
            let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
            TcpListener::bind(udp.local_addr()?).map(|tcp| (udp, tcp))
        } else {
            let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            UdpSocket::bind(tcp.local_addr()?).map(|udp| (udp, tcp))
        };
        match pair {
            Ok(pair) => return Ok(pair),
            Err(err)
                if retries > 0
                    && (err.kind() == io::ErrorKind::AddrInUse
                        || (cfg!(windows) && err.raw_os_error() == Some(WSAEACCES))) =>
            {
                retries -= 1;
            }
            Err(err) => return Err(err),
        }
    }
}
