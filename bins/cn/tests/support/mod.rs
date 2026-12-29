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
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        match UdpSocket::bind(tcp.local_addr()?) {
            Ok(udp) => return Ok((udp, tcp)),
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
