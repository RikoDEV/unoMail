//! The PROXY protocol (versions 1 and 2), receiving side: a proxy that passes a connection on
//! without reading it, as for TLS passthrough, names the client in front of the first byte.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use tokio::io::{AsyncRead, AsyncReadExt};

const V2_SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
/// The longest version 1 line the specification allows, including the line end.
const V1_MAX: usize = 107;
/// Addresses and extensions of a version 2 header; real ones stay far below this.
const V2_MAX: usize = 4096;

/// Reads the header a proxy sends first and nothing after it. `None` when the proxy speaks for
/// itself (a health check) or does not know the client. A connection without a header is an
/// error: guessing would let clients of a proxy that sends none write their own.
pub async fn read_header(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<SocketAddr>> {
    // Shorter than any valid header of either version.
    let mut start = [0; 12];
    stream.read_exact(&mut start).await?;
    let source = if start == V2_SIGNATURE {
        read_v2(stream).await?
    } else if start.starts_with(b"PROXY ") {
        read_v1(stream, &start).await?
    } else {
        return Err(invalid("no PROXY protocol header"));
    };
    Ok(source.map(|addr| SocketAddr::new(addr.ip().to_canonical(), addr.port())))
}

async fn read_v1(stream: &mut (impl AsyncRead + Unpin), start: &[u8]) -> io::Result<Option<SocketAddr>> {
    let mut line = start.to_vec();
    // Byte by byte: what follows the line belongs to the client.
    while !line.ends_with(b"\r\n") {
        if line.len() >= V1_MAX {
            return Err(invalid("PROXY line too long"));
        }
        line.push(stream.read_u8().await?);
    }
    let line = std::str::from_utf8(&line[..line.len() - 2]).map_err(|_| invalid("malformed PROXY line"))?;
    let fields: Vec<&str> = line.split(' ').collect();
    match fields[..] {
        ["PROXY", "UNKNOWN", ..] => Ok(None),
        ["PROXY", family @ ("TCP4" | "TCP6"), source, _, port, _] => {
            let ip: IpAddr = source.parse().map_err(|_| invalid("malformed PROXY address"))?;
            let port = port.parse().map_err(|_| invalid("malformed PROXY port"))?;
            if ip.is_ipv4() != (family == "TCP4") {
                return Err(invalid("PROXY address of the wrong family"));
            }
            Ok(Some(SocketAddr::new(ip, port)))
        }
        _ => Err(invalid("malformed PROXY line")),
    }
}

async fn read_v2(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<SocketAddr>> {
    let version_command = stream.read_u8().await?;
    let family = stream.read_u8().await?;
    let len = usize::from(stream.read_u16().await?);
    if len > V2_MAX {
        return Err(invalid("PROXY header too long"));
    }
    let mut body = vec![0; len];
    stream.read_exact(&mut body).await?;
    match version_command {
        0x20 => return Ok(None), // LOCAL
        0x21 => {}
        _ => return Err(invalid("unknown PROXY version or command")),
    }
    let port = |at: usize| u16::from_be_bytes([body[at], body[at + 1]]);
    // Source address, destination address, source port, destination port, then extensions.
    match family {
        0x11 if len >= 12 => {
            let ip: [u8; 4] = body[..4].try_into().expect("four bytes");
            Ok(Some(SocketAddr::new(Ipv4Addr::from(ip).into(), port(8))))
        }
        0x21 if len >= 36 => {
            let ip: [u8; 16] = body[..16].try_into().expect("sixteen bytes");
            Ok(Some(SocketAddr::new(Ipv6Addr::from(ip).into(), port(32))))
        }
        0x11 | 0x21 => Err(invalid("truncated PROXY addresses")),
        _ => Ok(None),
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The parsed header and what is left on the stream after it.
    async fn read(mut input: &[u8]) -> (io::Result<Option<SocketAddr>>, Vec<u8>) {
        let result = read_header(&mut input).await;
        (result, input.to_vec())
    }

    fn v2(command: u8, family: u8, body: &[u8]) -> Vec<u8> {
        let mut out = V2_SIGNATURE.to_vec();
        out.extend([command, family]);
        out.extend((body.len() as u16).to_be_bytes());
        out.extend(body);
        out.extend(b"rest");
        out
    }

    #[tokio::test]
    async fn headers_name_the_client_and_leave_its_data_unread() {
        let v4 = [203, 0, 113, 9, 192, 0, 2, 1, 0x9c, 0x40, 1, 187];
        let mut v6 = "2001:db8::9".parse::<Ipv6Addr>().unwrap().octets().to_vec();
        v6.extend([0; 16]);
        v6.extend([0x9c, 0x40, 1, 187]);
        let mut mapped = "::ffff:203.0.113.9".parse::<Ipv6Addr>().unwrap().octets().to_vec();
        mapped.extend(&v6[16..]);
        let extended = [&v4[..], &[4, 0, 1, 0]].concat();
        for (input, expected) in [
            (b"PROXY TCP4 203.0.113.9 192.0.2.1 40000 443\r\nrest".to_vec(), Some("203.0.113.9:40000")),
            (b"PROXY TCP6 2001:db8::9 2001:db8::1 40000 443\r\nrest".to_vec(), Some("[2001:db8::9]:40000")),
            (b"PROXY UNKNOWN\r\nrest".to_vec(), None),
            (v2(0x21, 0x11, &v4), Some("203.0.113.9:40000")),
            (v2(0x21, 0x11, &extended), Some("203.0.113.9:40000")),
            (v2(0x21, 0x21, &v6), Some("[2001:db8::9]:40000")),
            (v2(0x21, 0x21, &mapped), Some("203.0.113.9:40000")),
            (v2(0x20, 0x00, &[]), None),
            (v2(0x21, 0x00, &[]), None),
        ] {
            let (result, rest) = read(&input).await;
            assert_eq!(result.unwrap(), expected.map(|e| e.parse().unwrap()), "{input:?}");
            assert_eq!(rest, b"rest", "{input:?}");
        }
    }

    #[tokio::test]
    async fn malformed_headers_are_refused() {
        let long = [b"PROXY UNKNOWN ".to_vec(), vec![b'x'; 200], b"\r\n".to_vec()].concat();
        for input in [
            b"".to_vec(),
            b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03\x00\x00\x00".to_vec(),
            b"PROXY TCP4 203.0.113.9 192.0.2.1 40000\r\n".to_vec(),
            b"PROXY TCP4 2001:db8::9 2001:db8::1 40000 443\r\n".to_vec(),
            b"PROXY TCP4 nonsense 192.0.2.1 40000 443\r\n".to_vec(),
            b"PROXY TCP4 203.0.113.9 192.0.2.1 99999 443\r\n".to_vec(),
            long,
            v2(0x21, 0x11, &[203, 0, 113, 9]),
            v2(0x11, 0x11, &[0; 12]),
            v2(0x21, 0x11, &[0; V2_MAX + 1]),
            V2_SIGNATURE.to_vec(),
        ] {
            assert!(read(&input).await.0.is_err(), "{input:?}");
        }
    }
}
