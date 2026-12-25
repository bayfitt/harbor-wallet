use std::{collections::HashMap, io, time::Duration};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::frame::invalid_data;

const HEADER_LIMIT: usize = 8 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn client_upgrade<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> io::Result<()> {
    stream
        .write_all(
            b"GET /derp HTTP/1.1\r\nHost: derp\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n",
        )
        .await?;
    stream.flush().await?;
    let response = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_head(stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DERP HTTP response timed out"))??;
    let headers = parse_headers(&response)?;
    let status_line = response
        .split_once("\r\n")
        .map(|(status, _)| status)
        .ok_or_else(|| invalid_data("missing DERP HTTP status line"))?;
    let mut fields = status_line.split_ascii_whitespace();
    let protocol = fields.next().unwrap_or_default();
    let status = fields.next().unwrap_or_default();
    if !matches!(protocol, "HTTP/1.1" | "HTTP/1.0") || status != "101" {
        return Err(invalid_data("DERP HTTP upgrade was not accepted"));
    }
    require_upgrade_headers(&headers)
}

pub async fn server_upgrade<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> io::Result<()> {
    let request = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_head(stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DERP HTTP request timed out"))??;
    let headers = parse_headers(&request)?;
    let request_line = request
        .split_once("\r\n")
        .map(|(line, _)| line)
        .ok_or_else(|| invalid_data("missing DERP HTTP request line"))?;
    let mut fields = request_line.split_ascii_whitespace();
    if fields.next() != Some("GET")
        || fields.next() != Some("/derp")
        || !matches!(fields.next(), Some("HTTP/1.1" | "HTTP/1.0"))
        || fields.next().is_some()
    {
        return Err(invalid_data("expected GET /derp HTTP/1.1"));
    }
    let host = one_header(&headers, "host")?;
    if host.trim().is_empty() {
        return Err(invalid_data("DERP Host header is empty"));
    }
    require_upgrade_headers(&headers)?;
    let content_length = headers.get("content-length");
    if headers.contains_key("transfer-encoding")
        || content_length.is_some_and(|values| values.len() != 1 || values[0].trim() != "0")
    {
        return Err(invalid_data("DERP upgrade request must not have a body"));
    }
    stream
        .write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n",
        )
        .await?;
    stream.flush().await
}

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<String> {
    let mut bytes = Vec::with_capacity(256);
    while bytes.len() < HEADER_LIMIT {
        let mut next = [0u8; 1];
        stream.read_exact(&mut next).await?;
        bytes.push(next[0]);
        if bytes.ends_with(b"\r\n\r\n") {
            return String::from_utf8(bytes)
                .map_err(|_| invalid_data("DERP HTTP headers are not valid UTF-8"));
        }
    }
    Err(invalid_data("DERP HTTP headers exceed 8 KiB"))
}

fn parse_headers(head: &str) -> io::Result<HashMap<String, Vec<String>>> {
    let mut lines = head.split("\r\n");
    let request_or_status = lines.next().unwrap_or_default();
    if request_or_status.is_empty() {
        return Err(invalid_data("empty DERP HTTP request"));
    }
    let mut headers: HashMap<String, Vec<String>> = HashMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            return Err(invalid_data("folded DERP HTTP header rejected"));
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| invalid_data("malformed DERP HTTP header"))?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
            || value
                .bytes()
                .any(|byte| byte.is_ascii_control() && byte != b'\t')
        {
            return Err(invalid_data("invalid DERP HTTP header"));
        }
        headers
            .entry(name.to_ascii_lowercase())
            .or_default()
            .push(value.trim().to_string());
    }
    Ok(headers)
}

fn require_upgrade_headers(headers: &HashMap<String, Vec<String>>) -> io::Result<()> {
    let upgrade = one_header(headers, "upgrade")?;
    if !upgrade.eq_ignore_ascii_case("DERP") {
        return Err(invalid_data("DERP Upgrade header is missing"));
    }
    let connection = headers
        .get("connection")
        .ok_or_else(|| invalid_data("DERP Connection header is missing"))?;
    if !connection.iter().any(|value| {
        value
            .split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
    }) {
        return Err(invalid_data("DERP Connection header lacks Upgrade"));
    }
    Ok(())
}

fn one_header<'a>(headers: &'a HashMap<String, Vec<String>>, name: &str) -> io::Result<&'a str> {
    let values = headers
        .get(name)
        .ok_or_else(|| invalid_data(format!("DERP {name} header is missing")))?;
    if values.len() != 1 {
        return Err(invalid_data(format!("duplicate DERP {name} header")));
    }
    Ok(&values[0])
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn http_upgrade_round_trip() {
        let (mut client, mut server) = duplex(1024);
        let server_task = tokio::spawn(async move {
            server_upgrade(&mut server).await.unwrap();
        });
        client_upgrade(&mut client).await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn server_rejects_wrong_path_and_body_headers() {
        let (mut client, mut server) = duplex(256);
        let task = tokio::spawn(async move { server_upgrade(&mut server).await });
        client
            .write_all(b"GET /not-derp HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n")
            .await
            .unwrap();
        assert!(task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn server_rejects_slowloris_after_bounded_timeout() {
        tokio::time::pause();
        let (mut client, mut server) = duplex(64);
        let task = tokio::spawn(async move { server_upgrade(&mut server).await });
        client
            .write_all(b"GET /derp HTTP/1.1\r\nHost: x\r\n")
            .await
            .unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(HANDSHAKE_TIMEOUT + Duration::from_millis(1)).await;
        assert_eq!(
            task.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }
}
