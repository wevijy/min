// SPDX-License-Identifier: Apache-2.0
//! What a `t1` node says to anyone who is not an `n1` client: the answers of
//! a stock nginx with no site configured (TASK-99, §3.11.7 (d)). A request
//! gets `404` and the connection stays open for the next one; bytes that are
//! not HTTP get `400` and a close. How closely this matches a real nginx on
//! the wire (headers, timings, TLS) is UNCONFIRMED until measured against one.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// nginx `client_header_timeout` default.
pub(crate) const HEADER_TIMEOUT: Duration = Duration::from_secs(60);
/// nginx `keepalive_timeout` default.
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(75);
/// Longest request head read before the answer is `400`.
const MAX_HEAD: usize = 8 * 1024;
/// Most requests answered on one connection.
const MAX_REQUESTS: usize = 100;
const HEAD_END: &[u8] = b"\r\n\r\n";

/// Whether `buf` holds the end of an HTTP request head.
pub(crate) fn has_head_end(buf: &[u8]) -> bool {
    buf.windows(HEAD_END.len()).any(|w| w == HEAD_END)
}

/// Whether `buf` starts like an HTTP request line: an upper-case method and
/// a space.
fn looks_like_request(buf: &[u8]) -> bool {
    let method = buf.iter().take_while(|b| b.is_ascii_uppercase()).count();
    (1..=16).contains(&method) && buf.get(method) == Some(&b' ')
}

/// Answer `head` (already read) and whatever follows it, then close.
pub(crate) async fn serve<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, mut head: Vec<u8>) {
    for served in 0..MAX_REQUESTS {
        let wait = if served == 0 {
            HEADER_TIMEOUT
        } else {
            KEEPALIVE_TIMEOUT
        };
        let complete = tokio::time::timeout(wait, read_request(&mut stream, &mut head)).await;
        let Ok(Ok(end)) = complete else {
            return;
        };
        if !looks_like_request(&head) {
            let _ = stream.write_all(&response(400, "Bad Request", false)).await;
            let _ = stream.shutdown().await;
            return;
        }
        if stream
            .write_all(&response(404, "Not Found", true))
            .await
            .is_err()
        {
            return;
        }
        head.drain(..end);
    }
    let _ = stream.shutdown().await;
}

/// Read until `head` holds a whole request head; returns where it ends. A
/// head that is not HTTP or grows past [`MAX_HEAD`] ends at once, for `400`.
async fn read_request<S: AsyncRead + Unpin>(
    stream: &mut S,
    head: &mut Vec<u8>,
) -> std::io::Result<usize> {
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(at) = head.windows(HEAD_END.len()).position(|w| w == HEAD_END) {
            return Ok(at + HEAD_END.len());
        }
        let prefix = &head[..head.len().min(17)];
        let undecided = prefix.iter().all(u8::is_ascii_uppercase);
        if head.len() >= MAX_HEAD || (!undecided && !looks_like_request(head)) {
            return Ok(head.len());
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        head.extend_from_slice(&chunk[..n]);
    }
}

fn response(code: u16, reason: &str, keep_alive: bool) -> Vec<u8> {
    let body = format!(
        "<html>\r\n<head><title>{code} {reason}</title></head>\r\n<body>\r\n\
         <center><h1>{code} {reason}</h1></center>\r\n<hr><center>nginx</center>\r\n\
         </body>\r\n</html>\r\n"
    );
    let connection = if keep_alive { "keep-alive" } else { "close" };
    format!(
        "HTTP/1.1 {code} {reason}\r\nServer: nginx\r\nDate: {}\r\n\
         Content-Type: text/html\r\nContent-Length: {}\r\nConnection: {connection}\r\n\r\n{body}",
        http_date(SystemTime::now()),
        body.len()
    )
    .into_bytes()
}

/// IMF-fixdate of RFC 9110, e.g. `Sun, 06 Nov 1994 08:49:37 GMT`.
fn http_date(at: SystemTime) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = at.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let days = secs / 86_400;
    let rem = secs % 86_400;
    // Civil date from days since 1970-01-01 (H. Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{}, {day:02} {} {year} {:02}:{:02}:{:02} GMT",
        DAYS[(days % 7) as usize],
        MONTHS[(month - 1) as usize],
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_date_matches_rfc_examples() {
        let at = UNIX_EPOCH + Duration::from_secs(784_111_777);
        assert_eq!(http_date(at), "Sun, 06 Nov 1994 08:49:37 GMT");
        let leap = UNIX_EPOCH + Duration::from_secs(951_782_400);
        assert_eq!(http_date(leap), "Tue, 29 Feb 2000 00:00:00 GMT");
    }

    #[test]
    fn request_line_is_told_from_garbage() {
        assert!(looks_like_request(b"GET / HTTP/1.1\r\n"));
        assert!(looks_like_request(b"OPTIONS * HTTP/1.1\r\n"));
        assert!(!looks_like_request(b"get / HTTP/1.1\r\n"));
        assert!(!looks_like_request(b"\x16\x03\x01"));
        assert!(!looks_like_request(b"GET"));
    }

    #[tokio::test]
    async fn keep_alive_answers_each_request_then_garbage_closes() {
        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn(serve(server, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec()));
        client
            .write_all(b"HEAD /a HTTP/1.1\r\n\r\n\x00\x01garbage")
            .await
            .unwrap();
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        task.await.unwrap();
        let text = String::from_utf8_lossy(&got);
        assert_eq!(
            text.matches("HTTP/1.1 404 Not Found\r\n").count(),
            2,
            "{text}"
        );
        assert_eq!(
            text.matches("HTTP/1.1 400 Bad Request\r\n").count(),
            1,
            "{text}"
        );
        assert!(text.ends_with("</html>\r\n"));
    }
}
