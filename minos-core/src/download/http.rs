//! A single HTTP/1.1 response, with no pipelining, decompression or
//! close-delimited bodies. Every byte must belong to the framed response.
use super::Error;

pub(super) struct Response {
    pub body: Vec<u8>,
    pub location: Option<String>,
}
enum State {
    Headers,
    Length(usize),
    Size,
    Chunk(usize),
    Cr(bool),
    Lf(bool),
    Done,
}
pub(super) struct Decoder {
    state: State,
    limit: usize,
    chunks: usize,
    line: Vec<u8>,
    response: Response,
}

fn number(bytes: &[u8], radix: u32) -> Result<usize, Error> {
    if bytes.is_empty() || bytes.len() > 20 {
        return Err(Error::Framing);
    }
    let mut result = 0usize;
    for &byte in bytes {
        let digit = char::from(byte).to_digit(radix).ok_or(Error::Framing)?;
        result = result
            .checked_mul(radix as usize)
            .and_then(|v| v.checked_add(digit as usize))
            .ok_or(Error::Limit)?;
    }
    Ok(result)
}
fn head(bytes: &[u8], limit: usize, response: &mut Response) -> Result<State, Error> {
    let mut lines = std::str::from_utf8(bytes)
        .map_err(|_| Error::Framing)?
        .split("\r\n");
    let status = lines
        .next()
        .and_then(|s| s.strip_prefix("HTTP/1.1 "))
        .ok_or(Error::Framing)?;
    let (code, reason) = status.split_once(' ').ok_or(Error::Framing)?;
    if !reason.bytes().all(|b| (32..=126).contains(&b)) {
        return Err(Error::Framing);
    }
    let redirect = match code {
        "200" => false,
        "301" | "302" | "303" | "307" | "308" => true,
        _ => return Err(Error::Status),
    };
    let mut framing = None;
    let mut encoding = false;
    for (i, line) in lines.enumerate() {
        if i >= 96 || line.len() > 8192 {
            return Err(Error::Limit);
        }
        let (key, value) = line.split_once(':').ok_or(Error::Framing)?;
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || !value.bytes().all(|b| b == b'\t' || (32..=126).contains(&b))
        {
            return Err(Error::Framing);
        }
        let value = value.trim_matches([' ', '\t']);
        match key.to_ascii_lowercase().as_str() {
            "content-length" if framing.is_none() => {
                let size = number(value.as_bytes(), 10)?;
                if size > limit {
                    return Err(Error::Limit);
                }
                framing = Some(if size == 0 {
                    State::Done
                } else {
                    State::Length(size)
                });
            }
            "transfer-encoding" if framing.is_none() && value.eq_ignore_ascii_case("chunked") => {
                framing = Some(State::Size)
            }
            "content-encoding" if !encoding && value.eq_ignore_ascii_case("identity") => {
                encoding = true
            }
            "location"
                if redirect
                    && response.location.is_none()
                    && !value.is_empty()
                    && value.len() <= 4096 =>
            {
                response.location = Some(value.into())
            }
            "connection" if value.eq_ignore_ascii_case("close") => (),
            "content-length" | "transfer-encoding" | "content-range" | "content-encoding"
            | "trailer" | "upgrade" | "connection" | "location" => return Err(Error::Framing),
            _ => (),
        }
    }
    if redirect && response.location.is_none() {
        return Err(Error::Redirect);
    }
    framing.ok_or(Error::Framing)
}

impl Decoder {
    pub fn new(limit: usize) -> Self {
        Self {
            state: State::Headers,
            limit,
            chunks: 0,
            line: vec![],
            response: Response {
                body: vec![],
                location: None,
            },
        }
    }
    pub fn push(&mut self, mut bytes: &[u8]) -> Result<(), Error> {
        while let Some((&byte, rest)) = bytes.split_first() {
            match self.state {
                State::Headers | State::Size => {
                    let header = matches!(self.state, State::Headers);
                    let cap = if header { 32768 } else { 18 };
                    if self.line.len() >= cap {
                        return Err(Error::Limit);
                    }
                    self.line.push(byte);
                    bytes = rest;
                    if header && self.line.ends_with(b"\r\n\r\n") {
                        self.state = head(
                            &self.line[..self.line.len() - 4],
                            self.limit,
                            &mut self.response,
                        )?;
                        self.line.clear();
                    } else if !header && self.line.ends_with(b"\r\n") {
                        let n = number(&self.line[..self.line.len() - 2], 16)?;
                        self.line.clear();
                        if n == 0 {
                            self.state = State::Cr(true);
                        } else {
                            self.chunks += 1;
                            if self.chunks > 65536 || n > self.limit - self.response.body.len() {
                                return Err(Error::Limit);
                            }
                            self.state = State::Chunk(n);
                        }
                    }
                }
                State::Length(ref mut left) | State::Chunk(ref mut left) => {
                    let count = bytes.len().min(*left);
                    let body = &mut self.response.body;
                    let needed = body.len() + count;
                    if needed > body.capacity() {
                        // Keep amortized growth without overshooting the job cap
                        // when TLS records arrive in irregular fragments.
                        let target = body
                            .capacity()
                            .saturating_mul(2)
                            .max(4096)
                            .max(needed)
                            .min(self.limit);
                        body.try_reserve_exact(target - body.len())
                            .map_err(|_| Error::Limit)?;
                    }
                    body.extend_from_slice(&bytes[..count]);
                    bytes = &bytes[count..];
                    *left -= count;
                    if *left == 0 {
                        self.state = if matches!(self.state, State::Chunk(_)) {
                            State::Cr(false)
                        } else {
                            State::Done
                        };
                    }
                }
                State::Cr(last) if byte == b'\r' => {
                    self.state = State::Lf(last);
                    bytes = rest;
                }
                State::Lf(last) if byte == b'\n' => {
                    self.state = if last { State::Done } else { State::Size };
                    bytes = rest;
                }
                _ => return Err(Error::Framing),
            }
        }
        Ok(())
    }
    pub fn finish(self) -> Result<Response, Error> {
        if !matches!(self.state, State::Done)
            || (self.response.location.is_none() && self.response.body.is_empty())
        {
            return Err(Error::Framing);
        }
        Ok(self.response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn response(raw: &[u8]) -> Result<Response, Error> {
        let mut decoder = Decoder::new(1024);
        for bytes in raw.chunks(3) {
            decoder.push(bytes)?;
        }
        decoder.finish()
    }
    #[test]
    fn exact_framing_without_ambiguous_alternatives() {
        for valid in [
            "Content-Length: 3\r\n\r\nabc",
            "Transfer-Encoding: chunked\r\n\r\n1\r\na\r\n2\r\nbc\r\n0\r\n\r\n",
        ] {
            let reply = format!("HTTP/1.1 200 OK\r\n{valid}");
            let decoded = response(reply.as_bytes()).unwrap();
            assert!(decoded.body == b"abc");
            for n in 0..reply.len() {
                assert!(response(&reply.as_bytes()[..n]).is_err());
            }
            assert!(response(format!("{reply}x").as_bytes()).is_err());
        }
        for other in [
            "Content-Length: 3\r\n",
            "Content-Length: 4\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Connection: content-length\r\n",
            "Content-Encoding: gzip\r\n",
            "Content-Range: bytes 0-2/5\r\n",
            " X: v\r\n",
            "X\t: value\r\n",
            "X: \0\r\n",
            "X: y\n",
            "Trailer: x\r\n",
        ] {
            assert!(response(
                format!("HTTP/1.1 200 OK\r\n{other}Content-Length: 3\r\n\r\nabc").as_bytes()
            )
            .is_err());
        }
        for length in ["3, 3", "+3", "-3", "3 0", "18446744073709551616", "0x03"] {
            assert!(response(
                format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\nabc").as_bytes()
            )
            .is_err());
        }
        for chunk in ["1;bad", "10000000000000000000000001", " 1", "+1", "0x1"] {
            assert!(response(format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{chunk}\r\na\r\n0\r\n\r\n").as_bytes()).is_err());
        }
        assert!(response(
            b"HTTP/1.1 302 Found\r\nLocation: /a\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n"
        )
        .is_err());
    }
    #[test]
    fn irregular_fragments_never_reserve_above_the_payload_limit() {
        let mut d = Decoder::new(8192);
        d.push(b"HTTP/1.1 200 OK\r\nContent-Length: 8192\r\n\r\n")
            .unwrap();
        for n in [3500, 3500, 1192] {
            d.push(&vec![0; n]).unwrap();
            assert!(d.response.body.capacity() <= 8192);
        }
        assert_eq!(d.finish().unwrap().body.len(), 8192);
    }
    #[test]
    fn reject_declarations_before_body_and_cap_chunk_count() {
        let mut d = Decoder::new(1024);
        assert_eq!(
            d.push(b"HTTP/1.1 200 OK\r\nContent-Length: 1025\r\n\r\n"),
            Err(Error::Limit)
        );
        let mut d = Decoder::new(1024);
        assert_eq!(
            d.push(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n401\r\n"),
            Err(Error::Limit)
        );
        let mut d = Decoder::new(1 << 20);
        d.push(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .unwrap();
        assert_eq!(d.push(&b"1\r\na\r\n".repeat(65537)), Err(Error::Limit));
    }
}
