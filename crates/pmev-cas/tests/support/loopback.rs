//! Loopback object storage for the fetcher and publication tests.
use std::io::{self, BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::ops::Range;
use std::sync::{Arc, Mutex};

pub(crate) struct Request {
    pub(crate) path: String,
    pub(crate) range: Option<Range<u64>>,
    /// 从 0 开始的请求序号。
    pub(crate) index: usize,
}

/// 原样写给客户端的响应字节，写完即断开。
pub(crate) struct Reply(Vec<u8>);

pub(crate) fn reply(status: u16, headers: &[(&str, String)], body: &[u8]) -> Reply {
    let mut out = format!("HTTP/1.1 {status} X\r\nConnection: close\r\n");
    for (name, value) in headers {
        out += &format!("{name}: {value}\r\n");
    }
    let mut out = (out + "\r\n").into_bytes();
    out.extend_from_slice(body);
    Reply(out)
}

pub(crate) fn sized(status: u16, body: &[u8]) -> Reply {
    reply(status, &[("Content-Length", body.len().to_string())], body)
}

/// 行为正确的对象存储。
pub(crate) fn serve(data: &[u8], request: &Request) -> Reply {
    serve_cut(data, request, usize::MAX)
}

/// 声明完整长度，但只发前 `cut` 字节就断开。
pub(crate) fn serve_cut(data: &[u8], request: &Request, cut: usize) -> Reply {
    let (status, range) = match &request.range {
        Some(range) => (206, range.clone()),
        None => (200, 0..data.len() as u64),
    };
    let body = &data[range.start as usize..range.end as usize];
    let mut headers = vec![("Content-Length", body.len().to_string())];
    if status == 206 {
        let value = format!("bytes {}-{}/{}", range.start, range.end - 1, data.len());
        headers.push(("Content-Range", value));
    }
    reply(status, &headers, &body[..body.len().min(cut)])
}

type Log = Mutex<Vec<(String, Option<Range<u64>>)>>;

pub(crate) struct Server {
    pub(crate) base: String,
    pub(crate) log: Arc<Log>,
}

impl Server {
    pub(crate) fn start(handler: impl Fn(&Request) -> Reply + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let log = Arc::new(Mutex::new(Vec::new()));
        let shared = log.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                // 客户端可能提前断开，写失败不算测试失败。
                let _ = answer(stream, &shared, &handler);
            }
        });
        Self { base, log }
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    pub(crate) fn ranges(&self) -> Vec<Range<u64>> {
        let log = self.log.lock().unwrap();
        log.iter().filter_map(|(_, range)| range.clone()).collect()
    }

    pub(crate) fn count(&self) -> usize {
        self.log.lock().unwrap().len()
    }
}

fn answer(mut stream: TcpStream, log: &Log, handler: &dyn Fn(&Request) -> Reply) -> io::Result<()> {
    let mut lines = BufReader::new(stream.try_clone()?).lines();
    let first = lines.next().ok_or(io::ErrorKind::UnexpectedEof)??;
    let path = first.split(' ').nth(1).unwrap_or_default().to_owned();
    let mut range = None;
    for line in lines {
        let line = line?.to_ascii_lowercase();
        if line.is_empty() {
            break;
        }
        if let Some(value) = line.strip_prefix("range: bytes=") {
            let (start, end) = value.split_once('-').unwrap();
            range = Some(start.parse().unwrap()..end.parse::<u64>().unwrap() + 1);
        }
    }
    let index = {
        let mut log = log.lock().unwrap();
        log.push((path.clone(), range.clone()));
        log.len() - 1
    };
    let Reply(bytes) = handler(&Request { path, range, index });
    stream.write_all(&bytes)
}
