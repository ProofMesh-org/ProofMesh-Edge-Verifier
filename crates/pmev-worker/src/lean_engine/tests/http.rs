//! 为依赖包和信任根轮转测试提供本地 HTTP 服务。

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

/// 按路径提供静态内容，支持 `Range`。
pub(super) fn serve_files(files: BTreeMap<&'static str, Vec<u8>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let files = Arc::new(files);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let files = Arc::clone(&files);
            thread::spawn(move || serve_one(stream.unwrap(), &files));
        }
    });
    base
}

fn serve_one(mut stream: TcpStream, files: &BTreeMap<&'static str, Vec<u8>>) {
    let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
    let Some(Ok(first)) = lines.next() else {
        return;
    };
    let mut range = None;
    for line in lines
        .map_while(Result::ok)
        .take_while(|line| !line.is_empty())
    {
        assert!(!line.to_ascii_lowercase().starts_with("authorization:"));
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("range: bytes=") {
            let (from, to) = value.split_once('-').unwrap();
            range = Some((from.parse::<usize>().unwrap(), to.parse::<usize>().unwrap()));
        }
    }
    let path = first.split(' ').nth(1).unwrap_or_default();
    let (head, body) = match (files.get(path), range) {
        (None, _) if path == "/manifest?X-Amz-Signature=denied" => {
            ("403 Forbidden\r\n".to_owned(), &[][..])
        }
        (None, _) => ("404 Not Found\r\n".to_owned(), &[][..]),
        (Some(body), None) => ("200 OK\r\n".to_owned(), &body[..]),
        (Some(body), Some((from, to))) => (
            format!(
                "206 Partial Content\r\nContent-Range: bytes {from}-{to}/{}\r\n",
                body.len()
            ),
            &body[from..=to],
        ),
    };
    let head = format!(
        "HTTP/1.1 {head}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(&[head.as_bytes(), body].concat());
}

/// 可动态切换是否提供文件的本地 HTTP 服务，用于模拟轮转文档先被扣留（404）后恢复。
pub(super) fn serve_dynamic(
    handler: impl Fn(&str) -> Option<Vec<u8>> + Send + Sync + 'static,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let handler = Arc::new(handler);
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let handler = Arc::clone(&handler);
            thread::spawn(move || {
                let mut stream = stream;
                let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
                let Some(Ok(first)) = lines.next() else {
                    return;
                };
                for line in lines.map_while(Result::ok) {
                    if line.is_empty() {
                        break;
                    }
                }
                let path = first.split(' ').nth(1).unwrap_or_default();
                let (status, body) = match handler(path) {
                    Some(bytes) => ("200 OK", bytes),
                    None => ("404 Not Found", Vec::new()),
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(&[head.as_bytes(), &body].concat());
            });
        }
    });
    base
}
