//! 回环发布服务器。

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone)]
pub(super) struct Reply {
    status: u16,
    headers: String,
    body: Vec<u8>,
    /// 为真时不发 Content-Length，只靠断开连接结束。
    unsized_body: bool,
    /// 支持断点续传。
    pub(super) ranges: bool,
    /// 每次最多发这么多字节就断开。
    pub(super) cut: usize,
}

#[derive(Clone)]
pub(super) struct Server {
    pub(super) base: String,
    routes: Arc<Mutex<HashMap<String, Reply>>>,
    hits: Arc<Mutex<Vec<String>>>,
    /// 每次请求的起点。
    offsets: Arc<Mutex<Vec<(String, usize)>>>,
}

impl Server {
    /// WSL 镜像网络下，系统分配的端口偶尔已被 Windows 程序占用：绑定照样成功，连接却交给那个程序。
    pub(super) fn start() -> Self {
        let mut servers = (0..20).map(|_| Self::listen());
        servers.find(Self::is_reachable).expect("no usable port")
    }

    /// 发一个请求，看是不是由自己收到。
    fn is_reachable(&self) -> bool {
        let mut stream = TcpStream::connect(self.base.trim_start_matches("http://")).unwrap();
        let timeout = Some(Duration::from_secs(5));
        stream.set_read_timeout(timeout).unwrap();
        let _ = stream.write_all(b"GET /ready HTTP/1.1\r\n\r\n");
        let _ = stream.read_to_end(&mut Vec::new());
        self.hits("/ready") == 1
    }

    fn listen() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = Self {
            base: format!("http://{}", listener.local_addr().unwrap()),
            routes: Arc::default(),
            hits: Arc::default(),
            offsets: Arc::default(),
        };
        let handle = server.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let handle = handle.clone();
                std::thread::spawn(move || handle.serve(stream));
            }
        });
        server
    }

    fn serve(&self, mut stream: TcpStream) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let path = line.split(' ').nth(1).unwrap_or_default().to_owned();
        let mut offset = None;
        loop {
            line.clear();
            if reader.read_line(&mut line).unwrap_or(0) <= 2 {
                break;
            }
            let lower = line.to_ascii_lowercase();
            if let Some(range) = lower.trim().strip_prefix("range: bytes=") {
                offset = Some(range.trim_end_matches('-').parse::<usize>().unwrap());
            }
        }
        self.hits.lock().unwrap().push(path.clone());
        let reply = self.routes.lock().unwrap().get(&path).cloned();
        let reply = reply.unwrap_or(Reply {
            status: 404,
            headers: String::new(),
            body: Vec::new(),
            unsized_body: false,
            ranges: false,
            cut: usize::MAX,
        });
        let mut reply = reply;
        if let Some(offset) = offset {
            self.offsets.lock().unwrap().push((path.clone(), offset));
            if reply.ranges {
                let total = reply.body.len();
                reply.status = 206;
                reply.headers = format!("Content-Range: bytes {offset}-{}/{total}\r\n", total - 1);
                reply.body = reply.body.split_off(offset.min(total));
            }
        }
        let mut head = format!("HTTP/1.1 {} X\r\nConnection: close\r\n", reply.status);
        head += &reply.headers;
        if !reply.unsized_body {
            head += &format!("Content-Length: {}\r\n", reply.body.len());
        }
        // 客户端可能因超限提前断开，写失败是预期情况。
        let _ = stream.write_all(format!("{head}\r\n").as_bytes());
        let _ = stream.write_all(&reply.body[..reply.body.len().min(reply.cut)]);
    }

    pub(super) fn put(&self, path: &str, body: Vec<u8>) {
        self.reply(path, 200, "", body, false);
        self.edit(path, |reply| reply.ranges = true);
    }

    pub(super) fn edit(&self, path: &str, change: impl FnOnce(&mut Reply)) {
        change(self.routes.lock().unwrap().get_mut(path).unwrap());
    }

    pub(super) fn offsets(&self, path: &str) -> Vec<usize> {
        let offsets = self.offsets.lock().unwrap();
        let matching = offsets.iter().filter(|(hit, _)| hit == path);
        matching.map(|(_, offset)| *offset).collect()
    }

    pub(super) fn reply(
        &self,
        path: &str,
        status: u16,
        headers: &str,
        body: Vec<u8>,
        unsized_body: bool,
    ) {
        self.routes.lock().unwrap().insert(
            path.into(),
            Reply {
                status,
                headers: headers.into(),
                body,
                unsized_body,
                ranges: false,
                cut: usize::MAX,
            },
        );
    }

    pub(super) fn hits(&self, path: &str) -> usize {
        self.hits
            .lock()
            .unwrap()
            .iter()
            .filter(|hit| *hit == path)
            .count()
    }
}
