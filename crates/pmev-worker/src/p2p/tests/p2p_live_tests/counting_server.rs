use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

pub(super) struct CountingServer {
    pub(super) base_url: String,
    lcas_hits: Arc<AtomicUsize>,
}

impl CountingServer {
    pub(super) fn start(files: BTreeMap<String, Vec<u8>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let files = Arc::new(files);
        let lcas_hits = Arc::new(AtomicUsize::new(0));
        let hits = Arc::clone(&lcas_hits);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let files = Arc::clone(&files);
                let hits = Arc::clone(&hits);
                thread::spawn(move || serve_one(stream, &files, &hits));
            }
        });
        Self {
            base_url,
            lcas_hits,
        }
    }

    pub(super) fn lcas_hits(&self) -> usize {
        self.lcas_hits.load(Ordering::SeqCst)
    }
}

fn serve_one(mut stream: TcpStream, files: &BTreeMap<String, Vec<u8>>, lcas_hits: &AtomicUsize) {
    let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
    let Some(Ok(first)) = lines.next() else {
        return;
    };
    let mut range = None;
    for line in lines
        .map_while(Result::ok)
        .take_while(|line| !line.is_empty())
    {
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("range: bytes=") {
            if let Some((from, to)) = value.split_once('-') {
                if let (Ok(from), Ok(to)) = (from.parse::<usize>(), to.parse::<usize>()) {
                    range = Some((from, to));
                }
            }
        }
    }
    let path = first.split(' ').nth(1).unwrap_or_default();
    if path == "/p.lcas" {
        lcas_hits.fetch_add(1, Ordering::SeqCst);
    }
    let (head, body) = match (files.get(path), range) {
        (None, _) => ("404 Not Found\r\n".to_owned(), &[][..]),
        (Some(body), None) => ("200 OK\r\n".to_owned(), &body[..]),
        (Some(body), Some((from, to))) if from <= to && to < body.len() => (
            format!(
                "206 Partial Content\r\nContent-Range: bytes {from}-{to}/{}\r\n",
                body.len()
            ),
            &body[from..=to],
        ),
        _ => ("416 Range Not Satisfiable\r\n".to_owned(), &[][..]),
    };
    let head = format!(
        "HTTP/1.1 {head}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(&[head.as_bytes(), body].concat());
}
