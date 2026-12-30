use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Sends what `pm-service/src/verifier/client.rs` sends.
pub struct Host {
    http: reqwest::Client,
    base: String,
    token: String,
}

impl Host {
    pub fn new(address: SocketAddr, token: &str) -> Self {
        Self {
            http: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap(),
            base: format!("http://{address}"),
            token: token.to_owned(),
        }
    }

    /// Status and raw body. The Host reads at most 262144 bytes.
    pub async fn post_bytes(&self, path: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
        let response = self
            .http
            .post(format!("{}{path}", self.base))
            .bearer_auth(&self.token)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let bytes = response.bytes().await.unwrap().to_vec();
        assert!(bytes.len() < 262_144);
        (status, bytes)
    }

    pub async fn post(&self, path: &str, body: &Value) -> (u16, Value) {
        let (status, bytes) = self.post_bytes(path, body.to_string().into_bytes()).await;
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    pub async fn get(&self, path: &str) -> (u16, String) {
        let response = self
            .http
            .get(format!("{}{path}", self.base))
            .bearer_auth(&self.token)
            .send()
            .await
            .unwrap();
        (response.status().as_u16(), response.text().await.unwrap())
    }

    pub async fn enqueue(&self, payload: &Value) -> (u16, Value) {
        self.post("/v1/enqueue-lean", payload).await
    }

    pub async fn status(&self, request_id: &str) -> (u16, Value) {
        self.post("/v1/status", &json!({ "request_id": request_id }))
            .await
    }
}

pub fn error(code: &str) -> Value {
    json!({ "error": code })
}

/// `VerifierLeanPayload` as the Host serializes it.
pub fn payload(request_id: &str) -> Value {
    payload_for(
        request_id,
        "lean4:l1",
        "env-v1",
        "theorem Demo.ok : True := trivial\n",
    )
}

pub fn payload_for(request_id: &str, capability: &str, environment: &str, source: &str) -> Value {
    json!({
        "request": {
            "schema_version": 1,
            "request_id": request_id,
            "project_id": "project-1",
            "bench_id": "lean4",
            "manifest_version": "m1",
            "work_id": "work-1",
            "work_version": 1,
            "delivery_id": "delivery-1",
            "capability": capability,
            "environment_id": environment,
            "content_sha256": hex::encode(Sha256::digest(source.as_bytes())),
        },
        "source": source,
        "signatures": ["theorem Demo.ok : True"],
        "allowed_imports": [],
        "submitter_member_id": "member-submitter",
    })
}

pub fn axioms_payload(request_id: &str) -> Value {
    let source = "theorem Demo.ok : True := trivial\n";
    let mut body = payload_for(request_id, "lean4:axioms", "env-ax", source);
    body["target_module"] = json!("Demo.ok");
    body
}

/// What the Host checks before it believes a receipt, without our signer.
pub fn mac_is_valid(key: &str, signed: &Value) -> bool {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).unwrap();
    mac.update(b"pm-verifier-v1\n");
    mac.update(signed["payload"].as_str().unwrap().as_bytes());
    hex::encode(mac.finalize().into_bytes()) == signed["mac"].as_str().unwrap()
}

/// Write bytes as they are and return everything until the server closes.
pub async fn raw(address: SocketAddr, bytes: &[u8]) -> String {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(bytes).await.unwrap();
    read_all(&mut stream).await
}

/// A reset after the answer is not an error: the server closes without reading on.
pub async fn read_all(stream: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let mut chunk = [0; 4096];
    let read = async {
        while let Ok(n @ 1..) = stream.read(&mut chunk).await {
            out.extend_from_slice(&chunk[..n]);
        }
    };
    tokio::time::timeout(Duration::from_secs(15), read)
        .await
        .expect("the server keeps the connection open");
    String::from_utf8(out).unwrap()
}
