//! Exercise the edge protocol against a private, path-style S3 origin on loopback.

use super::*;
use axum::body::Bytes;
use axum::http::{Method, Uri};
use axum::response::{IntoResponse, Response};
use ed25519_dalek::SigningKey;
use jiff::Timestamp;
use pmev_cas::local_store::LocalStore;
use pmev_cas::packfile::{
    build_pack, sign_manifest, FileInput, FileKind, ModuleInput, ModuleLayout, PackSpec,
    BASE_WINDOW,
};
use pmev_cas::r2_fetcher::{FetchConfig, HttpFetcher};
use url::Url;

const ACCESS_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SECRET: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const PACKS: &str = "/private-test/packs/";
const CERTS: &str = "/private-test/certificates/";

const MODULE: &str = "Mathlib.Demo";

fn olean() -> Vec<u8> {
    let mut data = b"olean\x02\x01".to_vec();
    data.resize(80, 0);
    data.extend_from_slice(&BASE_WINDOW.start.to_le_bytes());
    data.resize(50_000, 9);
    data
}

struct Bucket {
    origin: String,
    objects: Mutex<HashMap<String, Bytes>>,
    reads: AtomicUsize,
}

impl Bucket {
    async fn serve() -> Arc<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bucket = Arc::new(Self {
            origin: format!("http://{}", listener.local_addr().unwrap()),
            objects: Mutex::default(),
            reads: AtomicUsize::new(0),
        });
        let app = Router::new()
            .fallback(Self::object)
            .with_state(bucket.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        bucket
    }

    // Re-sign the request as received, including the actual PUT headers. A GET
    // cannot use the PUT grant, nor can a PUT change the size or metadata.
    fn authorized(&self, method: &Method, uri: &Uri, headers: &HeaderMap) -> Option<()> {
        use rusty_s3::Method as S3;
        if headers.contains_key("authorization")
            || headers.get("host")?.to_str().ok()? != self.origin.strip_prefix("http://")?
        {
            return None;
        }
        let url = Url::parse(&format!("{}{uri}", self.origin)).ok()?;
        let query: HashMap<_, _> = url.query_pairs().collect();
        let date = query.get("X-Amz-Date")?.strip_suffix('Z')?;
        let issued = Timestamp::strptime("%Y%m%dT%H%M%S%z", format!("{date}+0000")).ok()?;
        let ttl: u64 = query.get("X-Amz-Expires")?.parse().ok()?;
        let elapsed = Timestamp::now().as_second() - issued.as_second();
        if !(1..=3600).contains(&ttl) || !(0..ttl as i64).contains(&elapsed) {
            return None;
        }
        let (method, signed) = match *method {
            Method::GET => (S3::Get, vec![]),
            Method::PUT if uri.path().starts_with(CERTS) => (
                S3::Put,
                vec![
                    (
                        "content-length",
                        headers.get("content-length")?.to_str().ok()?,
                    ),
                    (
                        KPROOF_UPLOAD_SHA256_HEADER,
                        headers.get(KPROOF_UPLOAD_SHA256_HEADER)?.to_str().ok()?,
                    ),
                ],
            ),
            _ => return None,
        };
        let unsigned = Url::parse(&format!("{}{}", self.origin, uri.path())).ok()?;
        let expected = rusty_s3::signing::sign(
            &issued,
            method,
            unsigned,
            ACCESS_ID,
            SECRET,
            None,
            "auto",
            ttl,
            std::iter::empty(),
            signed.into_iter(),
        );
        (url == expected).then_some(())
    }

    async fn object(
        State(bucket): State<Arc<Self>>,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
        bytes: Bytes,
    ) -> Response {
        if method == Method::GET {
            bucket.reads.fetch_add(1, Ordering::SeqCst);
        }
        if bucket.authorized(&method, &uri, &headers).is_none() {
            return StatusCode::FORBIDDEN.into_response();
        }
        let mut objects = bucket.objects.lock().unwrap();
        if method == Method::PUT {
            // S3 user metadata is a declaration. The center has to hash the body.
            objects.insert(uri.path().to_owned(), bytes);
            return StatusCode::OK.into_response();
        }
        match objects.get(uri.path()).cloned() {
            Some(bytes) => {
                if let Some(range) = headers.get("range") {
                    let Some((start, end)) = range
                        .to_str()
                        .ok()
                        .and_then(|s| s.strip_prefix("bytes="))
                        .and_then(|s| s.split_once('-'))
                        .and_then(|(s, e)| {
                            Some((s.parse::<usize>().ok()?, e.parse::<usize>().ok()?))
                        })
                        .filter(|(s, e)| s <= e && *e < bytes.len())
                    else {
                        return StatusCode::RANGE_NOT_SATISFIABLE.into_response();
                    };
                    return (
                        StatusCode::PARTIAL_CONTENT,
                        [(
                            "content-range",
                            format!("bytes {start}-{end}/{}", bytes.len()),
                        )],
                        bytes.slice(start..=end),
                    )
                        .into_response();
                }
                bytes.into_response()
            }
            // Deliberately echo the signed query to catch upstream error leakage.
            None => (StatusCode::NOT_FOUND, format!("provider-error {uri}")).into_response(),
        }
    }

    fn publish(&self, trust_path: &std::path::Path) -> Value {
        let key = SigningKey::from_bytes(&[24; 32]);
        let trust = json!({
            "version": 1,
            "base_keys": [hex::encode(key.verifying_key().to_bytes())],
            "base_threshold": 1,
            "extension_threshold": 1,
        });
        std::fs::write(trust_path, trust.to_string()).unwrap();
        let data = olean();
        let spec = PackSpec {
            pack_id: "private",
            toolchain: TOOLCHAIN,
            epoch: 1,
            zstd_level: 3,
        };
        let module = ModuleInput {
            name: MODULE,
            layout: ModuleLayout::Plain,
            files: vec![FileInput {
                kind: FileKind::Olean,
                data: &data,
            }],
        };
        let built = build_pack(&spec, &[module], None).unwrap();
        let manifest = sign_manifest(&built.manifest, &[key]).unwrap();
        let mut objects = self.objects.lock().unwrap();
        let mut publish = |name: &str, bytes: Vec<u8>| {
            let path = format!("{PACKS}{name}");
            objects.insert(path.clone(), bytes.into());
            format!("{}{path}", self.origin)
        };
        let mut pack = common::unused_pack();
        pack["pack_id"] = spec.pack_id.into();
        pack["bao_root"] = built.outboard.root().to_hex().to_string().into();
        pack["size"] = built.lcas.len().into();
        pack["manifest_size"] = manifest.len().into();
        pack["r2_url"] = publish("base.lcas", built.lcas).into();
        pack["manifest_url"] = publish("base.ltoc", manifest).into();
        pack["outboard_url"] = publish("base.obao", built.outboard.encode()).into();
        pack
    }

    async fn rig(&self, ttl: u64, private_pack: bool) -> (Rig, Arc<Bell>) {
        self.rig_in(Arc::new(TempDir::new().unwrap()), ttl, private_pack)
            .await
    }

    async fn rig_in(&self, dir: Arc<TempDir>, ttl: u64, private_pack: bool) -> (Rig, Arc<Bell>) {
        let trust_path = dir.path().join("trust.json");
        let pack = if private_pack {
            self.publish(&trust_path)
        } else {
            common::unused_pack()
        };
        let mut vars = common::edge_vars(dir.path(), "http://127.0.0.1:9", &pack);
        for (key, value) in [
            ("ENDPOINT", self.origin.as_str()),
            ("BUCKET", "private-test"),
            ("PACK_PREFIX", "packs"),
            ("CERT_PREFIX", "certificates"),
            ("ACCESS_KEY_ID", ACCESS_ID),
            ("SECRET_ACCESS_KEY", SECRET),
            ("UPLOADS_ENABLED", "1"),
            ("TTL_SECS", &ttl.to_string()),
        ] {
            vars.insert(format!("PM_VERIFY_R2_{key}"), value.to_owned());
        }
        if private_pack {
            vars.insert("PM_VERIFY_R2_PACK_IDS".into(), "private".into());
            vars.insert(
                "PM_VERIFY_EDGE_PACK_TRUST_ROOT".into(),
                trust_path.to_str().unwrap().to_owned(),
            );
        }
        let config = config(&vars).edge.unwrap();
        let bell = Arc::new(Bell(AtomicUsize::new(0)));
        let hooks = EdgeHooks {
            review: Some(bell.clone()),
            ..EdgeHooks::default()
        };
        let rig = rig_in(dir, hooks, |edge| {
            edge.r2 = config.r2;
            edge.pack_trust = config.pack_trust;
            edge.environments = config.environments;
        })
        .await;
        (rig, bell)
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }
}

fn public_text(text: &str) {
    for sensitive in [
        "pmt_",
        "X-Amz-",
        ACCESS_ID,
        SECRET,
        RECEIPT,
        "provider-error",
    ] {
        assert!(!text.contains(sensitive), "sensitive data leaked");
    }
}

async fn post_private(
    node: &Node<'_>,
    path: &str,
    request: &impl EdgeMessage,
) -> reqwest::Response {
    let mut post = node.post(path);
    if path == PATH_CLAIM {
        post = post.header(HEADER_PRIVATE_PACKS, PRIVATE_PACKS_R2_GET_V1);
    }
    let reply = post
        .header("content-type", "application/json")
        .body(request.encode().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), 200);
    assert_eq!(reply.headers()["cache-control"], "no-store");
    reply
}

async fn claim(node: &Node<'_>, capability: &str, advertised: bool) -> ClaimAssignment {
    let request = claim_request(&node.worker_id, 5, capability);
    let reply = post_private(node, PATH_CLAIM, &request).await;
    assert_eq!(
        reply
            .headers()
            .get(HEADER_KPROOF_UPLOAD)
            .map(|v| v.to_str().unwrap()),
        advertised.then_some(KPROOF_UPLOAD_R2_PUT_V1),
    );
    ClaimAssignment::decode(&reply.bytes().await.unwrap()).unwrap()
}

fn ticket(
    node: &Node<'_>,
    lease: &LeaseRef,
    plain: &[u8],
    encoded: &[u8],
    encoding: BlobEncoding,
) -> KproofUploadTicketRequest {
    let EdgeResult::KproofUploaded(kproof) = uploaded(plain, encoded, encoding) else {
        unreachable!()
    };
    KproofUploadTicketRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: node.worker_id.clone(),
        lease: lease.clone(),
        kproof,
        encoded_sha256: sha(encoded),
    }
}

async fn grant(node: &Node<'_>, request: &KproofUploadTicketRequest) -> KproofUploadTicketResponse {
    let response = post_private(node, PATH_KPROOF_UPLOAD_TICKET, request).await;
    let grant = KproofUploadTicketResponse::decode(&response.bytes().await.unwrap()).unwrap();
    assert!(Url::parse(&grant.put_url)
        .unwrap()
        .path()
        .starts_with(CERTS));
    assert!(!grant.put_url.contains(SECRET));
    assert!(!grant.put_url.contains(&node.token));
    assert!(!grant.put_url.contains(&node.worker_id));
    assert!(!grant.put_url.contains(&request.lease.request_id));
    assert!(!grant.put_url.contains(&request.lease.lease_id));
    public_text(&format!("{grant:?}"));
    grant
}

fn completion(
    request: &KproofUploadTicketRequest,
    grant: &KproofUploadTicketResponse,
) -> KproofUploadCompleteRequest {
    KproofUploadCompleteRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        submit: submission(
            &request.worker_id,
            &request.lease,
            EdgeResult::KproofUploaded(request.kproof.clone()),
        ),
        upload_id: grant.upload_id.clone(),
        encoded_sha256: request.encoded_sha256.clone(),
    }
}

async fn put(
    rig: &Rig,
    grant: &KproofUploadTicketResponse,
    bytes: &[u8],
    digest: &str,
) -> StatusCode {
    rig.http
        .put(&grant.put_url)
        .header(KPROOF_UPLOAD_SHA256_HEADER, digest)
        .body(bytes.to_vec())
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .unwrap()
        .status()
}

async fn complete(node: &Node<'_>, request: &KproofUploadCompleteRequest) -> Answer {
    let answer = node.json(PATH_KPROOF_UPLOAD_COMPLETE, request).await;
    public_text(std::str::from_utf8(&answer.1).unwrap());
    answer
}

include!("r2/cases.rs");
