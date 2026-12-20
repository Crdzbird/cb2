//! A small HTTP server on this computer, for key lists.

use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::Value;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

#[derive(Debug)]
pub(super) struct Server {
    pub(super) address: String,
    pub(super) hits: AtomicUsize,
    pub(super) status: AtomicU16,
    pub(super) body: Mutex<String>,
}

impl Server {
    pub(super) async fn start(body: &Value) -> Arc<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = Arc::new(Self {
            address: format!("http://{}/keys", listener.local_addr().unwrap()),
            hits: AtomicUsize::new(0),
            status: AtomicU16::new(200),
            body: Mutex::new(body.to_string()),
        });
        let shared = Arc::clone(&server);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = [0; 4096];
                let _ = stream.read(&mut request).await;
                shared.hits.fetch_add(1, Ordering::Relaxed);
                let answer = shared.answer();
                let _ = stream.write_all(answer.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        server
    }

    fn answer(&self) -> String {
        let (status, body) = (self.status.load(Ordering::Relaxed), self.body.lock().unwrap().clone());
        let length = body.len();
        format!("HTTP/1.1 {status} X\r\nlocation: /keys\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n{body}")
    }

    pub(super) fn hits(&self) -> usize {
        self.hits.load(Ordering::Relaxed)
    }

    pub(super) fn say(&self, body: &Value) {
        *self.body.lock().unwrap() = body.to_string();
    }
}
