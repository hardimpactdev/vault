//! A C ABI and approval queue around Bitwarden's official SSH agent.
//! No signing, key derivation, or encryption is implemented here.
use std::{collections::{HashMap, VecDeque}, ffi::{CStr, CString}, os::raw::c_char,
    path::PathBuf, sync::{Arc, Mutex}, time::{Duration, Instant}};
use serde::{Deserialize, Serialize};
use ssh_agent::{ApprovalError, ApprovalRequester, BitwardenSSHAgent, ConnectionContext, InMemoryEncryptedKeyStore, SSHKeyData, SignApprovalRequest};
use tokio::{runtime::Runtime, sync::oneshot};
use zeroize::Zeroize;

#[derive(Serialize)]
struct Request {
    id: u64,
    kind: &'static str,
    cipher_id: Option<String>,
    process: Option<String>,
    /// The connecting peer, so Vault can name the app that asks. Display only.
    pid: Option<u32>,
    audit_token: Option<[u8; 32]>,
    forwarding: bool,
    #[serde(skip)]
    deadline: Option<Instant>,
    remaining_ms: u64,
}
impl Request {
    fn new(kind: &'static str, cipher_id: Option<String>, connection: ConnectionContext) -> Self {
        Self { id: 0, deadline: None, remaining_ms: 60_000, kind, cipher_id, process: connection.process_name, pid: connection.pid,
            audit_token: connection.audit_token,
            forwarding: connection.session_bind.is_some_and(|s| s.is_forwarding) }
    }
}
struct Pending { sender: oneshot::Sender<bool>, deadline: Instant }
struct Queue {
    next_id: u64,
    events: VecDeque<Request>,
    pending: HashMap<u64, Pending>,
}
impl Queue {
    fn clear(&mut self) { self.events.clear(); self.pending.clear(); }
}
#[derive(Clone)]
struct Approver(Arc<Mutex<Queue>>);
impl Approver {
    async fn request(&self, mut request: Request) -> Result<bool, ApprovalError> {
        let (tx, rx) = oneshot::channel();
        let id;
        {
            let mut queue = self.0.lock().unwrap();
            if queue.pending.len() >= 8 { return Ok(false); }
            id = queue.next_id; queue.next_id += 1;
            request.id = id;
            request.deadline = Some(Instant::now() + Duration::from_secs(60));
            queue.pending.insert(id, Pending { sender: tx, deadline: request.deadline.unwrap() });
            queue.events.push_back(request);
        }
        let answer = tokio::time::timeout(Duration::from_secs(60), rx).await;
        let mut queue = self.0.lock().unwrap();
        queue.pending.remove(&id);
        queue.events.retain(|r| r.id != id);
        Ok(matches!(answer, Ok(Ok(true))))
    }
}
#[async_trait::async_trait]
impl ApprovalRequester for Approver {
    async fn request_list_approval(&self, connection: ConnectionContext) -> Result<bool, ApprovalError> {
        self.request(Request::new("unlock", None, connection)).await
    }
    async fn request_sign_approval(&self, request: SignApprovalRequest) -> Result<bool, ApprovalError> {
        self.request(Request::new("sign", request.cipher_id, request.sign_request.connection)).await
    }
}
struct Bridge {
    runtime: Runtime,
    agent: BitwardenSSHAgent<InMemoryEncryptedKeyStore, Approver>,
    queue: Arc<Mutex<Queue>>,
    path: PathBuf,
}
impl Bridge {
    fn start(path: PathBuf) -> Option<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().ok()?;
        let queue = Arc::new(Mutex::new(Queue { next_id: 1, events: VecDeque::new(), pending: HashMap::new() }));
        let mut agent = BitwardenSSHAgent::new(InMemoryEncryptedKeyStore::default(), Approver(queue.clone()));
        { let _enter = runtime.enter(); agent.start_at(&path).ok()?; }
        Some(Self { runtime, agent, queue, path })
    }
    fn lock(&self) {
        // Cancel pending approvals before clearing the official encrypted keystore.
        self.queue.lock().unwrap().clear();
        self.agent.clear_keys();
    }
    fn replace(&self, bytes: &[u8]) -> i32 {
        if bytes.len() > 4 * 1024 * 1024 { self.lock(); return -1; }
        let Ok(mut items) = serde_json::from_slice::<Vec<Key>>(bytes) else { self.lock(); return -1; };
        if items.len() > 256 { self.lock(); return -1; }
        let mut keys = Vec::new();
        let mut rejected = 0;
        for item in &mut items {
            match SSHKeyData::from_private_key_pem(&item.private_key, item.name.clone(), item.id.clone()) {
                Ok(key) => keys.push(key),
                Err(_) => rejected += 1,
            }
            item.private_key.zeroize();
        }
        if self.agent.replace(keys).is_err() { self.lock(); return -1; }
        rejected
    }
    fn poll(&self) -> Option<String> {
        let mut queue = self.queue.lock().unwrap();
        while let Some(mut request) = queue.events.pop_front() {
            request.remaining_ms = request.deadline.map_or(0, |d| d.saturating_duration_since(Instant::now()).as_millis() as u64);
            if request.remaining_ms > 0 && queue.pending.contains_key(&request.id) { return serde_json::to_string(&request).ok(); }
        }
        None
    }
    fn pending(&self, id: u64) -> bool {
        self.queue.lock().unwrap().pending.get(&id)
            .is_some_and(|p| Instant::now() < p.deadline && !p.sender.is_closed())
    }
    fn respond(&self, id: u64, allow: bool) -> bool {
        if let Some(pending) = self.queue.lock().unwrap().pending.remove(&id) {
            let current = Instant::now() < pending.deadline;
            return pending.sender.send(allow && current).is_ok() && current;
        }
        false
    }
}
impl Drop for Bridge {
    fn drop(&mut self) {
        self.lock();
        let _enter = self.runtime.enter();
        self.agent.stop();
        // Only the owner of a successfully bound private socket removes it.
        let _ = std::fs::remove_file(&self.path);
    }
}
#[derive(Deserialize)]
struct Key { id: String, name: String, private_key: String }
impl Drop for Key { fn drop(&mut self) { self.private_key.zeroize(); } }

// Handle functions are called serially by Swift's MainActor. The Rust runtime
// owns only the thread-safe agent and approval state, never the raw C handle.
#[no_mangle]
pub unsafe extern "C" fn vault_ssh_start(path: *const c_char) -> *mut std::ffi::c_void {
    if path.is_null() { return std::ptr::null_mut(); }
    let Ok(path) = CStr::from_ptr(path).to_str() else { return std::ptr::null_mut(); };
    Bridge::start(path.into()).map_or(std::ptr::null_mut(), |b| Box::into_raw(Box::new(b)).cast())
}
#[no_mangle]
pub unsafe extern "C" fn vault_ssh_stop(handle: *mut std::ffi::c_void) {
    if !handle.is_null() { drop(Box::from_raw(handle.cast::<Bridge>())); }
}
#[no_mangle]
pub unsafe extern "C" fn vault_ssh_lock(handle: *mut std::ffi::c_void) {
    if let Some(bridge) = handle.cast::<Bridge>().as_ref() { bridge.lock(); }
}
#[no_mangle]
pub unsafe extern "C" fn vault_ssh_replace(handle: *mut std::ffi::c_void, json: *const u8, length: usize) -> i32 {
    if json.is_null() || length > 4 * 1024 * 1024 { return -1; }
    handle.cast::<Bridge>().as_ref().map_or(-1, |b| b.replace(std::slice::from_raw_parts(json, length)))
}
#[no_mangle]
pub unsafe extern "C" fn vault_ssh_poll(handle: *mut std::ffi::c_void) -> *mut c_char {
    handle.cast::<Bridge>().as_ref().and_then(Bridge::poll).and_then(|s| CString::new(s).ok())
        .map_or(std::ptr::null_mut(), CString::into_raw)
}
#[no_mangle]
pub unsafe extern "C" fn vault_ssh_free_string(value: *mut c_char) {
    if !value.is_null() { drop(CString::from_raw(value)); }
}
#[no_mangle]
pub unsafe extern "C" fn vault_ssh_respond(handle: *mut std::ffi::c_void, request_id: u64, allow: i32) -> i32 {
    handle.cast::<Bridge>().as_ref().is_some_and(|b| b.respond(request_id, allow == 1)) as i32
}
#[no_mangle]
pub unsafe extern "C" fn vault_ssh_pending(handle: *mut std::ffi::c_void, request_id: u64) -> i32 {
    handle.cast::<Bridge>().as_ref().is_some_and(|b| b.pending(request_id)) as i32
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::fs::PermissionsExt, process::Command, sync::atomic::{AtomicUsize, Ordering}, time::Instant};
    static NEXT: AtomicUsize = AtomicUsize::new(1);
    fn agent() -> Bridge {
        let path = std::env::temp_dir().join(format!("vault-ssh-test-{}-{}.sock", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        Bridge::start(path).expect("test agent starts")
    }
    fn keys(algorithm: &str) -> Vec<u8> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(algorithm);
        serde_json::to_vec(&serde_json::json!([{"id":"public-fixture", "name":"Public test fixture", "private_key":std::fs::read_to_string(path).unwrap()}])).unwrap()
    }
    fn check(agent: &Bridge, algorithm: &str, allow: bool, lock_pending: bool) -> bool {
        let path = agent.path.clone();
        let public = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(format!("{algorithm}.pub"));
        let child = std::thread::spawn(move || Command::new("/usr/bin/ssh-add").env("SSH_AUTH_SOCK", path)
            .arg("-T").arg(public).output().unwrap().status.success());
        let deadline = Instant::now() + Duration::from_secs(12);
        let mut requested = false;
        while !child.is_finished() && Instant::now() < deadline {
            if let Some(value) = agent.poll() {
                let r: serde_json::Value = serde_json::from_str(&value).unwrap();
                assert_eq!(r["kind"], "sign"); requested = true;
                #[cfg(target_os = "macos")]
                {
                    let token: [u8; 32] = serde_json::from_value(r["audit_token"].clone()).unwrap();
                    assert_eq!(u32::from_ne_bytes(token[20..24].try_into().unwrap()), r["pid"]);
                }
                if lock_pending { agent.lock(); }
                agent.respond(r["id"].as_u64().unwrap(), allow);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(child.is_finished(), "test signing timeout");
        assert!(requested, "signing must request approval");
        child.join().unwrap()
    }
    #[test]
    fn openssh_verifies_official_agent_signatures() {
        for algorithm in ["ed25519", "rsa", "ecdsa"] {
            let agent = agent();
            assert_eq!(agent.replace(&keys(algorithm)), 0);
            assert!(check(&agent, algorithm, true, false));
            assert_eq!(std::fs::metadata(&agent.path).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }
    #[test]
    fn denial_and_lock_prevent_signing() {
        let agent = agent();
        assert_eq!(agent.replace(&keys("ed25519")), 0);
        assert!(!check(&agent, "ed25519", false, false));
        assert!(!check(&agent, "ed25519", true, true));
    }
    #[test]
    fn locked_agent_requests_unlock_and_can_cancel() {
        let agent = agent(); let path = agent.path.clone();
        let child = Command::new("/usr/bin/ssh-add").env("SSH_AUTH_SOCK", path).arg("-l")
            .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(value) = agent.poll() {
                let r: serde_json::Value = serde_json::from_str(&value).unwrap();
                assert_eq!(r["kind"], "unlock");
                // The unlock request names its peer, so Vault can show who asks.
                assert_eq!(r["pid"].as_u64(), Some(u64::from(child.id())));
                assert_eq!(r["process"], "ssh-add");
                agent.respond(r["id"].as_u64().unwrap(), false); break;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!child.wait_with_output().unwrap().status.success());
    }
    #[test]
    fn polling_keeps_the_original_deadline_for_queued_requests() {
        let agent = agent();
        let deadline = Instant::now() + Duration::from_millis(1500);
        let (sender, _receiver) = oneshot::channel();
        let mut queue = agent.queue.lock().unwrap();
        queue.pending.insert(99, Pending { sender, deadline });
        queue.events.push_back(Request { id: 99, kind: "unlock", cipher_id: None,
            process: None, pid: None, audit_token: None, forwarding: false, deadline: Some(deadline), remaining_ms: 60_000 });
        drop(queue);
        let value: serde_json::Value = serde_json::from_str(&agent.poll().unwrap()).unwrap();
        let remaining = value["remaining_ms"].as_u64().unwrap();
        assert!(remaining > 0 && remaining <= 1500);
        assert!(agent.pending(99));
        assert!(agent.respond(99, false));
    }
    #[test]
    fn expired_or_disconnected_requests_cannot_be_approved() {
        let agent = agent();
        let (sender, mut receiver) = oneshot::channel();
        agent.queue.lock().unwrap().pending.insert(100, Pending {
            sender, deadline: Instant::now() - Duration::from_millis(1)
        });
        assert!(!agent.pending(100));
        assert!(!agent.respond(100, true));
        assert_eq!(receiver.try_recv(), Ok(false));
        let (sender, receiver) = oneshot::channel();
        agent.queue.lock().unwrap().pending.insert(101, Pending {
            sender, deadline: Instant::now() + Duration::from_secs(60)
        });
        drop(receiver);
        assert!(!agent.pending(101));
        assert!(!agent.respond(101, true));
    }
    #[test]
    fn cannot_replace_running_socket_or_regular_file() {
        let agent = agent();
        assert!(Bridge::start(agent.path.clone()).is_none());
        let path = agent.path.with_extension("txt");
        std::fs::write(&path, b"keep").unwrap();
        assert!(Bridge::start(path.clone()).is_none());
        assert_eq!(std::fs::read(&path).unwrap(), b"keep");
        std::fs::remove_file(path).unwrap();
    }
}
