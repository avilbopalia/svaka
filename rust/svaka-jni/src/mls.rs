//! Single-entry MLS JNI dispatcher. Raw Kotlin external method is private and
//! validated by `SvakaMlsBridge`; only bounded byte arrays cross this boundary.
//! Handles are random 64-bit IDs stored in a registry, never raw pointers.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};

use jni::objects::{JByteArray, JClass};
use jni::sys::{jbyteArray, jint, jlong};
use jni::JNIEnv;
use svaka_core::mls::{
    ArtifactKind, DecodedMessage, GroupMeta, MlsClient, OutboundArtifact, StagedOutcome,
};
use svaka_core::CoreError;
use zeroize::{Zeroize, Zeroizing};

use crate::handle::Registry;

const MAX_ARGS_BYTES: usize = 4 * 1024 * 1024 + 1024;

static REGISTRY: LazyLock<Registry<Arc<Mutex<MlsClient>>>> = LazyLock::new(Registry::new);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn copy(env: &mut JNIEnv, arr: &JByteArray, max: usize) -> Result<Vec<u8>, &'static str> {
    crate::copy_byte_array(env, arr, max)
}

fn status_err(code: u16, msg: &str) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(7 + msg.len()));
    out.push(1u8);
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    out.extend_from_slice(msg.as_bytes());
    out
}

fn map_err(e: CoreError) -> Zeroizing<Vec<u8>> {
    match e {
        CoreError::InvalidInput(m) => status_err(4001, m),
        CoreError::StagedNotFound => status_err(4002, "staged transaction not found"),
        CoreError::AuthenticationFailed => status_err(4003, "authentication failed"),
        CoreError::Internal => status_err(3009, "internal error"),
    }
}

struct W(Zeroizing<Vec<u8>>);
impl W {
    fn new() -> Self {
        Self(Zeroizing::new(Vec::new()))
    }
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.0.extend_from_slice(b);
    }
    fn opt_u64(&mut self, v: Option<u64>) {
        match v {
            Some(x) => {
                self.u8(1);
                self.u64(x);
            }
            None => self.u8(0),
        }
    }
    fn opt_32(&mut self, v: Option<[u8; 32]>) {
        match v {
            Some(x) => {
                self.u8(1);
                self.0.extend_from_slice(&x);
            }
            None => self.u8(0),
        }
    }
    fn opt_bytes(&mut self, v: Option<&[u8]>) {
        match v {
            Some(x) => {
                self.u8(1);
                self.bytes(x);
            }
            None => self.u8(0),
        }
    }
}

struct R<'a>(&'a [u8], usize);
impl<'a> R<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self(b, 0)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let end = self.1.checked_add(n).ok_or("length overflow")?;
        if end > self.0.len() {
            return Err("truncated request");
        }
        let s = &self.0[self.1..end];
        self.1 = end;
        Ok(s)
    }
    fn u32(&mut self) -> Result<u32, &'static str> {
        let bytes: [u8; 4] = self.take(4)?.try_into().map_err(|_| "truncated request")?;
        Ok(u32::from_be_bytes(bytes))
    }
    fn u64(&mut self) -> Result<u64, &'static str> {
        let bytes: [u8; 8] = self.take(8)?.try_into().map_err(|_| "truncated request")?;
        Ok(u64::from_be_bytes(bytes))
    }
    fn bytes(&mut self) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        let n = self.u32()? as usize;
        if n > MAX_ARGS_BYTES {
            return Err("field exceeds cap");
        }
        Ok(Zeroizing::new(self.take(n)?.to_vec()))
    }
    fn string_list(&mut self) -> Result<Vec<Vec<u8>>, &'static str> {
        let n = self.u32()? as usize;
        if n > 64 {
            return Err("list exceeds cap");
        }
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            let mut item = self.bytes()?;
            v.push(std::mem::take(&mut *item));
        }
        Ok(v)
    }
    fn done(&self) -> bool {
        self.1 == self.0.len()
    }
}

fn encode_outcome(o: &StagedOutcome) -> Zeroizing<Vec<u8>> {
    let mut w = W::new();
    w.u8(0);
    w.u64(o.token);
    w.bytes(&o.group_id);
    w.bytes(&o.conversation_id);
    w.u8(o.new_group as u8);
    w.u64(o.base_storage_version);
    w.u64(o.next_storage_version);
    w.u64(o.epoch);
    w.opt_u64(o.commit_seq);
    w.opt_32(o.commit_hash);
    w.u32(o.before_device_ids.len() as u32);
    for d in &o.before_device_ids {
        w.bytes(d);
    }
    w.u32(o.after_device_ids.len() as u32);
    for d in &o.after_device_ids {
        w.bytes(d);
    }
    w.u32(o.decoded.len() as u32);
    for d in &o.decoded {
        let DecodedMessage {
            group_id,
            sender_leaf_index,
            sender_device_id,
            plaintext,
            ciphertext_hash,
        } = d;
        w.bytes(group_id);
        w.u32(*sender_leaf_index);
        w.bytes(sender_device_id);
        w.bytes(plaintext);
        w.0.extend_from_slice(ciphertext_hash);
    }
    w.u32(o.artifacts.len() as u32);
    for a in &o.artifacts {
        let OutboundArtifact {
            kind,
            wire_bytes,
            target_device_ids,
        } = a;
        w.u8(match kind {
            ArtifactKind::Commit => 1,
            ArtifactKind::Welcome => 2,
            ArtifactKind::Proposal => 3,
            ArtifactKind::Application => 4,
            ArtifactKind::ExternalCommit => 5,
        });
        w.bytes(wire_bytes);
        w.u32(target_device_ids.len() as u32);
        for t in target_device_ids {
            w.bytes(t);
        }
    }
    w.bytes(&o.state_payload);
    w.u32(o.consumed_key_package_hashes.len() as u32);
    for h in &o.consumed_key_package_hashes {
        w.bytes(h);
    }
    w.u8(o.local_commit_merged as u8);
    w.opt_32(o.self_commit_ciphertext_hash);
    w.opt_bytes(o.self_commit_wire_bytes.as_deref());
    w.0
}

fn encode_meta(m: &GroupMeta) -> Zeroizing<Vec<u8>> {
    let mut w = W::new();
    w.u8(0);
    w.bytes(&m.group_id);
    w.u64(m.epoch);
    w.u64(m.storage_version);
    w.u64(m.last_commit_seq);
    w.0.extend_from_slice(&m.last_commit_hash);
    w.u32(m.leaf_device_ids.len() as u32);
    for d in &m.leaf_device_ids {
        w.bytes(d);
    }
    w.0
}

fn encode_list(list: &[Vec<u8>]) -> Zeroizing<Vec<u8>> {
    let mut w = W::new();
    w.u8(0);
    w.u32(list.len() as u32);
    for x in list {
        w.bytes(x);
    }
    w.0
}

fn encode_bytes(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut w = W::new();
    w.u8(0);
    w.bytes(bytes);
    w.0
}

fn dispatch(handle: u64, opcode: u32, args: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut r = R::new(args);
    if opcode == 1 {
        // CREATE_CLIENT
        let device = match r.bytes() {
            Ok(v) => v,
            Err(e) => return status_err(4001, e),
        };
        let state = match r.bytes() {
            Ok(v) => v,
            Err(e) => return status_err(4001, e),
        };
        if !r.done() || handle != 0 {
            return status_err(4001, "invalid create request");
        }
        let initial = if state.is_empty() {
            None
        } else {
            Some(state.as_slice())
        };
        let client_res = MlsClient::new(&device, initial);
        drop(device);
        drop(state);
        let client = match client_res {
            Ok(c) => c,
            Err(e) => return map_err(e),
        };
        let id = match REGISTRY.insert(Arc::new(Mutex::new(client))) {
            Ok(id) => id,
            Err(e) => return status_err(4001, e),
        };
        let mut w = W::new();
        w.u8(0);
        w.u64(id);
        return w.0;
    }
    if handle == 0 {
        return status_err(4001, "null handle");
    }
    let entry = match REGISTRY.with_mut(handle, |e| e.clone()) {
        Some(e) => e,
        None => return status_err(4004, "unknown handle"),
    };
    if opcode == 2 {
        // CLOSE_CLIENT
        if !r.done() {
            return status_err(4001, "trailing request bytes");
        }
        REGISTRY.remove(handle);
        return Zeroizing::new(vec![0u8]);
    }
    let mut client = lock(&entry);
    macro_rules! req {
        ($e:expr) => {
            match $e {
                Ok(v) => v,
                Err(e) => return status_err(4001, e),
            }
        };
    }
    macro_rules! encode_and_wipe_outcome {
        ($res:expr) => {
            match $res {
                Ok(mut o) => {
                    let encoded = encode_outcome(&o);
                    o.zeroize();
                    encoded
                }
                Err(e) => map_err(e),
            }
        };
    }
    match opcode {
        3 => {
            // GENERATE_KEY_PACKAGES
            let count = req!(r.u32()) as usize;
            if !r.done() {
                return status_err(4001, "trailing request bytes");
            }
            match client.generate_key_packages(count) {
                Ok((kps, last)) => {
                    let mut w = W::new();
                    w.u8(0);
                    w.u32(kps.len() as u32);
                    for k in kps {
                        w.bytes(&k);
                    }
                    w.bytes(&last);
                    w.0
                }
                Err(e) => map_err(e),
            }
        }
        4 => {
            // STAGE_CREATE_GROUP
            let group_id = req!(r.bytes());
            let conversation_id = req!(r.bytes());
            if !r.done() {
                return status_err(4001, "trailing request bytes");
            }
            encode_and_wipe_outcome!(client.stage_create_group(&group_id, &conversation_id))
        }
        5 => {
            // STAGE_JOIN_FROM_WELCOME
            let welcome = req!(r.bytes());
            let conversation_id = req!(r.bytes());
            if !r.done() {
                return status_err(4001, "trailing request bytes");
            }
            encode_and_wipe_outcome!(client.stage_join_from_welcome(&welcome, &conversation_id))
        }
        6 => {
            // STAGE_OUTGOING_APPLICATION
            let group_id = req!(r.bytes());
            let plaintext = req!(r.bytes());
            let conversation_id = req!(r.bytes());
            if !r.done() {
                return status_err(4001, "trailing request bytes");
            }
            encode_and_wipe_outcome!(client.stage_outgoing_application(
                &group_id,
                &plaintext,
                &conversation_id
            ))
        }
        7 => {
            // STAGE_PROCESS_INCOMING
            let group_id = req!(r.bytes());
            let wire = req!(r.bytes());
            let conversation_id = req!(r.bytes());
            if !r.done() {
                return status_err(4001, "trailing request bytes");
            }
            encode_and_wipe_outcome!(client.stage_process_incoming(
                &group_id,
                &wire,
                &conversation_id
            ))
        }
        8 => {
            // STAGE_ADD_MEMBERS
            let group_id = req!(r.bytes());
            let conversation_id = req!(r.bytes());
            let mut key_packages = req!(r.string_list());
            let mut expected_device_ids = req!(r.string_list());
            if key_packages.len() != expected_device_ids.len() {
                for kp in &mut key_packages { kp.zeroize(); }
                for id in &mut expected_device_ids { id.zeroize(); }
                return status_err(4001, "expectedDeviceIds count mismatch");
            }
            if !r.done() {
                for kp in &mut key_packages { kp.zeroize(); }
                for id in &mut expected_device_ids { id.zeroize(); }
                return status_err(4001, "trailing request bytes");
            }
            let res = client.stage_add_members(&group_id, &key_packages, &expected_device_ids, &conversation_id);
            for kp in &mut key_packages { kp.zeroize(); }
            for id in &mut expected_device_ids { id.zeroize(); }
            encode_and_wipe_outcome!(res)
        }
        9 => {
            // STAGE_REMOVE_DEVICES
            let group_id = req!(r.bytes());
            let conversation_id = req!(r.bytes());
            let mut devices = req!(r.string_list());
            if !r.done() {
                for d in &mut devices {
                    d.zeroize();
                }
                return status_err(4001, "trailing request bytes");
            }
            let res = client.stage_remove_devices(&group_id, &devices, &conversation_id);
            for d in &mut devices {
                d.zeroize();
            }
            encode_and_wipe_outcome!(res)
        }
        10 => {
            // STAGE_SELF_UPDATE
            let group_id = req!(r.bytes());
            let conversation_id = req!(r.bytes());
            if !r.done() {
                return status_err(4001, "trailing request bytes");
            }
            encode_and_wipe_outcome!(client.stage_self_update(&group_id, &conversation_id))
        }
        11 => {
            // COMMIT_STAGED
            let token = req!(r.u64());
            if !r.done() {
                return status_err(4001, "trailing request bytes");
            }
            match client.commit_staged(token) {
                Ok(m) => encode_meta(&m),
                Err(e) => map_err(e),
            }
        }
        12 => {
            // ABORT_STAGED
            let token = req!(r.u64());
            if !r.done() {
                return status_err(4001, "trailing request bytes");
            }
            client.abort_staged(token);
            Zeroizing::new(vec![0u8])
        }
        13 => {
            // RELOAD_GROUP
            let group_id = req!(r.bytes());
            let version = req!(r.u64());
            let payload = req!(r.bytes());
            if !r.done() {
                return status_err(4001, "trailing request bytes");
            }
            match client.reload_group_from_storage(&group_id, version, &payload) {
                Ok(m) => encode_meta(&m),
                Err(e) => map_err(e),
            }
        }
        14 => {
            // INSPECT_TREE_DEVICE_IDS
            let group_id = req!(r.bytes());
            if !r.done() {
                return status_err(4001, "trailing request bytes");
            }
            match client.inspect_tree_device_ids(&group_id) {
                Ok(l) => encode_list(&l),
                Err(e) => map_err(e),
            }
        }
        15 => {
            // CURRENT_GROUP_AUTHENTICATOR
            let group_id = req!(r.bytes());
            if !r.done() {
                return status_err(4001, "trailing request bytes");
            }
            match client.current_group_authenticator(&group_id) {
                Ok(mut b) => {
                    let encoded = encode_bytes(&b);
                    b.zeroize();
                    encoded
                }
                Err(e) => map_err(e),
            }
        }
        16 => {
            // EXPORT_STATE
            if !r.done() {
                return status_err(4001, "trailing request bytes");
            }
            match client.export_state() {
                Ok(mut b) => {
                    let encoded = encode_bytes(&b);
                    b.zeroize();
                    encoded
                }
                Err(e) => map_err(e),
            }
        }
        _ => status_err(4001, "unknown opcode"),
    }
}

fn guarded_dispatch(handle: u64, opcode: u32, args: &[u8]) -> Zeroizing<Vec<u8>> {
    match catch_unwind(AssertUnwindSafe(|| dispatch(handle, opcode, args))) {
        Ok(v) => v,
        Err(_) => status_err(3009, "native bridge panic caught"),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_svaka_messenger_nativebridge_NativeMlsJni_invoke(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    opcode: jint,
    args: JByteArray,
) -> jbyteArray {
    if opcode < 0 {
        let out = status_err(4001, "negative opcode");
        if env.exception_check().unwrap_or(false) {
            return std::ptr::null_mut();
        }
        return env
            .byte_array_from_slice(&out)
            .map(|a| a.into_raw())
            .unwrap_or(std::ptr::null_mut());
    }
    let args_bytes = match copy(&mut env, &args, MAX_ARGS_BYTES) {
        Ok(v) => Zeroizing::new(v),
        Err(e) => {
            let out = status_err(4001, e);
            if env.exception_check().unwrap_or(false) {
                return std::ptr::null_mut();
            }
            return env
                .byte_array_from_slice(&out)
                .map(|a| a.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };
    let out = guarded_dispatch(handle as u64, opcode as u32, &args_bytes);
    drop(args_bytes);
    if env.exception_check().unwrap_or(false) {
        return std::ptr::null_mut();
    }
    match env.byte_array_from_slice(&out) {
        Ok(a) => a.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}
