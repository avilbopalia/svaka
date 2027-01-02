//! OpenMLS-backed group engine with staged in-memory storage overlays.
//!
//! The native handle owns a `MlsClient`. Every mutating call runs against a
//! temporary clone of the OpenMLS KV storage and returns a compact KV delta.
//! Only `commit_staged` installs that delta, which lets Kotlin pair the SQL
//! transaction commit and the Rust state install on one dispatcher thread.
//! On restart the last committed KV delta in SQL is replayed into the client.

use std::collections::{BTreeMap, HashMap};
use std::sync::RwLock;

use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_memory_storage::MemoryStorage;
use openmls_rust_crypto::RustCrypto;
use openmls_traits::{types::SignatureScheme, OpenMlsProvider};
use rand::RngCore;
use sha2::{Digest, Sha256};
use tls_codec::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::CoreError;

pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
const MAX_FRAME_BYTES: usize = 1024 * 1024;
const MAX_STATE_BYTES: usize = 4 * 1024 * 1024;
const MAX_KEY_PACKAGES: usize = 64;

/// Provider wrapper exposing the in-memory KV map for staging and snapshots.
#[derive(Default)]
pub struct SvakaProvider {
    crypto: RustCrypto,
    storage: MemoryStorage,
}

impl SvakaProvider {
    fn from_map(map: BTreeMap<Vec<u8>, Vec<u8>>) -> Self {
        let values: HashMap<Vec<u8>, Vec<u8>> = map.into_iter().collect();
        Self {
            crypto: RustCrypto::default(),
            storage: MemoryStorage {
                values: RwLock::new(values),
            },
        }
    }

    fn map(&self) -> BTreeMap<Vec<u8>, Vec<u8>> {
        self.storage
            .values
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

impl Drop for SvakaProvider {
    fn drop(&mut self) {
        let mut guard = self
            .storage
            .values
            .write()
            .unwrap_or_else(|p| p.into_inner());
        for (_, mut v) in guard.drain() {
            v.zeroize();
        }
    }
}

fn zeroize_map(map: &mut BTreeMap<Vec<u8>, Vec<u8>>) {
    for (_, mut v) in std::mem::take(map) {
        v.zeroize();
    }
}

impl OpenMlsProvider for SvakaProvider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = MemoryStorage;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }
    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }
    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactKind {
    Commit = 1,
    Welcome = 2,
    Proposal = 3,
    Application = 4,
    ExternalCommit = 5,
}

#[derive(Debug, Clone)]
pub struct OutboundArtifact {
    pub kind: ArtifactKind,
    pub wire_bytes: Vec<u8>,
    pub target_device_ids: Vec<Vec<u8>>,
}

impl Zeroize for OutboundArtifact {
    fn zeroize(&mut self) {
        self.wire_bytes.zeroize();
        for t in &mut self.target_device_ids {
            t.zeroize();
        }
    }
}

#[derive(Debug, Clone)]
pub struct DecodedMessage {
    pub group_id: Vec<u8>,
    pub sender_leaf_index: u32,
    pub sender_device_id: Vec<u8>,
    pub plaintext: Vec<u8>,
    pub ciphertext_hash: [u8; 32],
}

impl Zeroize for DecodedMessage {
    fn zeroize(&mut self) {
        self.group_id.zeroize();
        self.sender_device_id.zeroize();
        self.plaintext.zeroize();
        self.ciphertext_hash.zeroize();
    }
}

#[derive(Debug, Clone, Default)]
pub struct StagedOutcome {
    pub token: u64,
    pub group_id: Vec<u8>,
    pub conversation_id: Vec<u8>,
    pub new_group: bool,
    pub base_storage_version: u64,
    pub next_storage_version: u64,
    pub epoch: u64,
    pub commit_seq: Option<u64>,
    pub commit_hash: Option<[u8; 32]>,
    pub before_device_ids: Vec<Vec<u8>>,
    pub after_device_ids: Vec<Vec<u8>>,
    pub decoded: Vec<DecodedMessage>,
    pub artifacts: Vec<OutboundArtifact>,
    pub state_payload: Vec<u8>,
    pub consumed_key_package_hashes: Vec<Vec<u8>>,
    pub local_commit_merged: bool,
    pub self_commit_ciphertext_hash: Option<[u8; 32]>,
    pub self_commit_wire_bytes: Option<Vec<u8>>,
}

impl Zeroize for StagedOutcome {
    fn zeroize(&mut self) {
        self.group_id.zeroize();
        self.conversation_id.zeroize();
        if let Some(ref mut h) = self.commit_hash {
            h.zeroize();
        }
        for d in &mut self.before_device_ids {
            d.zeroize();
        }
        for d in &mut self.after_device_ids {
            d.zeroize();
        }
        for m in &mut self.decoded {
            m.zeroize();
        }
        for a in &mut self.artifacts {
            a.zeroize();
        }
        self.state_payload.zeroize();
        for h in &mut self.consumed_key_package_hashes {
            h.zeroize();
        }
        if let Some(ref mut h) = self.self_commit_ciphertext_hash {
            h.zeroize();
        }
        if let Some(ref mut w) = self.self_commit_wire_bytes {
            w.zeroize();
        }
    }
}

#[derive(Debug, Clone)]
pub struct GroupMeta {
    pub group_id: Vec<u8>,
    pub epoch: u64,
    pub storage_version: u64,
    pub last_commit_seq: u64,
    pub last_commit_hash: [u8; 32],
    pub leaf_device_ids: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Default)]
struct GroupTrack {
    storage_version: u64,
    last_commit_seq: u64,
    last_commit_hash: [u8; 32],
}

struct Pending {
    base_version: u64,
    group_id: Vec<u8>,
    working_map: BTreeMap<Vec<u8>, Vec<u8>>,
    next_track: GroupTrack,
}

impl Drop for Pending {
    fn drop(&mut self) {
        zeroize_map(&mut self.working_map);
        self.group_id.zeroize();
    }
}

pub struct MlsClient {
    device_id: Vec<u8>,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
    provider: SvakaProvider,
    tracks: HashMap<Vec<u8>, GroupTrack>,
    pending: HashMap<u64, Pending>,
}

impl MlsClient {
    pub fn new(device_id: &[u8], initial_state: Option<&[u8]>) -> Result<Self, CoreError> {
        if device_id.len() != 32 {
            return Err(CoreError::InvalidInput("deviceId must be 32 bytes"));
        }
        if let Some(state) = initial_state {
            if !state.is_empty() {
                return Self::from_snapshot(state);
            }
        }
        let signer = SignatureKeyPair::new(SignatureScheme::ED25519)
            .map_err(|_| CoreError::InvalidInput("signer generation failed"))?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(device_id.to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        Ok(Self {
            device_id: device_id.to_vec(),
            signer,
            credential,
            provider: SvakaProvider::default(),
            tracks: HashMap::new(),
            pending: HashMap::new(),
        })
    }

    pub fn device_id(&self) -> &[u8] {
        &self.device_id
    }

    pub fn generate_key_packages(
        &self,
        count: usize,
    ) -> Result<(Vec<Vec<u8>>, Vec<u8>), CoreError> {
        if count == 0 || count > MAX_KEY_PACKAGES {
            return Err(CoreError::InvalidInput("key package count out of range"));
        }
        let mut public = Vec::with_capacity(count);
        for _ in 0..count {
            let bundle = KeyPackage::builder()
                .build(
                    CIPHERSUITE,
                    &self.provider,
                    &self.signer,
                    self.credential.clone(),
                )
                .map_err(|_| CoreError::InvalidInput("key package build failed"))?;
            let bytes = bundle
                .key_package()
                .tls_serialize_detached()
                .map_err(|_| CoreError::InvalidInput("key package encode failed"))?;
            public.push(bytes);
        }
        let last = KeyPackage::builder()
            .mark_as_last_resort()
            .build(
                CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.credential.clone(),
            )
            .map_err(|_| CoreError::InvalidInput("last-resort key package build failed"))?;
        let last_bytes = last
            .key_package()
            .tls_serialize_detached()
            .map_err(|_| CoreError::InvalidInput("key package encode failed"))?;
        Ok((public, last_bytes))
    }

    fn stage(
        &mut self,
        group_id: Vec<u8>,
        base_version: u64,
        mut working_map: BTreeMap<Vec<u8>, Vec<u8>>,
        mut outcome: StagedOutcome,
        next_track: GroupTrack,
    ) -> Result<StagedOutcome, CoreError> {
        // Persist the full canonical KV snapshot. A 40-leaf snapshot is ~50 KiB and makes
        // cold-start recovery independent of any earlier process-local map or delta chain.
        let mut payload = encode_full(&working_map);
        if payload.is_empty() || payload.len() > MAX_STATE_BYTES {
            payload.zeroize();
            zeroize_map(&mut working_map);
            outcome.zeroize();
            return Err(CoreError::InvalidInput(
                "MLS state snapshot is empty or exceeds 4 MiB",
            ));
        }
        let mut token = 0u64;
        while token == 0 || self.pending.contains_key(&token) {
            let mut raw = [0u8; 8];
            rand::rngs::OsRng.fill_bytes(&mut raw);
            token = u64::from_le_bytes(raw);
        }
        outcome.token = token;
        outcome.base_storage_version = base_version;
        outcome.next_storage_version = base_version + 1;
        outcome.group_id = group_id.clone();
        outcome.state_payload = payload;
        self.pending.insert(
            token,
            Pending {
                base_version,
                group_id,
                working_map,
                next_track,
            },
        );
        Ok(outcome)
    }

    fn track(&self, group_id: &[u8]) -> GroupTrack {
        self.tracks.get(group_id).cloned().unwrap_or_default()
    }

    fn load_group(provider: &SvakaProvider, group_id: &[u8]) -> Result<MlsGroup, CoreError> {
        let gid = GroupId::from_slice(group_id);
        MlsGroup::load(provider.storage(), &gid)
            .map_err(|_| CoreError::InvalidInput("group load failed"))?
            .ok_or(CoreError::InvalidInput("group not found"))
    }

    fn leaf_device_ids(group: &MlsGroup) -> Vec<Vec<u8>> {
        let mut ids: Vec<Vec<u8>> = group
            .members()
            .map(|m| m.credential.serialized_content().to_vec())
            .collect();
        ids.sort();
        ids
    }

    fn meta_for(group: &MlsGroup, group_id: &[u8], track: &GroupTrack) -> GroupMeta {
        GroupMeta {
            group_id: group_id.to_vec(),
            epoch: group.epoch().as_u64(),
            storage_version: track.storage_version,
            last_commit_seq: track.last_commit_seq,
            last_commit_hash: track.last_commit_hash,
            leaf_device_ids: Self::leaf_device_ids(group),
        }
    }

    pub fn stage_create_group(
        &mut self,
        group_id: &[u8],
        conversation_id: &[u8],
    ) -> Result<StagedOutcome, CoreError> {
        validate_group_id(group_id)?;
        if conversation_id.is_empty() || conversation_id.len() > 64 {
            return Err(CoreError::InvalidInput("invalid conversationId"));
        }
        let work = SvakaProvider::from_map(self.provider.map());
        let gid = GroupId::from_slice(group_id);
        if MlsGroup::load(work.storage(), &gid)
            .map_err(|_| CoreError::InvalidInput("group lookup failed"))?
            .is_some()
        {
            return Err(CoreError::InvalidInput("group already exists"));
        }
        let group = MlsGroup::builder()
            .ciphersuite(CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .with_group_id(gid)
            .build(&work, &self.signer, self.credential.clone())
            .map_err(|_| CoreError::InvalidInput("group creation failed"))?;
        let working_map = work.map();
        let after = Self::leaf_device_ids(&group);
        let track = GroupTrack {
            storage_version: 1,
            ..Default::default()
        };
        let outcome = StagedOutcome {
            conversation_id: conversation_id.to_vec(),
            new_group: true,
            epoch: group.epoch().as_u64(),
            before_device_ids: vec![],
            after_device_ids: after,
            local_commit_merged: true,
            ..Default::default()
        };
        self.stage(group_id.to_vec(), 0, working_map, outcome, track)
    }

    pub fn stage_add_members(
        &mut self,
        group_id: &[u8],
        key_packages: &[Vec<u8>],
        expected_device_ids: &[Vec<u8>],
        conversation_id: &[u8],
    ) -> Result<StagedOutcome, CoreError> {
        if key_packages.is_empty() || key_packages.len() > MAX_KEY_PACKAGES {
            return Err(CoreError::InvalidInput("invalid key package count"));
        }
        if key_packages.len() != expected_device_ids.len() {
            return Err(CoreError::InvalidInput("expectedDeviceIds count mismatch"));
        }
        let work = SvakaProvider::from_map(self.provider.map());
        let mut group = Self::load_group(&work, group_id)?;
        let base_version = self.track(group_id).storage_version;
        if base_version == 0 {
            return Err(CoreError::InvalidInput("group not tracked"));
        }
        let before = Self::leaf_device_ids(&group);
        let mut kps = Vec::with_capacity(key_packages.len());
        let mut targets = Vec::new();
        for (i, raw) in key_packages.iter().enumerate() {
            if raw.is_empty() || raw.len() > 256 * 1024 {
                return Err(CoreError::InvalidInput("key package exceeds cap"));
            }
            let kp_in = KeyPackageIn::tls_deserialize_exact(raw)
                .map_err(|_| CoreError::InvalidInput("malformed key package"))?;
            let kp = kp_in
                .validate(work.crypto(), ProtocolVersion::Mls10)
                .map_err(|_| CoreError::InvalidInput("invalid key package signature"))?;
            let leaf = kp.leaf_node().credential().serialized_content().to_vec();
            if leaf != expected_device_ids[i] {
                return Err(CoreError::InvalidInput("key package leaf credential does not match wrapper deviceId"));
            }
            targets.push(leaf);
            kps.push(kp);
        }
        targets.sort();
        targets.dedup();
        let (commit, welcome, _gi) = group
            .add_members(&work, &self.signer, &kps)
            .map_err(|_| CoreError::InvalidInput("add members failed"))?;
        let commit_bytes = commit
            .to_bytes()
            .map_err(|_| CoreError::InvalidInput("commit encode failed"))?;
        let welcome_bytes = welcome
            .to_bytes()
            .map_err(|_| CoreError::InvalidInput("welcome encode failed"))?;
        group
            .merge_pending_commit(&work)
            .map_err(|_| CoreError::InvalidInput("pending commit merge failed"))?;
        let after = Self::leaf_device_ids(&group);
        let commit_hash = sha256(&commit_bytes);
        let prev = self.track(group_id);
        let track = GroupTrack {
            storage_version: base_version + 1,
            last_commit_seq: prev.last_commit_seq + 1,
            last_commit_hash: commit_hash,
        };
        let outcome = StagedOutcome {
            conversation_id: conversation_id.to_vec(),
            new_group: false,
            epoch: group.epoch().as_u64(),
            commit_seq: Some(track.last_commit_seq),
            commit_hash: Some(commit_hash),
            before_device_ids: before,
            after_device_ids: after,
            artifacts: vec![
                OutboundArtifact {
                    kind: ArtifactKind::Commit,
                    wire_bytes: commit_bytes.clone(),
                    target_device_ids: vec![],
                },
                OutboundArtifact {
                    kind: ArtifactKind::Welcome,
                    wire_bytes: welcome_bytes,
                    target_device_ids: targets,
                },
            ],
            local_commit_merged: true,
            self_commit_ciphertext_hash: Some(commit_hash),
            self_commit_wire_bytes: Some(commit_bytes),
            ..Default::default()
        };
        self.stage(group_id.to_vec(), base_version, work.map(), outcome, track)
    }

    pub fn stage_remove_devices(
        &mut self,
        group_id: &[u8],
        device_ids: &[Vec<u8>],
        conversation_id: &[u8],
    ) -> Result<StagedOutcome, CoreError> {
        if device_ids.is_empty() || device_ids.len() > 256 {
            return Err(CoreError::InvalidInput("invalid removal list"));
        }
        let work = SvakaProvider::from_map(self.provider.map());
        let mut group = Self::load_group(&work, group_id)?;
        let base_version = self.track(group_id).storage_version;
        let before = Self::leaf_device_ids(&group);
        let mut indices = Vec::new();
        for m in group.members() {
            if device_ids
                .iter()
                .any(|d| d.as_slice() == m.credential.serialized_content())
            {
                indices.push(m.index);
            }
        }
        if indices.is_empty() {
            return Err(CoreError::InvalidInput("target device not in group"));
        }
        let (commit, _welcome, _gi) = group
            .remove_members(&work, &self.signer, &indices)
            .map_err(|_| CoreError::InvalidInput("remove members failed"))?;
        let commit_bytes = commit
            .to_bytes()
            .map_err(|_| CoreError::InvalidInput("commit encode failed"))?;
        if group.epoch().as_u64() == 0 {
            // unreachable; keeps the compiler honest about mutation above
        }
        group
            .merge_pending_commit(&work)
            .map_err(|_| CoreError::InvalidInput("pending commit merge failed"))?;
        let after = Self::leaf_device_ids(&group);
        let commit_hash = sha256(&commit_bytes);
        let prev = self.track(group_id);
        let track = GroupTrack {
            storage_version: base_version + 1,
            last_commit_seq: prev.last_commit_seq + 1,
            last_commit_hash: commit_hash,
        };
        let outcome = StagedOutcome {
            conversation_id: conversation_id.to_vec(),
            epoch: group.epoch().as_u64(),
            commit_seq: Some(track.last_commit_seq),
            commit_hash: Some(commit_hash),
            before_device_ids: before,
            after_device_ids: after,
            artifacts: vec![OutboundArtifact {
                kind: ArtifactKind::Commit,
                wire_bytes: commit_bytes.clone(),
                target_device_ids: vec![],
            }],
            local_commit_merged: true,
            self_commit_ciphertext_hash: Some(commit_hash),
            self_commit_wire_bytes: Some(commit_bytes),
            ..Default::default()
        };
        self.stage(group_id.to_vec(), base_version, work.map(), outcome, track)
    }

    pub fn stage_self_update(
        &mut self,
        group_id: &[u8],
        conversation_id: &[u8],
    ) -> Result<StagedOutcome, CoreError> {
        let work = SvakaProvider::from_map(self.provider.map());
        let mut group = Self::load_group(&work, group_id)?;
        let base_version = self.track(group_id).storage_version;
        let before = Self::leaf_device_ids(&group);
        let bundle = group
            .self_update(&work, &self.signer, LeafNodeParameters::builder().build())
            .map_err(|_| CoreError::InvalidInput("self update failed"))?;
        let commit_bytes = bundle
            .commit()
            .to_bytes()
            .map_err(|_| CoreError::InvalidInput("commit encode failed"))?;
        let welcome_bytes = bundle
            .to_welcome_msg()
            .map(|w| w.to_bytes())
            .transpose()
            .map_err(|_| CoreError::InvalidInput("welcome encode failed"))?;
        group
            .merge_pending_commit(&work)
            .map_err(|_| CoreError::InvalidInput("pending commit merge failed"))?;
        let after = Self::leaf_device_ids(&group);
        let commit_hash = sha256(&commit_bytes);
        let prev = self.track(group_id);
        let track = GroupTrack {
            storage_version: base_version + 1,
            last_commit_seq: prev.last_commit_seq + 1,
            last_commit_hash: commit_hash,
        };
        let mut artifacts = vec![OutboundArtifact {
            kind: ArtifactKind::Commit,
            wire_bytes: commit_bytes.clone(),
            target_device_ids: vec![],
        }];
        if let Some(w) = welcome_bytes {
            artifacts.push(OutboundArtifact {
                kind: ArtifactKind::Welcome,
                wire_bytes: w,
                target_device_ids: vec![],
            });
        }
        let outcome = StagedOutcome {
            conversation_id: conversation_id.to_vec(),
            epoch: group.epoch().as_u64(),
            commit_seq: Some(track.last_commit_seq),
            commit_hash: Some(commit_hash),
            before_device_ids: before,
            after_device_ids: after,
            artifacts,
            local_commit_merged: true,
            self_commit_ciphertext_hash: Some(commit_hash),
            self_commit_wire_bytes: Some(commit_bytes),
            ..Default::default()
        };
        self.stage(group_id.to_vec(), base_version, work.map(), outcome, track)
    }

    pub fn stage_outgoing_application(
        &mut self,
        group_id: &[u8],
        plaintext: &[u8],
        conversation_id: &[u8],
    ) -> Result<StagedOutcome, CoreError> {
        if plaintext.is_empty() || plaintext.len() > MAX_FRAME_BYTES {
            return Err(CoreError::InvalidInput("plaintext out of range"));
        }
        let work = SvakaProvider::from_map(self.provider.map());
        let mut group = Self::load_group(&work, group_id)?;
        let base_version = self.track(group_id).storage_version;
        let before = Self::leaf_device_ids(&group);
        let msg = group
            .create_message(&work, &self.signer, plaintext)
            .map_err(|_| CoreError::InvalidInput("application encryption failed"))?;
        let wire = msg
            .to_bytes()
            .map_err(|_| CoreError::InvalidInput("application encode failed"))?;
        let outcome = StagedOutcome {
            conversation_id: conversation_id.to_vec(),
            epoch: group.epoch().as_u64(),
            before_device_ids: before.clone(),
            after_device_ids: before,
            artifacts: vec![OutboundArtifact {
                kind: ArtifactKind::Application,
                wire_bytes: wire,
                target_device_ids: vec![],
            }],
            ..Default::default()
        };
        let track = GroupTrack {
            storage_version: base_version + 1,
            ..self.track(group_id)
        };
        self.stage(group_id.to_vec(), base_version, work.map(), outcome, track)
    }

    pub fn stage_process_incoming(
        &mut self,
        group_id: &[u8],
        wire: &[u8],
        conversation_id: &[u8],
    ) -> Result<StagedOutcome, CoreError> {
        if wire.is_empty() || wire.len() > MAX_FRAME_BYTES {
            return Err(CoreError::InvalidInput("MLS frame out of range"));
        }
        let work = SvakaProvider::from_map(self.provider.map());
        let mut group = Self::load_group(&work, group_id)?;
        let base_version = self.track(group_id).storage_version;
        let before = Self::leaf_device_ids(&group);
        let incoming = MlsMessageIn::tls_deserialize_exact(wire)
            .map_err(|_| CoreError::InvalidInput("malformed MLS message"))?;
        let protocol = incoming
            .try_into_protocol_message()
            .map_err(|_| CoreError::InvalidInput("not a protocol message"))?;
        let ciphertext_hash = sha256(wire);
        let processed = group
            .process_message(&work, protocol)
            .map_err(|_| CoreError::InvalidInput("MLS message processing failed"))?;
        let sender_leaf_index = match processed.sender() {
            Sender::Member(idx) => idx.u32(),
            _ => 0,
        };
        let sender_device_id = processed.credential().serialized_content().to_vec();
        let mut decoded = Vec::new();
        let mut artifacts = Vec::new();
        let mut is_commit = false;
        let mut track = GroupTrack {
            storage_version: base_version + 1,
            ..self.track(group_id)
        };
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                let plaintext = app.into_bytes();
                decoded.push(DecodedMessage {
                    group_id: group_id.to_vec(),
                    sender_leaf_index,
                    sender_device_id,
                    plaintext,
                    ciphertext_hash,
                });
            }
            ProcessedMessageContent::ProposalMessage(p) => {
                group
                    .store_pending_proposal(work.storage(), *p)
                    .map_err(|_| CoreError::InvalidInput("proposal store failed"))?;
            }
            ProcessedMessageContent::ExternalJoinProposalMessage(p) => {
                group
                    .store_pending_proposal(work.storage(), *p)
                    .map_err(|_| CoreError::InvalidInput("external proposal store failed"))?;
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                group
                    .merge_staged_commit(&work, *staged)
                    .map_err(|_| CoreError::InvalidInput("staged commit merge failed"))?;
                track.last_commit_seq += 1;
                track.last_commit_hash = ciphertext_hash;
                is_commit = true;
            }
            ProcessedMessageContent::OwnPendingCommit if group.pending_commit().is_some() => {
                // Echo of our own commit: merge local pending commit exactly once.
                group
                    .merge_pending_commit(&work)
                    .map_err(|_| CoreError::InvalidInput("own pending merge failed"))?;
            }
            _ => {}
        }
        let after = Self::leaf_device_ids(&group);
        let outcome = StagedOutcome {
            conversation_id: conversation_id.to_vec(),
            epoch: group.epoch().as_u64(),
            decoded,
            artifacts: std::mem::take(&mut artifacts),
            before_device_ids: before,
            after_device_ids: after,
            commit_seq: if is_commit { Some(track.last_commit_seq) } else { None },
            commit_hash: if is_commit { Some(track.last_commit_hash) } else { None },
            ..Default::default()
        };
        self.stage(group_id.to_vec(), base_version, work.map(), outcome, track)
    }

    pub fn stage_join_from_welcome(
        &mut self,
        welcome_wire: &[u8],
        conversation_id: &[u8],
    ) -> Result<StagedOutcome, CoreError> {
        if welcome_wire.is_empty() || welcome_wire.len() > MAX_FRAME_BYTES {
            return Err(CoreError::InvalidInput("welcome frame out of range"));
        }
        let work = SvakaProvider::from_map(self.provider.map());
        let incoming = MlsMessageIn::tls_deserialize_exact(welcome_wire)
            .map_err(|_| CoreError::InvalidInput("malformed Welcome"))?;
        let welcome = match incoming.extract() {
            openmls::framing::MlsMessageBodyIn::Welcome(w) => w,
            _ => return Err(CoreError::InvalidInput("not a Welcome message")),
        };
        let join_cfg = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();
        let staged_welcome = StagedWelcome::new_from_welcome(&work, &join_cfg, welcome, None)
            .map_err(|_| CoreError::InvalidInput("Welcome processing failed"))?;
        let group = staged_welcome
            .into_group(&work)
            .map_err(|_| CoreError::InvalidInput("Welcome join failed"))?;
        let group_id = group.group_id().as_slice().to_vec();
        validate_group_id(&group_id)?;
        if self.tracks.contains_key(&group_id) {
            return Err(CoreError::InvalidInput("group already exists"));
        }
        let after = Self::leaf_device_ids(&group);
        let outcome = StagedOutcome {
            group_id: group_id.clone(),
            conversation_id: conversation_id.to_vec(),
            new_group: true,
            epoch: group.epoch().as_u64(),
            after_device_ids: after,
            local_commit_merged: false,
            ..Default::default()
        };
        let track = GroupTrack {
            storage_version: 1,
            ..Default::default()
        };
        self.stage(group_id, 0, work.map(), outcome, track)
    }

    pub fn commit_staged(&mut self, token: u64) -> Result<GroupMeta, CoreError> {
        let mut pending = self
            .pending
            .remove(&token)
            .ok_or(CoreError::StagedNotFound)?;
        if self.track(&pending.group_id).storage_version != pending.base_version {
            return Err(CoreError::InvalidInput("stale staged base storage version"));
        }
        let map = std::mem::take(&mut pending.working_map);
        self.provider = SvakaProvider::from_map(map);
        self.tracks
            .insert(pending.group_id.clone(), pending.next_track.clone());
        let group = Self::load_group(&self.provider, &pending.group_id)?;
        Ok(Self::meta_for(
            &group,
            &pending.group_id,
            &pending.next_track,
        ))
    }

    pub fn abort_staged(&mut self, token: u64) {
        self.pending.remove(&token);
    }

    pub fn reload_group_from_storage(
        &mut self,
        group_id: &[u8],
        storage_version: u64,
        state_payload: &[u8],
    ) -> Result<GroupMeta, CoreError> {
        if state_payload.is_empty() {
            return Err(CoreError::InvalidInput("empty state payload"));
        }
        if state_payload.len() > MAX_STATE_BYTES {
            return Err(CoreError::InvalidInput("state payload exceeds cap"));
        }
        let mut map = self.provider.map();
        if state_payload.starts_with(b"SVK1") {
            let mut incoming = match decode_full(state_payload) {
                Ok(m) => m,
                Err(e) => {
                    zeroize_map(&mut map);
                    return Err(e);
                }
            };
            for (k, v) in std::mem::take(&mut incoming) {
                if let Some(mut old) = map.insert(k, v) {
                    old.zeroize();
                }
            }
        } else if state_payload.starts_with(b"SVKD") {
            if let Err(e) = apply_delta(&mut map, state_payload) {
                zeroize_map(&mut map);
                return Err(e);
            }
        } else {
            zeroize_map(&mut map);
            return Err(CoreError::InvalidInput("unknown state payload magic"));
        }
        let next_provider = SvakaProvider::from_map(map);
        let group = Self::load_group(&next_provider, group_id)?;
        let mut track = self.track(group_id);
        track.storage_version = storage_version;
        self.provider = next_provider;
        self.tracks.insert(group_id.to_vec(), track.clone());
        Ok(Self::meta_for(&group, group_id, &track))
    }

    pub fn inspect_tree_device_ids(&self, group_id: &[u8]) -> Result<Vec<Vec<u8>>, CoreError> {
        let group = Self::load_group(&self.provider, group_id)?;
        Ok(Self::leaf_device_ids(&group))
    }

    pub fn current_group_authenticator(&self, group_id: &[u8]) -> Result<Vec<u8>, CoreError> {
        let group = Self::load_group(&self.provider, group_id)?;
        Ok(group.epoch_authenticator().as_slice().to_vec())
    }

    pub fn group_meta(&self, group_id: &[u8]) -> Result<GroupMeta, CoreError> {
        let group = Self::load_group(&self.provider, group_id)?;
        Ok(Self::meta_for(&group, group_id, &self.track(group_id)))
    }

    /// Serializes the civic state (device id, signer, KV storage, group tracks)
    /// for encrypted persistence or handle transfer. Contains private key material.
    pub fn export_state(&self) -> Result<Vec<u8>, CoreError> {
        let mut map = self.provider.map();
        let mut out = Vec::with_capacity(256 + map.len() * 64);
        out.extend_from_slice(b"SVKC");
        out.push(1);
        put_bytes(&mut out, &self.device_id);
        let signer_json = match serde_json::to_vec(&self.signer) {
            Ok(v) => Zeroizing::new(v),
            Err(_) => {
                out.zeroize();
                zeroize_map(&mut map);
                return Err(CoreError::InvalidInput("signer encoding failed"));
            }
        };
        put_bytes(&mut out, signer_json.as_slice());
        put_u64(&mut out, self.tracks.len() as u64);
        for (gid, t) in &self.tracks {
            put_bytes(&mut out, gid);
            put_u64(&mut out, t.storage_version);
            put_u64(&mut out, t.last_commit_seq);
            out.extend_from_slice(&t.last_commit_hash);
        }
        put_map(&mut out, &map);
        zeroize_map(&mut map);
        if out.len() > MAX_STATE_BYTES {
            out.zeroize();
            return Err(CoreError::InvalidInput("client state exceeds cap"));
        }
        Ok(out)
    }

    fn from_snapshot(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() > MAX_STATE_BYTES || !bytes.starts_with(b"SVKC") {
            return Err(CoreError::InvalidInput("invalid initial state blob"));
        }
        let mut r = Reader::new(&bytes[4..]);
        let version = r.u8()?;
        if version != 1 {
            return Err(CoreError::InvalidInput("unsupported client state version"));
        }
        let mut device_id = r.bytes()?;
        if device_id.len() != 32 {
            device_id.zeroize();
            return Err(CoreError::InvalidInput("bad deviceId in state"));
        }
        let signer_json = Zeroizing::new(r.bytes()?);
        let signer: SignatureKeyPair = match serde_json::from_slice(signer_json.as_slice()) {
            Ok(s) => s,
            Err(_) => {
                device_id.zeroize();
                return Err(CoreError::InvalidInput("signer decode failed"));
            }
        };
        let credential = CredentialWithKey {
            credential: BasicCredential::new(device_id.clone()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        let raw_count = r.u64()?;
        if raw_count > 1024 {
            device_id.zeroize();
            return Err(CoreError::InvalidInput("too many group tracks"));
        }
        let track_count = raw_count as usize;
        let mut tracks = HashMap::new();
        for _ in 0..track_count {
            let gid = r.bytes()?;
            let storage_version = r.u64()?;
            let last_commit_seq = r.u64()?;
            let mut hash = [0u8; 32];
            hash.copy_from_slice(r.take(32)?);
            tracks.insert(
                gid,
                GroupTrack {
                    storage_version,
                    last_commit_seq,
                    last_commit_hash: hash,
                },
            );
        }
        let mut map = r.map()?;
        if !r.done() {
            zeroize_map(&mut map);
            device_id.zeroize();
            return Err(CoreError::InvalidInput("trailing bytes in state snapshot"));
        }
        Ok(Self {
            device_id,
            signer,
            credential,
            provider: SvakaProvider::from_map(map),
            tracks,
            pending: HashMap::new(),
        })
    }
}

fn validate_group_id(group_id: &[u8]) -> Result<(), CoreError> {
    if group_id.len() != 32 {
        return Err(CoreError::InvalidInput("groupId must be 32 bytes"));
    }
    Ok(())
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}
fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}
fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_u32(out, b.len() as u32);
    out.extend_from_slice(b);
}

fn put_map(out: &mut Vec<u8>, map: &BTreeMap<Vec<u8>, Vec<u8>>) {
    put_u32(out, map.len() as u32);
    for (k, v) in map {
        put_bytes(out, k);
        put_bytes(out, v);
    }
}

fn encode_full(map: &BTreeMap<Vec<u8>, Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + map.len() * 64);
    out.extend_from_slice(b"SVK1");
    out.push(1);
    put_map(&mut out, map);
    out
}

fn apply_delta(map: &mut BTreeMap<Vec<u8>, Vec<u8>>, payload: &[u8]) -> Result<(), CoreError> {
    if payload.len() < 5 || &payload[0..4] != b"SVKD" || payload[4] != 1 {
        return Err(CoreError::InvalidInput("unsupported delta version"));
    }
    let mut r = Reader::new(&payload[5..]);
    let upserts = r.u32()? as usize;
    for _ in 0..upserts {
        let mut k = r.bytes()?;
        let v = match r.bytes() {
            Ok(v) => v,
            Err(e) => {
                k.zeroize();
                return Err(e);
            }
        };
        if let Some(mut old) = map.insert(k, v) {
            old.zeroize();
        }
    }
    let removals = r.u32()? as usize;
    for _ in 0..removals {
        let mut k = r.bytes()?;
        if let Some(mut old) = map.remove(&k) {
            old.zeroize();
        }
        k.zeroize();
    }
    if !r.done() {
        return Err(CoreError::InvalidInput("trailing bytes in delta"));
    }
    Ok(())
}

fn decode_full(payload: &[u8]) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, CoreError> {
    if payload.len() < 5 || &payload[0..4] != b"SVK1" || payload[4] != 1 {
        return Err(CoreError::InvalidInput("unsupported snapshot version"));
    }
    let mut r = Reader::new(&payload[5..]);
    let map = r.map()?;
    if !r.done() {
        return Err(CoreError::InvalidInput("trailing bytes in snapshot"));
    }
    Ok(map)
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn done(&self) -> bool {
        self.pos == self.data.len()
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], CoreError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(CoreError::InvalidInput("length overflow"))?;
        if end > self.data.len() {
            return Err(CoreError::InvalidInput("truncated state payload"));
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, CoreError> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, CoreError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Result<u64, CoreError> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes(b.try_into().unwrap()))
    }
    fn bytes(&mut self) -> Result<Vec<u8>, CoreError> {
        let n = self.u32()? as usize;
        if n > MAX_STATE_BYTES {
            return Err(CoreError::InvalidInput("field exceeds state cap"));
        }
        Ok(self.take(n)?.to_vec())
    }
    fn map(&mut self) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, CoreError> {
        let count = self.u32()? as usize;
        if count > 200_000 {
            return Err(CoreError::InvalidInput("map entry count exceeds cap"));
        }
        let mut map = BTreeMap::new();
        for _ in 0..count {
            let mut k = match self.bytes() {
                Ok(k) => k,
                Err(e) => {
                    zeroize_map(&mut map);
                    return Err(e);
                }
            };
            let v = match self.bytes() {
                Ok(v) => v,
                Err(e) => {
                    k.zeroize();
                    zeroize_map(&mut map);
                    return Err(e);
                }
            };
            if let Some(mut old) = map.insert(k, v) {
                old.zeroize();
            }
        }
        Ok(map)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(seed: u8) -> Vec<u8> {
        let mut id = [0u8; 32];
        id[0] = seed;
        id[31] = seed.wrapping_mul(7).wrapping_add(3);
        id.to_vec()
    }

    fn gid(seed: u8) -> Vec<u8> {
        let mut g = [0u8; 32];
        g[0] = seed;
        g[31] = 0xA5;
        g.to_vec()
    }

    fn find_artifact(o: &StagedOutcome, kind: ArtifactKind) -> &[u8] {
        &o.artifacts
            .iter()
            .find(|a| a.kind == kind)
            .expect("artifact")
            .wire_bytes
    }

    #[test]
    fn two_leaf_group_lifecycle_and_snapshot() {
        let conv = b"conv-two-leaf";
        let mut alice = MlsClient::new(&dev(1), None).unwrap();
        let mut bob = MlsClient::new(&dev(2), None).unwrap();
        let (bob_kps, _last) = bob.generate_key_packages(1).unwrap();
        let create = alice.stage_create_group(&gid(1), conv).unwrap();
        assert!(create.new_group);
        assert_eq!(create.base_storage_version, 0);
        let create_meta = alice.commit_staged(create.token).unwrap();
        assert_eq!(create_meta.leaf_device_ids.len(), 1);
        let last_create = create;

        let add = alice
            .stage_add_members(&gid(1), &[bob_kps[0].clone()], &[dev(2)], conv)
            .unwrap();
        assert_eq!(add.before_device_ids.len(), 1);
        assert_eq!(add.after_device_ids.len(), 2);
        assert!(add.local_commit_merged);
        let commit = find_artifact(&add, ArtifactKind::Commit).to_vec();
        let welcome = find_artifact(&add, ArtifactKind::Welcome).to_vec();
        let add_meta = alice.commit_staged(add.token).unwrap();
        assert_eq!(add_meta.epoch, 1);

        let join = bob.stage_join_from_welcome(&welcome, conv).unwrap();
        assert!(join.new_group);
        assert_eq!(join.group_id, gid(1));
        let bob_meta = bob.commit_staged(join.token).unwrap();
        assert_eq!(bob_meta.epoch, 1);
        assert_eq!(bob_meta.leaf_device_ids, add.after_device_ids);

        // Own commit echoes are rejected by OpenMLS after local merge; the Kotlin
        // transaction path must dedupe them via processed_mls_ciphertext_hashes first.
        let _ = &commit;
        assert!(alice
            .stage_process_incoming(&gid(1), &commit, conv)
            .is_err());

        let out = alice
            .stage_outgoing_application(&gid(1), b"hello bob", conv)
            .unwrap();
        let app_wire = find_artifact(&out, ArtifactKind::Application).to_vec();
        alice.commit_staged(out.token).unwrap();
        let inc = bob
            .stage_process_incoming(&gid(1), &app_wire, conv)
            .unwrap();
        assert_eq!(inc.decoded.len(), 1);
        assert_eq!(inc.decoded[0].plaintext, b"hello bob");
        assert_eq!(inc.decoded[0].sender_device_id, dev(1));
        assert_eq!(inc.decoded[0].ciphertext_hash, sha256(&app_wire));
        bob.commit_staged(inc.token).unwrap();

        // Export/restore preserves ratchet and signer, so Bob can send and Alice can decrypt after reload.
        let state = alice.export_state().unwrap();
        let mut alice2 = MlsClient::new(&dev(1), Some(&state)).unwrap();
        assert_eq!(alice2.group_meta(&gid(1)).unwrap().epoch, 1);
        let out2 = bob
            .stage_outgoing_application(&gid(1), b"hello alice", conv)
            .unwrap();
        let app2 = find_artifact(&out2, ArtifactKind::Application).to_vec();
        bob.commit_staged(out2.token).unwrap();
        let inc2 = alice2.stage_process_incoming(&gid(1), &app2, conv).unwrap();
        assert_eq!(inc2.decoded[0].plaintext, b"hello alice");
        alice2.commit_staged(inc2.token).unwrap();

        // Aborting a staged op must leave storage/ratchet untouched.
        let aborted = bob
            .stage_outgoing_application(&gid(1), b"never sent", conv)
            .unwrap();
        bob.abort_staged(aborted.token);
        let out3 = alice2
            .stage_outgoing_application(&gid(1), b"still works", conv)
            .unwrap();
        let app3 = find_artifact(&out3, ArtifactKind::Application).to_vec();
        alice2.commit_staged(out3.token).unwrap();
        let inc3 = bob.stage_process_incoming(&gid(1), &app3, conv).unwrap();
        assert_eq!(inc3.decoded[0].plaintext, b"still works");
        bob.commit_staged(inc3.token).unwrap();

        let _ = last_create;
    }

    #[test]
    fn forty_leaf_group_add_join_remove_and_broadcast() {
        let conv = b"conv-forty";
        let mut clients: Vec<MlsClient> = (1..=40)
            .map(|i| MlsClient::new(&dev(i), None).unwrap())
            .collect();
        let mut kps = Vec::new();
        for c in clients.iter().skip(1) {
            let (batch, _last) = c.generate_key_packages(1).unwrap();
            kps.push(batch[0].clone());
        }
        let dev_ids: Vec<Vec<u8>> = (1..=40).skip(1).map(dev).collect();
        let create = clients[0].stage_create_group(&gid(2), conv).unwrap();
        clients[0].commit_staged(create.token).unwrap();
        let add = clients[0].stage_add_members(&gid(2), &kps, &dev_ids, conv).unwrap();
        assert_eq!(add.after_device_ids.len(), 40);
        let _commit = find_artifact(&add, ArtifactKind::Commit).to_vec();
        let welcome = find_artifact(&add, ArtifactKind::Welcome).to_vec();
        clients[0].commit_staged(add.token).unwrap();
        for c in clients.iter_mut().skip(1) {
            let join = c.stage_join_from_welcome(&welcome, conv).unwrap();
            let meta = c.commit_staged(join.token).unwrap();
            assert_eq!(meta.leaf_device_ids.len(), 40);
            assert_eq!(meta.epoch, 1);
        }

        // Sender at the end of the tree broadcasts to a member at the start.
        let out = clients[39]
            .stage_outgoing_application(&gid(2), b"all forty", conv)
            .unwrap();
        let wire = find_artifact(&out, ArtifactKind::Application).to_vec();
        clients[39].commit_staged(out.token).unwrap();
        let inc = clients[0]
            .stage_process_incoming(&gid(2), &wire, conv)
            .unwrap();
        assert_eq!(inc.decoded[0].plaintext, b"all forty");
        assert_eq!(inc.decoded[0].sender_device_id, dev(40));
        clients[0].commit_staged(inc.token).unwrap();

        // Remove one member and verify remaining members apply the commit.
        let remove = clients[0]
            .stage_remove_devices(&gid(2), &[dev(2)], conv)
            .unwrap();
        assert_eq!(remove.before_device_ids.len(), 40);
        assert_eq!(remove.after_device_ids.len(), 39);
        let remove_commit = find_artifact(&remove, ArtifactKind::Commit).to_vec();
        clients[0].commit_staged(remove.token).unwrap();
        let inc_remove = clients[2]
            .stage_process_incoming(&gid(2), &remove_commit, conv)
            .unwrap();
        clients[2].commit_staged(inc_remove.token).unwrap();
        assert_eq!(
            clients[2].inspect_tree_device_ids(&gid(2)).unwrap().len(),
            39
        );
        assert_eq!(clients[1].group_meta(&gid(2)).unwrap().epoch, 1);

        let auth0 = clients[0].current_group_authenticator(&gid(2)).unwrap();
        let auth2 = clients[2].current_group_authenticator(&gid(2)).unwrap();
        assert_eq!(auth0, auth2);
        assert_eq!(auth0.len(), 32);
    }

    fn percentile(sorted: &[u128], p: f64) -> u128 {
        if sorted.is_empty() {
            return 0;
        }
        let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
        sorted[idx]
    }

    #[test]
    fn proof_a_metrics_2_leaf_and_40_leaf() {
        use std::time::Instant;
        let conv = b"proof-a";
        // Two-leaf lifecycle: record state payload sizes.
        let mut a = MlsClient::new(&dev(1), None).unwrap();
        let mut b = MlsClient::new(&dev(2), None).unwrap();
        let (bkp, _) = b.generate_key_packages(1).unwrap();
        let create = a.stage_create_group(&gid(7), conv).unwrap();
        let create_len = create.state_payload.len();
        a.commit_staged(create.token).unwrap();
        let add = a
            .stage_add_members(&gid(7), &[bkp[0].clone()], &[dev(2)], conv)
            .unwrap();
        let add_len = add.state_payload.len();
        let welcome = find_artifact(&add, ArtifactKind::Welcome).to_vec();
        let commit_wire = find_artifact(&add, ArtifactKind::Commit).to_vec();
        a.commit_staged(add.token).unwrap();
        let join_len = {
            let j = b.stage_join_from_welcome(&welcome, conv).unwrap();
            let l = j.state_payload.len();
            b.commit_staged(j.token).unwrap();
            l
        };
        let mut app_lens = Vec::new();
        let mut lat = Vec::new();
        for i in 0..200u32 {
            let msg = format!("proof-a message {i}");
            let t0 = Instant::now();
            let out = a
                .stage_outgoing_application(&gid(7), msg.as_bytes(), conv)
                .unwrap();
            app_lens.push(out.state_payload.len());
            let wire = find_artifact(&out, ArtifactKind::Application).to_vec();
            a.commit_staged(out.token).unwrap();
            lat.push(t0.elapsed().as_nanos());
            let inc = b.stage_process_incoming(&gid(7), &wire, conv).unwrap();
            assert_eq!(inc.decoded[0].plaintext, msg.as_bytes());
            b.commit_staged(inc.token).unwrap();
        }
        lat.sort_unstable();
        println!(
            "PROOF_A_2LEAF create_payload={} add_payload={} join_payload={} app_payload_min={} app_payload_max={} app_write_p50_us={:.1} app_write_p95_us={:.1} app_write_max_us={:.1}",
            create_len, add_len, join_len,
            app_lens.iter().min().unwrap(), app_lens.iter().max().unwrap(),
            percentile(&lat, 0.50) as f64 / 1000.0,
            percentile(&lat, 0.95) as f64 / 1000.0,
            percentile(&lat, 1.0) as f64 / 1000.0,
        );

        // 40-leaf group: snapshot size, delta sizes, and per-op write latency.
        let mut clients: Vec<MlsClient> = (1u8..=40)
            .map(|i| MlsClient::new(&dev(i.wrapping_add(10)), None).unwrap())
            .collect();
        let mut kps = Vec::new();
        for c in clients.iter().skip(1) {
            let (batch, _) = c.generate_key_packages(1).unwrap();
            kps.push(batch[0].clone());
        }
        let dev_ids: Vec<Vec<u8>> = (11..=50).skip(1).map(dev).collect();
        let create = clients[0].stage_create_group(&gid(8), conv).unwrap();
        let c_create_len = create.state_payload.len();
        clients[0].commit_staged(create.token).unwrap();
        let add = clients[0].stage_add_members(&gid(8), &kps, &dev_ids, conv).unwrap();
        let add_len40 = add.state_payload.len();
        let welcome = find_artifact(&add, ArtifactKind::Welcome).to_vec();
        let commit_len40 = find_artifact(&add, ArtifactKind::Commit).len();
        clients[0].commit_staged(add.token).unwrap();
        let mut join_lens = Vec::new();
        for c in clients.iter_mut().skip(1) {
            let j = c.stage_join_from_welcome(&welcome, conv).unwrap();
            join_lens.push(j.state_payload.len());
            c.commit_staged(j.token).unwrap();
        }
        let snapshot_len = clients[0].export_state().unwrap().len();
        let mut app_lens40 = Vec::new();
        let mut lat40 = Vec::new();
        let mut ratchet_ok = 0usize;
        for i in 0..200u32 {
            let msg = format!(
                "forty-leaf message {i} with a realistic payload of about one hundred bytes {}",
                "x".repeat(32)
            );
            let t0 = Instant::now();
            let out = clients[0]
                .stage_outgoing_application(&gid(8), msg.as_bytes(), conv)
                .unwrap();
            app_lens40.push(out.state_payload.len());
            let wire = find_artifact(&out, ArtifactKind::Application).to_vec();
            clients[0].commit_staged(out.token).unwrap();
            lat40.push(t0.elapsed().as_nanos());
            // Decrypt on the farthest leaf to exercise the widest tree path.
            let inc = clients[39]
                .stage_process_incoming(&gid(8), &wire, conv)
                .unwrap();
            assert_eq!(inc.decoded[0].plaintext, msg.as_bytes());
            clients[39].commit_staged(inc.token).unwrap();
            ratchet_ok += 1;
        }
        lat40.sort_unstable();
        join_lens.sort_unstable();
        println!(
            "PROOF_A_40LEAF create_payload={} add_payload={} join_payload_min={} join_payload_p50={} join_payload_max={} welcome_bytes={} commit_bytes={} full_snapshot_bytes={} app_snapshot_min={} app_snapshot_p50={} app_snapshot_max={} app_write_p50_ms={:.2} app_write_p95_ms={:.2} app_write_max_ms={:.2} deliveries={}",
            c_create_len, add_len40,
            join_lens.first().unwrap(), percentile(&join_lens.iter().map(|x| *x as u128).collect::<Vec<_>>(), 0.5), join_lens.last().unwrap(),
            welcome.len(), commit_len40, snapshot_len,
            app_lens40.iter().min().unwrap(),
            percentile(&app_lens40.iter().map(|x| *x as u128).collect::<Vec<_>>(), 0.5),
            app_lens40.iter().max().unwrap(),
            percentile(&lat40, 0.50) as f64 / 1_000_000.0,
            percentile(&lat40, 0.95) as f64 / 1_000_000.0,
            percentile(&lat40, 1.0) as f64 / 1_000_000.0,
            ratchet_ok,
        );
        let _ = commit_wire;
    }

    #[test]
    fn rejects_malformed_and_tampered_inputs() {
        let mut c = MlsClient::new(&dev(9), None).unwrap();
        assert!(c
            .stage_process_incoming(&gid(9), b"\x00\x01", b"c")
            .is_err());
        assert!(c.stage_join_from_welcome(b"junk", b"c").is_err());
        let (kps, _) = c.generate_key_packages(1).unwrap();
        let mut bad = kps[0].clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        let create = c.stage_create_group(&gid(9), b"c").unwrap();
        c.commit_staged(create.token).unwrap();
        assert!(c.stage_add_members(&gid(9), &[bad], &[dev(9)], b"c").is_err());
        assert!(c.stage_outgoing_application(&gid(9), b"", b"c").is_err());
    }

    #[test]
    fn multi_group_svk1_reload_preserves_earlier_groups() {
        let conv1 = b"conv-multi-1";
        let conv2 = b"conv-multi-2";

        let mut alice_g1 = MlsClient::new(&dev(21), None).unwrap();
        let mut alice_g2 = MlsClient::new(&dev(21), None).unwrap();
        let mut bob = MlsClient::new(&dev(22), None).unwrap();
        let (bob_kps, _) = bob.generate_key_packages(2).unwrap();

        // Create group 1 and add Bob; capture group 1's SVK1 payload.
        let c1 = alice_g1.stage_create_group(&gid(31), conv1).unwrap();
        alice_g1.commit_staged(c1.token).unwrap();
        let a1 = alice_g1
            .stage_add_members(&gid(31), &[bob_kps[0].clone()], &[dev(22)], conv1)
            .unwrap();
        let welcome1 = find_artifact(&a1, ArtifactKind::Welcome).to_vec();
        let g1_svk1 = a1.state_payload.clone();
        assert!(g1_svk1.starts_with(b"SVK1"));
        alice_g1.commit_staged(a1.token).unwrap();

        // Create group 2 on a separate client instance, add Bob, and capture group 2's SVK1 payload.
        let c2 = alice_g2.stage_create_group(&gid(32), conv2).unwrap();
        alice_g2.commit_staged(c2.token).unwrap();
        let a2 = alice_g2
            .stage_add_members(&gid(32), &[bob_kps[1].clone()], &[dev(22)], conv2)
            .unwrap();
        let welcome2 = find_artifact(&a2, ArtifactKind::Welcome).to_vec();
        let g2_svk1 = a2.state_payload.clone();
        assert!(g2_svk1.starts_with(b"SVK1"));
        alice_g2.commit_staged(a2.token).unwrap();

        // Bob joins both groups.
        let j1 = bob.stage_join_from_welcome(&welcome1, conv1).unwrap();
        bob.commit_staged(j1.token).unwrap();
        let j2 = bob.stage_join_from_welcome(&welcome2, conv2).unwrap();
        bob.commit_staged(j2.token).unwrap();

        // Reload group 1 SVK1 then group 2 SVK1 into a single client; group 1 must NOT be wiped.
        let mut reloaded = MlsClient::new(&dev(21), None).unwrap();
        let meta1 = reloaded
            .reload_group_from_storage(&gid(31), 2, &g1_svk1)
            .unwrap();
        assert_eq!(meta1.epoch, 1);
        let meta2 = reloaded
            .reload_group_from_storage(&gid(32), 2, &g2_svk1)
            .unwrap();
        assert_eq!(meta2.epoch, 1);

        // Both groups remain loaded and inspectable.
        assert_eq!(reloaded.group_meta(&gid(31)).unwrap().epoch, 1);
        assert_eq!(reloaded.group_meta(&gid(32)).unwrap().epoch, 1);

        // Bob can message both groups and reloaded client decrypts both.
        let out1 = bob
            .stage_outgoing_application(&gid(31), b"msg-group-1", conv1)
            .unwrap();
        let wire1 = find_artifact(&out1, ArtifactKind::Application).to_vec();
        bob.commit_staged(out1.token).unwrap();
        let inc1 = reloaded
            .stage_process_incoming(&gid(31), &wire1, conv1)
            .unwrap();
        assert_eq!(inc1.decoded[0].plaintext, b"msg-group-1");
        reloaded.commit_staged(inc1.token).unwrap();

        let out2 = bob
            .stage_outgoing_application(&gid(32), b"msg-group-2", conv2)
            .unwrap();
        let wire2 = find_artifact(&out2, ArtifactKind::Application).to_vec();
        bob.commit_staged(out2.token).unwrap();
        let inc2 = reloaded
            .stage_process_incoming(&gid(32), &wire2, conv2)
            .unwrap();
        assert_eq!(inc2.decoded[0].plaintext, b"msg-group-2");
        reloaded.commit_staged(inc2.token).unwrap();
    }

    #[test]
    fn export_state_from_snapshot_roundtrip_and_track_count_cap() {
        let conv1 = b"conv-rt-1";
        let conv2 = b"conv-rt-2";
        let mut alice = MlsClient::new(&dev(41), None).unwrap();
        let mut bob = MlsClient::new(&dev(42), None).unwrap();
        let (bob_kps, _) = bob.generate_key_packages(2).unwrap();

        let c1 = alice.stage_create_group(&gid(51), conv1).unwrap();
        alice.commit_staged(c1.token).unwrap();
        let a1 = alice
            .stage_add_members(&gid(51), &[bob_kps[0].clone()], &[dev(42)], conv1)
            .unwrap();
        let w1 = find_artifact(&a1, ArtifactKind::Welcome).to_vec();
        alice.commit_staged(a1.token).unwrap();

        let c2 = alice.stage_create_group(&gid(52), conv2).unwrap();
        alice.commit_staged(c2.token).unwrap();
        let a2 = alice
            .stage_add_members(&gid(52), &[bob_kps[1].clone()], &[dev(42)], conv2)
            .unwrap();
        let w2 = find_artifact(&a2, ArtifactKind::Welcome).to_vec();
        alice.commit_staged(a2.token).unwrap();

        let j1 = bob.stage_join_from_welcome(&w1, conv1).unwrap();
        bob.commit_staged(j1.token).unwrap();
        let j2 = bob.stage_join_from_welcome(&w2, conv2).unwrap();
        bob.commit_staged(j2.token).unwrap();

        let exported = alice.export_state().unwrap();
        let mut restored = MlsClient::new(&dev(41), Some(&exported)).unwrap();
        assert_eq!(restored.group_meta(&gid(51)).unwrap().epoch, 1);
        assert_eq!(restored.group_meta(&gid(52)).unwrap().epoch, 1);
        assert_eq!(restored.group_meta(&gid(51)).unwrap().storage_version, 2);
        assert_eq!(restored.group_meta(&gid(52)).unwrap().storage_version, 2);

        let out = restored
            .stage_outgoing_application(&gid(52), b"roundtrip-ok", conv2)
            .unwrap();
        let wire = find_artifact(&out, ArtifactKind::Application).to_vec();
        restored.commit_staged(out.token).unwrap();
        let inc = bob.stage_process_incoming(&gid(52), &wire, conv2).unwrap();
        assert_eq!(inc.decoded[0].plaintext, b"roundtrip-ok");
        bob.commit_staged(inc.token).unwrap();

        // Craft an SVKC snapshot with track_count = (1u64 << 32) | 1 (would truncate to 1 on 32-bit
        // if cast before checking <= 1024). Must be rejected.
        let mut bad_snapshot = Vec::new();
        bad_snapshot.extend_from_slice(b"SVKC");
        bad_snapshot.push(1);
        put_bytes(&mut bad_snapshot, &dev(41));
        let signer_json = serde_json::to_vec(&alice.signer).unwrap();
        put_bytes(&mut bad_snapshot, &signer_json);
        put_u64(&mut bad_snapshot, (1u64 << 32) | 1);
        assert!(MlsClient::new(&dev(41), Some(&bad_snapshot)).is_err());
    }
}
