#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use svaka_core::kdf::{
    derive_argon2id, Argon2Params, MIN_ITERATIONS, MIN_MEMORY_KIB, MIN_PARALLELISM,
};
use svaka_core::mls::MlsClient;

#[derive(Debug, Arbitrary)]
enum CoreFuzzInput {
    FromSnapshot {
        device_id: [u8; 32],
        snapshot: Vec<u8>,
    },
    ReloadGroup {
        device_id: [u8; 32],
        group_id: [u8; 32],
        storage_version: u64,
        seed_initial_group: bool,
        payload: Vec<u8>,
        second_payload: Vec<u8>,
    },
    StageJoinFromWelcome {
        device_id: [u8; 32],
        welcome_wire: Vec<u8>,
        conversation_id: Vec<u8>,
    },
    StageProcessIncoming {
        device_id: [u8; 32],
        group_id: [u8; 32],
        seed_group: bool,
        wire: Vec<u8>,
        conversation_id: Vec<u8>,
    },
    DeriveArgon2id {
        raw_memory_kib: u32,
        raw_iterations: u32,
        raw_parallelism: u32,
        out_len: u8,
        salt: Vec<u8>,
        password: Vec<u8>,
    },
}

fuzz_target!(|input: CoreFuzzInput| {
    let _ = svaka_core::hello();
    match input {
        CoreFuzzInput::FromSnapshot {
            device_id,
            snapshot,
        } => {
            if !snapshot.is_empty() {
                if let Ok(client) = MlsClient::new(&device_id, Some(&snapshot)) {
                    let _ = client.export_state();
                }
            }
        }
        CoreFuzzInput::ReloadGroup {
            device_id,
            group_id,
            storage_version,
            seed_initial_group,
            payload,
            second_payload,
        } => {
            if let Ok(mut client) = MlsClient::new(&device_id, None) {
                if seed_initial_group {
                    let mut initial_gid = group_id;
                    initial_gid[0] ^= 0x5A;
                    if let Ok(staged) = client.stage_create_group(&initial_gid, b"fuzz-init") {
                        let _ = client.commit_staged(staged.token);
                    }
                }
                let _ = client.reload_group_from_storage(&group_id, storage_version, &payload);
                if !second_payload.is_empty() {
                    let _ = client.reload_group_from_storage(
                        &group_id,
                        storage_version.saturating_add(1),
                        &second_payload,
                    );
                }
            }
        }
        CoreFuzzInput::StageJoinFromWelcome {
            device_id,
            welcome_wire,
            conversation_id,
        } => {
            if let Ok(mut client) = MlsClient::new(&device_id, None) {
                let _ = client.stage_join_from_welcome(&welcome_wire, &conversation_id);
            }
        }
        CoreFuzzInput::StageProcessIncoming {
            device_id,
            group_id,
            seed_group,
            wire,
            conversation_id,
        } => {
            if let Ok(mut client) = MlsClient::new(&device_id, None) {
                if seed_group {
                    if let Ok(staged) = client.stage_create_group(&group_id, &conversation_id) {
                        let _ = client.commit_staged(staged.token);
                    }
                }
                let _ = client.stage_process_incoming(&group_id, &wire, &conversation_id);
            }
        }
        CoreFuzzInput::DeriveArgon2id {
            raw_memory_kib,
            raw_iterations,
            raw_parallelism,
            out_len,
            salt,
            password,
        } => {
            // Exercise bounds validation across arbitrary raw parameters.
            let _ = Argon2Params::new(raw_memory_kib, raw_iterations, raw_parallelism);
            // Exercise KDF execution with tightly capped cost parameters to avoid OOM/timeouts.
            if let Ok(capped_params) =
                Argon2Params::new(MIN_MEMORY_KIB, MIN_ITERATIONS, MIN_PARALLELISM)
            {
                let capped_pw = &password[..password.len().min(256)];
                let _ = derive_argon2id(capped_pw, &salt, capped_params, out_len as usize);
            }
        }
    }
});
