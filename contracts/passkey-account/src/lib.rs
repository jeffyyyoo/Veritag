#![no_std]

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contracterror, contractimpl, contracttype,
    crypto::Hash,
    Address, Bytes, BytesN, Env, Vec,
};

const INSTANCE_LIFETIME_THRESHOLD: u32 = 17_280;
const INSTANCE_BUMP_AMOUNT: u32 = 518_400;
const MAX_CLIENT_DATA_JSON_LEN: usize = 1024;
const CHALLENGE_KEY: &[u8] = b"challenge";

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum AccountError {
    UnknownCredential = 1,
    InvalidAuthenticatorData = 2,
    UserNotPresent = 3,
    ChallengeMismatch = 4,
    RecoveryNotConfigured = 5,
    CannotRemoveLastAuthMethod = 6,
    InvalidPublicKey = 7,
    NonceExhausted = 8,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WebAuthnCredential {
    pub credential_id: Bytes,
    pub authenticator_data: Bytes,
    pub client_data_json: Bytes,
    pub signature: BytesN<64>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum AccountSignature {
    WebAuthn(WebAuthnCredential),
    Recovery,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Passkey(Bytes),
    PasskeyCount,
    RecoverySigner,
    Nonce,
}

/// Encodes a 32-byte array into a 43-byte unpadded RFC 4648 base64url string.
pub fn encode_base64url_32(input: &[u8; 32]) -> [u8; 43] {
    let mut out = [0u8; 43];
    let mut i = 0usize;
    let mut j = 0usize;
    while i < 30 {
        let b0 = input[i] as usize;
        let b1 = input[i + 1] as usize;
        let b2 = input[i + 2] as usize;
        out[j] = B64URL_ALPHABET[b0 >> 2];
        out[j + 1] = B64URL_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
        out[j + 2] = B64URL_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)];
        out[j + 3] = B64URL_ALPHABET[b2 & 0x3f];
        i += 3;
        j += 4;
    }
    let b30 = input[30] as usize;
    let b31 = input[31] as usize;
    out[40] = B64URL_ALPHABET[b30 >> 2];
    out[41] = B64URL_ALPHABET[((b30 & 0x03) << 4) | (b31 >> 4)];
    out[42] = B64URL_ALPHABET[(b31 & 0x0f) << 2];
    out
}

fn skip_json_whitespace(json: &[u8], pos: &mut usize) {
    while matches!(json.get(*pos).copied(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
        *pos += 1;
    }
}

fn hex_digit_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn parse_json_string(json: &[u8], pos: &mut usize, expected: Option<&[u8]>) -> Option<bool> {
    if json.get(*pos).copied() != Some(b'"') {
        return None;
    }
    *pos += 1;

    let mut expected_index = 0usize;
    let mut matches = true;
    loop {
        let byte = json.get(*pos).copied()?;
        *pos += 1;
        let decoded = match byte {
            b'"' => {
                return Some(match expected {
                    Some(expected_bytes) => matches && expected_index == expected_bytes.len(),
                    None => true,
                });
            }
            b'\\' => {
                let escape = json.get(*pos).copied()?;
                *pos += 1;
                match escape {
                    b'"' => b'"',
                    b'\\' => b'\\',
                    b'/' => b'/',
                    b'b' => 0x08,
                    b'f' => 0x0c,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'u' => {
                        let digits = json.get(*pos..*pos + 4)?;
                        let mut value = 0u16;
                        for digit in digits {
                            value = (value << 4) | u16::from(hex_digit_value(*digit)?);
                        }
                        *pos += 4;
                        if value <= 0x7f {
                            value as u8
                        } else {
                            0xff
                        }
                    }
                    _ => return None,
                }
            }
            0x00..=0x1f => return None,
            _ => byte,
        };

        if let Some(expected_bytes) = expected {
            if expected_bytes.get(expected_index).copied() != Some(decoded) {
                matches = false;
            }
            expected_index += 1;
        }
    }
}

fn consume_json_literal(json: &[u8], pos: &mut usize, literal: &[u8]) -> bool {
    let end = *pos + literal.len();
    if json.get(*pos..end) == Some(literal) {
        *pos = end;
        true
    } else {
        false
    }
}

fn consume_json_digits(json: &[u8], pos: &mut usize) -> bool {
    let start = *pos;
    while json
        .get(*pos)
        .copied()
        .is_some_and(|byte| byte.is_ascii_digit())
    {
        *pos += 1;
    }
    *pos > start
}

fn parse_json_number(json: &[u8], pos: &mut usize) -> bool {
    if json.get(*pos).copied() == Some(b'-') {
        *pos += 1;
    }

    match json.get(*pos).copied() {
        Some(b'0') => {
            *pos += 1;
            if json
                .get(*pos)
                .copied()
                .is_some_and(|byte| byte.is_ascii_digit())
            {
                return false;
            }
        }
        Some(b'1'..=b'9') => {
            *pos += 1;
            consume_json_digits(json, pos);
        }
        _ => return false,
    }

    if json.get(*pos).copied() == Some(b'.') {
        *pos += 1;
        if !consume_json_digits(json, pos) {
            return false;
        }
    }

    if matches!(json.get(*pos).copied(), Some(b'e' | b'E')) {
        *pos += 1;
        if matches!(json.get(*pos).copied(), Some(b'+' | b'-')) {
            *pos += 1;
        }
        if !consume_json_digits(json, pos) {
            return false;
        }
    }

    true
}

fn parse_json_value(json: &[u8], pos: &mut usize) -> bool {
    match json.get(*pos).copied() {
        Some(b'"') => parse_json_string(json, pos, None).is_some(),
        Some(b't') => consume_json_literal(json, pos, b"true"),
        Some(b'f') => consume_json_literal(json, pos, b"false"),
        Some(b'n') => consume_json_literal(json, pos, b"null"),
        Some(b'-' | b'0'..=b'9') => parse_json_number(json, pos),
        _ => false,
    }
}

fn parse_client_data_challenge(json: &[u8], expected_b64: &[u8; 43]) -> bool {
    let mut pos = 0usize;
    skip_json_whitespace(json, &mut pos);
    if json.get(pos).copied() != Some(b'{') {
        return false;
    }
    pos += 1;
    skip_json_whitespace(json, &mut pos);

    if json.get(pos).copied() == Some(b'}') {
        return false;
    }

    let mut found = false;
    let mut matches = false;
    loop {
        skip_json_whitespace(json, &mut pos);
        let is_challenge_key = match parse_json_string(json, &mut pos, Some(CHALLENGE_KEY)) {
            Some(matches_key) => matches_key,
            None => return false,
        };
        skip_json_whitespace(json, &mut pos);
        if json.get(pos).copied() != Some(b':') {
            return false;
        }
        pos += 1;
        skip_json_whitespace(json, &mut pos);

        if is_challenge_key {
            if found {
                return false;
            }
            found = true;
            if json.get(pos).copied() != Some(b'"') {
                return false;
            }
            matches = match parse_json_string(json, &mut pos, Some(expected_b64.as_slice())) {
                Some(value_matches) => value_matches,
                None => return false,
            };
        } else if !parse_json_value(json, &mut pos) {
            return false;
        }

        skip_json_whitespace(json, &mut pos);
        match json.get(pos).copied() {
            Some(b',') => {
                pos += 1;
            }
            Some(b'}') => {
                pos += 1;
                skip_json_whitespace(json, &mut pos);
                return found && matches && pos == json.len();
            }
            _ => return false,
        }
    }
}

fn contains_challenge_field(client_data_json: &Bytes, expected_b64: &[u8; 43]) -> bool {
    let json_len = client_data_json.len() as usize;
    if !(2..=MAX_CLIENT_DATA_JSON_LEN).contains(&json_len) {
        return false;
    }

    let mut json_buf = [0u8; MAX_CLIENT_DATA_JSON_LEN];
    client_data_json.copy_into_slice(&mut json_buf[..json_len]);
    parse_client_data_challenge(&json_buf[..json_len], expected_b64)
}

#[contract]
pub struct PasskeyAccountContract;

#[contractimpl]
impl PasskeyAccountContract {
    pub fn __constructor(
        env: Env,
        credential_id: Bytes,
        public_key: BytesN<65>,
        recovery: Option<Address>,
    ) {
        if public_key.get(0) != Some(0x04) {
            panic!("invalid uncompressed SEC1 public key prefix");
        }
        env.storage()
            .instance()
            .set(&DataKey::Passkey(credential_id), &public_key);
        env.storage().instance().set(&DataKey::PasskeyCount, &1u32);
        env.storage().instance().set(&DataKey::Nonce, &0u64);
        if let Some(rec) = recovery {
            env.storage().instance().set(&DataKey::RecoverySigner, &rec);
        }
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
    }

    pub fn add_passkey(
        env: Env,
        credential_id: Bytes,
        public_key: BytesN<65>,
    ) -> Result<(), AccountError> {
        env.current_contract_address().require_auth();
        if public_key.get(0) != Some(0x04) {
            return Err(AccountError::InvalidPublicKey);
        }
        let key = DataKey::Passkey(credential_id);
        let is_new = !env.storage().instance().has(&key);
        env.storage().instance().set(&key, &public_key);
        if is_new {
            let count: u32 = env
                .storage()
                .instance()
                .get(&DataKey::PasskeyCount)
                .unwrap_or(0);
            env.storage()
                .instance()
                .set(&DataKey::PasskeyCount, &(count + 1));
        }
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
        Ok(())
    }

    pub fn remove_passkey(env: Env, credential_id: Bytes) -> Result<(), AccountError> {
        env.current_contract_address().require_auth();
        let key = DataKey::Passkey(credential_id);
        if !env.storage().instance().has(&key) {
            return Err(AccountError::UnknownCredential);
        }
        let count: u32 = env
            .storage()
            .instance()
            .get(&DataKey::PasskeyCount)
            .unwrap_or(1);
        let has_recovery = env.storage().instance().has(&DataKey::RecoverySigner);
        if count <= 1 && !has_recovery {
            return Err(AccountError::CannotRemoveLastAuthMethod);
        }
        env.storage().instance().remove(&key);
        env.storage()
            .instance()
            .set(&DataKey::PasskeyCount, &count.saturating_sub(1));
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
        Ok(())
    }

    pub fn set_recovery_signer(env: Env, recovery: Option<Address>) -> Result<(), AccountError> {
        env.current_contract_address().require_auth();
        let count: u32 = env
            .storage()
            .instance()
            .get(&DataKey::PasskeyCount)
            .unwrap_or(0);
        if recovery.is_none() && count == 0 {
            return Err(AccountError::CannotRemoveLastAuthMethod);
        }
        match recovery {
            Some(addr) => env
                .storage()
                .instance()
                .set(&DataKey::RecoverySigner, &addr),
            None => env.storage().instance().remove(&DataKey::RecoverySigner),
        }
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
        Ok(())
    }

    pub fn get_passkey(env: Env, credential_id: Bytes) -> Option<BytesN<65>> {
        env.storage()
            .instance()
            .get(&DataKey::Passkey(credential_id))
    }

    pub fn get_passkey_count(env: Env) -> u32 {
        env.storage()
            .instance()
            .get(&DataKey::PasskeyCount)
            .unwrap_or(0)
    }

    pub fn get_recovery_signer(env: Env) -> Option<Address> {
        env.storage().instance().get(&DataKey::RecoverySigner)
    }

    /// Returns the next account authorization nonce.
    /// WebAuthn clients use SHA256(signature_payload || nonce.to_be_bytes()) as the challenge.
    pub fn get_nonce(env: Env) -> u64 {
        env.storage().instance().get(&DataKey::Nonce).unwrap_or(0)
    }
}

#[contractimpl]
impl CustomAccountInterface for PasskeyAccountContract {
    type Signature = AccountSignature;
    type Error = AccountError;

    #[allow(non_snake_case)]
    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: Self::Signature,
        _auth_contexts: Vec<Context>,
    ) -> Result<(), Self::Error> {
        let nonce = Self::get_nonce(env.clone());
        let next_nonce = nonce.checked_add(1).ok_or(AccountError::NonceExhausted)?;
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);

        match signature {
            AccountSignature::Recovery => {
                let recovery: Address = env
                    .storage()
                    .instance()
                    .get(&DataKey::RecoverySigner)
                    .ok_or(AccountError::RecoveryNotConfigured)?;
                recovery.require_auth();
            }
            AccountSignature::WebAuthn(cred) => {
                let public_key: BytesN<65> = env
                    .storage()
                    .instance()
                    .get(&DataKey::Passkey(cred.credential_id))
                    .ok_or(AccountError::UnknownCredential)?;

                // Authenticator data must be at least 37 bytes (32 rpIdHash + 1 flags + 4 signCount)
                if cred.authenticator_data.len() < 37 {
                    return Err(AccountError::InvalidAuthenticatorData);
                }

                // Byte 32 is flags; bit 0 (0x01) is User Present (UP)
                let flags = cred
                    .authenticator_data
                    .get(32)
                    .ok_or(AccountError::InvalidAuthenticatorData)?;
                if (flags & 0x01) == 0 {
                    return Err(AccountError::UserNotPresent);
                }

                // Bind the challenge to the current sequential account nonce.
                // The nonce is an unsigned 64 bit integer in big endian byte order.
                let mut challenge_payload = Bytes::from_array(&env, &signature_payload.to_array());
                challenge_payload.extend_from_array(&nonce.to_be_bytes());
                let challenge_digest = env.crypto().sha256(&challenge_payload);
                let expected_b64 = encode_base64url_32(&challenge_digest.to_array());
                if !contains_challenge_field(&cred.client_data_json, &expected_b64) {
                    return Err(AccountError::ChallengeMismatch);
                }

                // Compute SHA-256(authenticator_data || SHA-256(client_data_json))
                let client_data_hash = env.crypto().sha256(&cred.client_data_json);
                let mut signed_data = cred.authenticator_data.clone();
                signed_data.extend_from_array(&client_data_hash.to_array());
                let message_digest = env.crypto().sha256(&signed_data);

                // Host trap panics on invalid signature
                env.crypto()
                    .secp256r1_verify(&public_key, &message_digest, &cred.signature);
            }
        }

        // Consume the nonce only after the passkey signature or recovery authorization succeeds.
        env.storage().instance().set(&DataKey::Nonce, &next_nonce);
        Ok(())
    }
}

#[cfg(test)]
mod test;
