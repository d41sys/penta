//! Keyed and newer Decoder transforms: AES (ECB, CBC, GCM), HMAC-SHA1/256/384/512, SHA-384 and
//! SHA-3, and JWT signing and verification (HS256/384/512, RS256, ES256) with the workspace's
//! key list.
//!
//! Key material never appears in an error or a `Debug` string.

use std::fmt;
use std::io;

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes_gcm::aead::Aead;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use penta_policy::{FsConfinementError, WorkspaceRoot};
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, KeyPair as _, RsaKeyPair, UnparsedPublicKey};
use ring::{hmac, rsa};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha384};

const AES_BLOCK: usize = 16;
const GCM_IV: usize = 12;

/// Block cipher mode of an [`aes`] step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AesMode {
    Ecb,
    Cbc,
    /// Galois/counter mode: a 12-byte IV, the 16-byte tag after the cipher text.
    Gcm,
}

/// Digest of an [`hmac_digest`] step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HmacAlgorithm {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl HmacAlgorithm {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Sha1 => "HMAC-SHA1",
            Self::Sha256 => "HMAC-SHA256",
            Self::Sha384 => "HMAC-SHA384",
            Self::Sha512 => "HMAC-SHA512",
        }
    }

    fn ring(self) -> hmac::Algorithm {
        match self {
            Self::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Self::Sha256 => hmac::HMAC_SHA256,
            Self::Sha384 => hmac::HMAC_SHA384,
            Self::Sha512 => hmac::HMAC_SHA512,
        }
    }
}

/// HMAC of `msg` under `key`.
#[must_use]
pub fn hmac_digest(algorithm: HmacAlgorithm, key: &[u8], msg: &[u8]) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(algorithm.ring(), key), msg)
        .as_ref()
        .to_vec()
}

#[must_use]
pub fn sha384(msg: &[u8]) -> Vec<u8> {
    Sha384::digest(msg).to_vec()
}

/// SHA-3 (FIPS 202) of `msg` with an output of `bits` (224, 256, 384 or 512).
#[must_use]
pub fn sha3(bits: Sha3Bits, msg: &[u8]) -> Vec<u8> {
    let out_len = bits as usize / 8;
    let rate = 200 - 2 * out_len;
    let mut state = [0_u64; 25];
    let mut chunks = msg.chunks_exact(rate);
    for block in chunks.by_ref() {
        absorb(&mut state, block);
        keccak_f(&mut state);
    }
    let mut last = vec![0_u8; rate];
    let rest = chunks.remainder();
    last[..rest.len()].copy_from_slice(rest);
    last[rest.len()] ^= 0x06;
    last[rate - 1] ^= 0x80;
    absorb(&mut state, &last);
    keccak_f(&mut state);
    state
        .iter()
        .flat_map(|lane| lane.to_le_bytes())
        .take(out_len)
        .collect()
}

/// Output size of a [`sha3`] digest, in bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Sha3Bits {
    #[serde(rename = "224")]
    B224 = 224,
    #[serde(rename = "256")]
    B256 = 256,
    #[serde(rename = "384")]
    B384 = 384,
    #[serde(rename = "512")]
    B512 = 512,
}

fn absorb(state: &mut [u64; 25], block: &[u8]) {
    for (lane, bytes) in state.iter_mut().zip(block.as_chunks::<8>().0) {
        let mut word = [0_u8; 8];
        word.copy_from_slice(bytes);
        *lane ^= u64::from_le_bytes(word);
    }
}

/// Keccak-f[1600] round constants.
const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808A,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808B,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008A,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000A,
    0x0000_0000_8000_808B,
    0x8000_0000_0000_008B,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800A,
    0x8000_0000_8000_000A,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Rotation of lane `x + 5y`.
const KECCAK_ROT: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

fn keccak_f(a: &mut [u64; 25]) {
    for rc in KECCAK_RC {
        let mut c = [0_u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        let mut b = [0_u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = a[x + 5 * y].rotate_left(KECCAK_ROT[x + 5 * y]);
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }
        a[0] ^= rc;
    }
}

enum AnyAes {
    A128(aes::Aes128),
    A192(aes::Aes192),
    A256(aes::Aes256),
}

impl AnyAes {
    fn new(key: &[u8]) -> Result<Self, String> {
        let bad = |_| "the key could not be used".to_string();
        match key.len() {
            16 => aes::Aes128::new_from_slice(key)
                .map(Self::A128)
                .map_err(bad),
            24 => aes::Aes192::new_from_slice(key)
                .map(Self::A192)
                .map_err(bad),
            32 => aes::Aes256::new_from_slice(key)
                .map(Self::A256)
                .map_err(bad),
            n => Err(format!("an AES key is 16, 24 or 32 bytes; this one is {n}")),
        }
    }

    fn encrypt(&self, block: &mut [u8]) {
        let block = GenericArray::from_mut_slice(block);
        match self {
            Self::A128(c) => c.encrypt_block(block),
            Self::A192(c) => c.encrypt_block(block),
            Self::A256(c) => c.encrypt_block(block),
        }
    }

    fn decrypt(&self, block: &mut [u8]) {
        let block = GenericArray::from_mut_slice(block);
        match self {
            Self::A128(c) => c.decrypt_block(block),
            Self::A192(c) => c.decrypt_block(block),
            Self::A256(c) => c.decrypt_block(block),
        }
    }
}

/// AES-encrypt or decrypt `input`. ECB and CBC use PKCS#7 padding when `padding` is set (else
/// the data must be whole blocks); CBC takes a 16-byte IV, GCM a 12-byte one and puts its tag
/// after the cipher text.
pub fn aes(
    mode: AesMode,
    encrypt: bool,
    key: &[u8],
    iv: &[u8],
    padding: bool,
    input: &[u8],
) -> Result<Vec<u8>, String> {
    if mode == AesMode::Gcm {
        return aes_gcm(encrypt, key, iv, input);
    }
    let cipher = AnyAes::new(key)?;
    let mut chain: Option<[u8; AES_BLOCK]> =
        match mode {
            AesMode::Cbc => Some(iv.try_into().map_err(|_| {
                format!("CBC needs a {AES_BLOCK}-byte IV; this one is {}", iv.len())
            })?),
            _ => None,
        };
    if encrypt {
        let mut data = input.to_vec();
        if padding {
            let pad = AES_BLOCK - data.len() % AES_BLOCK;
            data.extend(std::iter::repeat_n(pad as u8, pad));
        } else if !data.len().is_multiple_of(AES_BLOCK) {
            return Err(whole_blocks());
        }
        for block in data.as_chunks_mut::<AES_BLOCK>().0 {
            if let Some(prev) = &chain {
                block.iter_mut().zip(prev).for_each(|(b, p)| *b ^= p);
            }
            cipher.encrypt(block);
            if let Some(prev) = &mut chain {
                prev.copy_from_slice(block);
            }
        }
        return Ok(data);
    }
    if !input.len().is_multiple_of(AES_BLOCK) || (padding && input.is_empty()) {
        return Err(whole_blocks());
    }
    let mut data = input.to_vec();
    for block in data.as_chunks_mut::<AES_BLOCK>().0 {
        let mut cipher_text = [0_u8; AES_BLOCK];
        cipher_text.copy_from_slice(block);
        cipher.decrypt(block);
        if let Some(prev) = &mut chain {
            block.iter_mut().zip(prev.iter()).for_each(|(b, p)| *b ^= p);
            *prev = cipher_text;
        }
    }
    if padding {
        let pad = usize::from(data.last().copied().unwrap_or(0));
        let ok = (1..=AES_BLOCK).contains(&pad)
            && data[data.len() - pad..]
                .iter()
                .all(|&b| usize::from(b) == pad);
        if !ok {
            return Err(
                "the padding is wrong: the key or the IV is wrong, or the data is not what this mode made"
                    .into(),
            );
        }
        data.truncate(data.len() - pad);
    }
    Ok(data)
}

fn whole_blocks() -> String {
    format!(
        "the data is not a whole number of {AES_BLOCK}-byte blocks, which this mode and padding need"
    )
}

fn aes_gcm(encrypt: bool, key: &[u8], iv: &[u8], input: &[u8]) -> Result<Vec<u8>, String> {
    if iv.len() != GCM_IV {
        return Err(format!(
            "GCM needs a {GCM_IV}-byte IV; this one is {}",
            iv.len()
        ));
    }
    let nonce = GenericArray::from_slice(iv);
    let failed = |_| {
        if encrypt {
            "AES-GCM could not encrypt the data".to_string()
        } else {
            "authentication failed: the key, the IV or the data is wrong".to_string()
        }
    };
    macro_rules! run {
        ($cipher:ty) => {{
            let c = <$cipher>::new_from_slice(key).map_err(|_| "the key could not be used")?;
            if encrypt {
                c.encrypt(nonce, input).map_err(failed)
            } else {
                c.decrypt(nonce, input).map_err(failed)
            }
        }};
    }
    match key.len() {
        16 => run!(aes_gcm::Aes128Gcm),
        24 => run!(aes_gcm::AesGcm<aes::Aes192, aes_gcm::aead::consts::U12>),
        32 => run!(aes_gcm::Aes256Gcm),
        n => Err(format!("an AES key is 16, 24 or 32 bytes; this one is {n}")),
    }
}

// ---- JWT -------------------------------------------------------------------------------------

/// Signature algorithms the Decoder signs and verifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtAlgorithm {
    Hs256,
    Hs384,
    Hs512,
    Rs256,
    Es256,
}

impl JwtAlgorithm {
    pub const ALL: [Self; 5] = [
        Self::Hs256,
        Self::Hs384,
        Self::Hs512,
        Self::Rs256,
        Self::Es256,
    ];

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Hs256 => "HS256",
            Self::Hs384 => "HS384",
            Self::Hs512 => "HS512",
            Self::Rs256 => "RS256",
            Self::Es256 => "ES256",
        }
    }

    fn parse(name: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|a| a.name() == name)
            .ok_or_else(|| {
                if name.eq_ignore_ascii_case("none") {
                    "alg \"none\" has no signature".to_string()
                } else {
                    format!("alg \"{name}\" is not one of HS256, HS384, HS512, RS256, ES256")
                }
            })
    }

    fn hmac(self) -> Option<hmac::Algorithm> {
        match self {
            Self::Hs256 => Some(hmac::HMAC_SHA256),
            Self::Hs384 => Some(hmac::HMAC_SHA384),
            Self::Hs512 => Some(hmac::HMAC_SHA512),
            Self::Rs256 | Self::Es256 => None,
        }
    }
}

/// One key of the workspace's JWT key list: an HMAC secret as typed (or an `oct` JWK), or an
/// RSA / P-256 key as PEM (PKCS#8, PKCS#1, SubjectPublicKeyInfo) or JWK.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtKey {
    pub name: String,
    pub material: String,
}

impl fmt::Debug for JwtKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtKey")
            .field("name", &self.name)
            .field("material", &"<redacted>")
            .finish()
    }
}

/// Where the key list lives in the workspace. The `.penta-vault` prefix keeps it out of the
/// Notes file list and its editors.
pub const JWT_KEYS_FILE: &str = ".penta-vault-jwt-keys.json";

/// The workspace's JWT keys; none when the file is not there yet.
pub fn load_jwt_keys(root: &WorkspaceRoot) -> Result<Vec<JwtKey>, String> {
    match root.read_to_string(JWT_KEYS_FILE) {
        Ok(text) => serde_json::from_str(&text)
            .map_err(|e| format!("the JWT key list is not valid JSON (line {})", e.line())),
        Err(FsConfinementError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("could not read the JWT key list: {e}")),
    }
}

/// Replace the workspace's JWT keys.
pub fn save_jwt_keys(root: &WorkspaceRoot, keys: &[JwtKey]) -> Result<(), String> {
    let text = serde_json::to_vec_pretty(keys).map_err(|e| e.to_string())?;
    root.write_private_atomic(JWT_KEYS_FILE, &text)
        .map_err(|e| format!("could not save the JWT key list: {e}"))
}

/// The outcome of [`jwt_verify`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JwtVerification {
    pub algorithm: &'static str,
    pub valid: bool,
}

/// Sign `payload` under `header` (both JSON text, encoded as typed) with the algorithm the
/// header's `alg` names, giving the compact token.
pub fn jwt_sign(header: &str, payload: &str, key: &str) -> Result<String, String> {
    let alg = header_alg(header.as_bytes())?;
    let input = format!(
        "{}.{}",
        B64_URL.encode(header.as_bytes()),
        B64_URL.encode(payload.as_bytes())
    );
    let sig = sign(alg, key, input.as_bytes())?;
    Ok(format!("{input}.{}", B64_URL.encode(sig)))
}

/// Check a compact token's signature with `key`, for the algorithm its header names.
pub fn jwt_verify(token: &str, key: &str) -> Result<JwtVerification, String> {
    let token = token.trim();
    let token = token
        .strip_prefix("Bearer ")
        .or_else(|| token.strip_prefix("bearer "))
        .unwrap_or(token);
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("a JWT has three parts separated by dots".into());
    };
    let header = B64_URL
        .decode(h)
        .map_err(|_| "the header is not Base64URL".to_string())?;
    let alg = header_alg(&header)?;
    let sig = B64_URL
        .decode(s)
        .map_err(|_| "the signature is not Base64URL".to_string())?;
    let input = &token.as_bytes()[..h.len() + 1 + p.len()];
    Ok(JwtVerification {
        algorithm: alg.name(),
        valid: verify(alg, key, input, &sig)?,
    })
}

fn header_alg(header: &[u8]) -> Result<JwtAlgorithm, String> {
    let value: Value =
        serde_json::from_slice(header).map_err(|_| "the header is not JSON".to_string())?;
    let alg = value
        .get("alg")
        .and_then(Value::as_str)
        .ok_or_else(|| "the header has no \"alg\"".to_string())?;
    JwtAlgorithm::parse(alg)
}

fn sign(alg: JwtAlgorithm, key: &str, input: &[u8]) -> Result<Vec<u8>, String> {
    if let Some(h) = alg.hmac() {
        let secret = hmac_secret(key)?;
        return Ok(hmac::sign(&hmac::Key::new(h, &secret), input)
            .as_ref()
            .to_vec());
    }
    let rng = SystemRandom::new();
    match (alg, parse_key(key)?) {
        (JwtAlgorithm::Rs256, Parsed::RsaPrivate(pair)) => {
            let mut sig = vec![0_u8; pair.public().modulus_len()];
            pair.sign(&signature::RSA_PKCS1_SHA256, &rng, input, &mut sig)
                .map_err(|_| "RS256 signing failed".to_string())?;
            Ok(sig)
        }
        (JwtAlgorithm::Es256, Parsed::EcPrivate(pair)) => pair
            .sign(&rng, input)
            .map(|s| s.as_ref().to_vec())
            .map_err(|_| "ES256 signing failed".to_string()),
        (_, Parsed::RsaPublic(_) | Parsed::EcPublic(_)) => {
            Err("signing needs a private key; this one is public".into())
        }
        (alg, _) => Err(format!("this key is not a key for {}", alg.name())),
    }
}

fn verify(alg: JwtAlgorithm, key: &str, input: &[u8], sig: &[u8]) -> Result<bool, String> {
    if let Some(h) = alg.hmac() {
        let secret = hmac_secret(key)?;
        return Ok(hmac::verify(&hmac::Key::new(h, &secret), input, sig).is_ok());
    }
    let rsa_alg = &signature::RSA_PKCS1_2048_8192_SHA256;
    let ec_alg = &signature::ECDSA_P256_SHA256_FIXED;
    Ok(match (alg, parse_key(key)?) {
        (JwtAlgorithm::Rs256, Parsed::RsaPrivate(pair)) => {
            UnparsedPublicKey::new(rsa_alg, pair.public().as_ref())
                .verify(input, sig)
                .is_ok()
        }
        (JwtAlgorithm::Rs256, Parsed::RsaPublic(RsaPublic::Der(der))) => {
            UnparsedPublicKey::new(rsa_alg, der)
                .verify(input, sig)
                .is_ok()
        }
        (JwtAlgorithm::Rs256, Parsed::RsaPublic(RsaPublic::Components { n, e })) => {
            rsa::PublicKeyComponents { n, e }
                .verify(rsa_alg, input, sig)
                .is_ok()
        }
        (JwtAlgorithm::Es256, Parsed::EcPrivate(pair)) => {
            UnparsedPublicKey::new(ec_alg, pair.public_key().as_ref())
                .verify(input, sig)
                .is_ok()
        }
        (JwtAlgorithm::Es256, Parsed::EcPublic(point)) => UnparsedPublicKey::new(ec_alg, point)
            .verify(input, sig)
            .is_ok(),
        (alg, _) => return Err(format!("this key is not a key for {}", alg.name())),
    })
}

/// An HMAC secret: an `oct` JWK's `k`, or the text as typed.
fn hmac_secret(key: &str) -> Result<Vec<u8>, String> {
    if key.is_empty() {
        return Err("enter the secret".into());
    }
    match serde_json::from_str::<Value>(key.trim()) {
        Ok(Value::Object(jwk)) => {
            if jwk.get("kty").and_then(Value::as_str) != Some("oct") {
                return Err("an HMAC key is a secret or a JWK with \"kty\": \"oct\"".into());
            }
            jwk_bytes(&Value::Object(jwk), "k")
        }
        _ => Ok(key.as_bytes().to_vec()),
    }
}

enum RsaPublic {
    Der(Vec<u8>),
    Components { n: Vec<u8>, e: Vec<u8> },
}

enum Parsed {
    RsaPrivate(RsaKeyPair),
    RsaPublic(RsaPublic),
    EcPrivate(EcdsaKeyPair),
    EcPublic(Vec<u8>),
}

fn parse_key(key: &str) -> Result<Parsed, String> {
    let key = key.trim();
    if key.starts_with('{') {
        let jwk: Value =
            serde_json::from_str(key).map_err(|_| "the key is not valid JSON".to_string())?;
        return parse_jwk(&jwk);
    }
    let (label, der) = pem(key)?;
    let rng = SystemRandom::new();
    let rejected = |what: &str| format!("the {what} could not be read");
    match label.as_str() {
        "PRIVATE KEY" => RsaKeyPair::from_pkcs8(&der)
            .map(Parsed::RsaPrivate)
            .or_else(|_| {
                EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &der, &rng)
                    .map(Parsed::EcPrivate)
            })
            .map_err(|_| rejected("PKCS#8 private key (RSA or P-256)")),
        "RSA PRIVATE KEY" => RsaKeyPair::from_der(&der)
            .map(Parsed::RsaPrivate)
            .map_err(|_| rejected("RSA private key")),
        "RSA PUBLIC KEY" => Ok(Parsed::RsaPublic(RsaPublic::Der(der))),
        "PUBLIC KEY" => {
            let (is_ec, bits) = spki(&der).ok_or_else(|| rejected("public key"))?;
            Ok(if is_ec {
                Parsed::EcPublic(bits)
            } else {
                Parsed::RsaPublic(RsaPublic::Der(bits))
            })
        }
        "EC PRIVATE KEY" => Err(
            "a P-256 private key must be PKCS#8 (BEGIN PRIVATE KEY); convert it with `openssl pkcs8 -topk8 -nocrypt`"
                .into(),
        ),
        other => Err(format!("a \"{other}\" PEM block is not a key this tool reads")),
    }
}

fn parse_jwk(jwk: &Value) -> Result<Parsed, String> {
    let has = |name: &str| jwk.get(name).is_some();
    match jwk.get("kty").and_then(Value::as_str) {
        Some("RSA") if has("d") => {
            let part = |name| jwk_bytes(jwk, name);
            let components = rsa::KeyPairComponents {
                public_key: rsa::PublicKeyComponents {
                    n: part("n")?,
                    e: part("e")?,
                },
                d: part("d")?,
                p: part("p")?,
                q: part("q")?,
                dP: part("dp")?,
                dQ: part("dq")?,
                qInv: part("qi")?,
            };
            RsaKeyPair::from_components(&components)
                .map(Parsed::RsaPrivate)
                .map_err(|_| "the RSA JWK could not be read".to_string())
        }
        Some("RSA") => Ok(Parsed::RsaPublic(RsaPublic::Components {
            n: jwk_bytes(jwk, "n")?,
            e: jwk_bytes(jwk, "e")?,
        })),
        Some("EC") => {
            if jwk.get("crv").and_then(Value::as_str) != Some("P-256") {
                return Err("only P-256 EC keys are supported".into());
            }
            let mut point = vec![0x04];
            point.extend(jwk_bytes(jwk, "x")?);
            point.extend(jwk_bytes(jwk, "y")?);
            if !has("d") {
                return Ok(Parsed::EcPublic(point));
            }
            EcdsaKeyPair::from_private_key_and_public_key(
                &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                &jwk_bytes(jwk, "d")?,
                &point,
                &SystemRandom::new(),
            )
            .map(Parsed::EcPrivate)
            .map_err(|_| "the EC JWK could not be read".to_string())
        }
        Some("oct") => Err("an \"oct\" JWK is an HMAC secret; use it with HS256/384/512".into()),
        _ => Err("the JWK needs \"kty\" RSA, EC or oct".into()),
    }
}

fn jwk_bytes(jwk: &Value, name: &str) -> Result<Vec<u8>, String> {
    let text = jwk
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("the JWK has no \"{name}\""))?;
    B64_URL
        .decode(text.trim_end_matches('='))
        .map_err(|_| format!("the JWK's \"{name}\" is not Base64URL"))
}

/// The label and DER bytes of the first PEM block in `text`.
fn pem(text: &str) -> Result<(String, Vec<u8>), String> {
    let not_pem = || "the key is neither PEM nor a JWK".to_string();
    let begin = text.find("-----BEGIN ").ok_or_else(not_pem)?;
    let after = &text[begin + "-----BEGIN ".len()..];
    let label_end = after.find("-----").ok_or_else(not_pem)?;
    let label = after[..label_end].to_string();
    let body = &after[label_end + 5..];
    let end = body.find("-----END ").ok_or_else(not_pem)?;
    let b64: String = body[..end]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| "the PEM body is not Base64".to_string())?;
    Ok((label, der))
}

/// One DER element: its tag, its contents and what follows it.
fn der_element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n]
            .iter()
            .fold(0_usize, |acc, &b| (acc << 8) | usize::from(b));
        (len, &rest[n..])
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

/// The id-ecPublicKey object identifier (1.2.840.10045.2.1), DER-encoded.
const EC_PUBLIC_KEY_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

/// Whether a SubjectPublicKeyInfo holds an EC key, and its public key bits.
fn spki(der: &[u8]) -> Option<(bool, Vec<u8>)> {
    let (0x30, body, _) = der_element(der)? else {
        return None;
    };
    let (0x30, algorithm, rest) = der_element(body)? else {
        return None;
    };
    let (0x06, oid, _) = der_element(algorithm)? else {
        return None;
    };
    let (0x03, bits, _) = der_element(rest)? else {
        return None;
    };
    let (&0, key) = bits.split_first()? else {
        return None;
    };
    Some((oid == EC_PUBLIC_KEY_OID, key.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap_or_default()
    }

    #[test]
    fn sha3_and_sha384_match_the_fips_vectors() {
        assert_eq!(
            hex::encode(sha3(Sha3Bits::B256, b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            hex::encode(sha3(Sha3Bits::B256, b"abc")),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            hex::encode(sha3(Sha3Bits::B224, b"abc")),
            "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf"
        );
        assert_eq!(
            hex::encode(sha3(Sha3Bits::B384, b"abc")),
            "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25"
        );
        assert_eq!(
            hex::encode(sha3(Sha3Bits::B512, b"abc")),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
        // Two blocks of input: 200 bytes is longer than SHA3-256's 136-byte rate.
        assert_eq!(
            hex::encode(sha3(Sha3Bits::B256, &[0xa3; 200])),
            "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787"
        );
        assert_eq!(
            hex::encode(sha384(b"abc")),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
    }

    #[test]
    fn hmac_matches_rfc_2202_and_4231() {
        let (key, msg) = (
            b"Jefe".as_slice(),
            b"what do ya want for nothing?".as_slice(),
        );
        let cases = [
            (
                HmacAlgorithm::Sha1,
                "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
            ),
            (
                HmacAlgorithm::Sha256,
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
            (
                HmacAlgorithm::Sha384,
                "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
            ),
            (
                HmacAlgorithm::Sha512,
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
            ),
        ];
        for (alg, want) in cases {
            assert_eq!(hex::encode(hmac_digest(alg, key, msg)), want, "{alg:?}");
        }
    }

    #[test]
    fn aes_ecb_and_cbc_match_sp_800_38a_and_round_trip() -> Result<(), String> {
        let key = unhex("2b7e151628aed2a6abf7158809cf4f3c");
        let iv = unhex("000102030405060708090a0b0c0d0e0f");
        let plain = unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        let ecb = aes(AesMode::Ecb, true, &key, &[], false, &plain)?;
        assert_eq!(
            hex::encode(&ecb),
            "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf"
        );
        let cbc = aes(AesMode::Cbc, true, &key, &iv, false, &plain)?;
        assert_eq!(
            hex::encode(&cbc),
            "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
        );
        assert_eq!(aes(AesMode::Cbc, false, &key, &iv, false, &cbc)?, plain);
        // AES-256 ECB, F.1.5.
        let key256 = unhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        assert_eq!(
            hex::encode(aes(AesMode::Ecb, true, &key256, &[], false, &plain[..16])?),
            "f3eed1bdb5d2a03c064b5a7e3db181f8"
        );
        // With PKCS#7 a whole extra block of padding is added and removed again.
        let padded = aes(AesMode::Cbc, true, &key, &iv, true, b"hello")?;
        assert_eq!(padded.len(), 16);
        assert_eq!(
            aes(AesMode::Cbc, false, &key, &iv, true, &padded)?,
            b"hello"
        );
        assert!(aes(AesMode::Ecb, true, &key, &[], false, b"short").is_err());
        assert!(aes(AesMode::Cbc, true, &key, &iv[..8], true, b"x").is_err());
        assert!(aes(AesMode::Ecb, true, &key[..5], &[], true, b"x").is_err());
        let wrong_key = unhex("000102030405060708090a0b0c0d0e0f");
        assert!(aes(AesMode::Cbc, false, &wrong_key, &iv, true, &padded).is_err());
        Ok(())
    }

    #[test]
    fn aes_gcm_matches_the_gcm_spec_and_refuses_a_bad_tag() -> Result<(), String> {
        // McGrew & Viega, test case 2: zero key, zero IV, one zero block.
        let key = [0_u8; 16];
        let iv = [0_u8; 12];
        let sealed = aes(AesMode::Gcm, true, &key, &iv, true, &[0_u8; 16])?;
        assert_eq!(
            hex::encode(&sealed),
            "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf"
        );
        assert_eq!(
            aes(AesMode::Gcm, false, &key, &iv, true, &sealed)?,
            [0_u8; 16]
        );
        let mut tampered = sealed;
        tampered[0] ^= 1;
        assert!(aes(AesMode::Gcm, false, &key, &iv, true, &tampered).is_err());
        assert!(aes(AesMode::Gcm, true, &key, &[0; 16], true, b"x").is_err());
        Ok(())
    }

    const PAYLOAD: &str =
        "{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}";
    const RFC_RSA_JWK: &str = r#"{"kty":"RSA","n":"ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ","e":"AQAB","d":"Eq5xpGnNCivDflJsRQBXHx1hdR1k6Ulwe2JZD50LpXyWPEAeP88vLNO97IjlA7_GQ5sLKMgvfTeXZx9SE-7YwVol2NXOoAJe46sui395IW_GO-pWJ1O0BkTGoVEn2bKVRUCgu-GjBVaYLU6f3l9kJfFNS3E0QbVdxzubSu3Mkqzjkn439X0M_V51gfpRLI9JYanrC4D4qAdGcopV_0ZHHzQlBjudU2QvXt4ehNYTCBr6XCLQUShb1juUO1ZdiYoFaFQT5Tw8bGUl_x_jTj3ccPDVZFD9pIuhLhBOneufuBiB4cS98l2SR_RQyGWSeWjnczT0QU91p1DhOVRuOopznQ","p":"4BzEEOtIpmVdVEZNCqS7baC4crd0pqnRH_5IB3jw3bcxGn6QLvnEtfdUdiYrqBdss1l58BQ3KhooKeQTa9AB0Hw_Py5PJdTJNPY8cQn7ouZ2KKDcmnPGBY5t7yLc1QlQ5xHdwW1VhvKn-nXqhJTBgIPgtldC-KDV5z-y2XDwGUc","q":"uQPEfgmVtjL0Uyyx88GZFF1fOunH3-7cepKmtH4pxhtCoHqpWmT8YAmZxaewHgHAjLYsp1ZSe7zFYHj7C6ul7TjeLQeZD_YwD66t62wDmpe_HlB-TnBA-njbglfIsRLtXlnDzQkv5dTltRJ11BKBBypeeF6689rjcJIDEz9RWdc","dp":"BwKfV3Akq5_MFZDFZCnW-wzl-CCo83WoZvnLQwCTeDv8uzluRSnm71I3QCLdhrqE2e9YkxvuxdBfpT_PI7Yz-FOKnu1R6HsJeDCjn12Sk3vmAktV2zb34MCdy7cpdTh_YVr7tss2u6vneTwrA86rZtu5Mbr1C1XsmvkxHQAdYo0","dq":"h_96-mK1R_7glhsum81dZxjTnYynPbZpHziZjeeHcXYsXaaMwkOlODsWa7I9xXDoRwbKgB719rrmI2oKr6N3Do9U0ajaHF-NKJnwgjMd2w9cjz3_-kyNlxAr2v4IKhGNpmM5iIgOS1VZnOZ68m6_pbLBSp3nssTdlqvd0tIiTHU","qi":"IYd7DHOhrWvxkwPQsRM2tOgrjbcrfvtQJipd-DlcxyVuuM9sQLdgjVk2oy26F0EmpScGLq2MowX7fhd_QJQ3ydy5cY7YIBi87w93IKLEdfnbJtoOPLUW0ITrJReOgo1cq9SbsxYawBgfp_gh6A5603k2-ZQwVK0JKSHuLFkuQ3U"}"#;
    const RFC_RS256_TOKEN: &str = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw";

    #[test]
    fn hs256_signs_and_verifies_the_rfc_7515_example() -> Result<(), String> {
        let key = r#"{"kty":"oct","k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"}"#;
        let token = jwt_sign("{\"typ\":\"JWT\",\r\n \"alg\":\"HS256\"}", PAYLOAD, key)?;
        assert_eq!(
            token,
            "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        );
        assert!(jwt_verify(&token, key)?.valid);
        assert!(!jwt_verify(&token, "another secret")?.valid);
        for alg in ["HS384", "HS512"] {
            let t = jwt_sign(&format!("{{\"alg\":\"{alg}\"}}"), "{}", "s3cret")?;
            let v = jwt_verify(&format!("Bearer {t}"), "s3cret")?;
            assert_eq!((v.algorithm, v.valid), (alg, true));
        }
        assert!(jwt_sign("{\"alg\":\"none\"}", "{}", "x").is_err());
        Ok(())
    }

    #[test]
    fn rs256_reproduces_and_verifies_the_rfc_7515_example() -> Result<(), String> {
        let key = RFC_RSA_JWK;
        let token = jwt_sign("{\"alg\":\"RS256\"}", PAYLOAD, key)?;
        assert_eq!(token, RFC_RS256_TOKEN);
        assert!(jwt_verify(RFC_RS256_TOKEN, key)?.valid);
        let public: Value = serde_json::from_str(key).map_err(|e| e.to_string())?;
        let public =
            serde_json::json!({"kty": "RSA", "n": public["n"], "e": public["e"]}).to_string();
        assert!(jwt_verify(RFC_RS256_TOKEN, &public)?.valid);
        // One signature character changed (not the last, whose low bits must stay zero).
        let at = RFC_RS256_TOKEN.len() - 10;
        let swap = if &RFC_RS256_TOKEN[at..=at] == "A" {
            "B"
        } else {
            "A"
        };
        let forged = format!(
            "{}{swap}{}",
            &RFC_RS256_TOKEN[..at],
            &RFC_RS256_TOKEN[at + 1..]
        );
        assert!(!jwt_verify(&forged, &public)?.valid);
        assert!(jwt_sign("{\"alg\":\"RS256\"}", "{}", &public).is_err());
        assert!(jwt_verify(RFC_RS256_TOKEN, "a shared secret").is_err());
        Ok(())
    }

    #[test]
    fn es256_verifies_the_rfc_7515_example_and_its_own_signatures() -> Result<(), String> {
        let private = r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","d":"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"}"#;
        let public = r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#;
        let rfc = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";
        assert!(jwt_verify(rfc, public)?.valid);
        let ours = jwt_sign("{\"alg\":\"ES256\"}", PAYLOAD, private)?;
        assert!(jwt_verify(&ours, public)?.valid);
        assert!(jwt_verify(&ours, private)?.valid);
        Ok(())
    }

    #[test]
    fn pem_public_keys_are_read_from_subject_public_key_info() -> Result<(), String> {
        // The RFC 7515 A.3 key as SubjectPublicKeyInfo.
        let point = [
            unhex("04"),
            B64_URL
                .decode("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU")
                .map_err(|e| e.to_string())?,
            B64_URL
                .decode("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0")
                .map_err(|e| e.to_string())?,
        ]
        .concat();
        let mut der = unhex("3059301306072a8648ce3d020106082a8648ce3d030107034200");
        der.extend(&point);
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(&der)
        );
        let rfc = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";
        assert!(jwt_verify(rfc, &pem)?.valid);
        assert!(
            jwt_verify(
                rfc,
                "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn key_list_round_trips_in_the_workspace_and_never_prints_material()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("penta-jwt-keys-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let root = WorkspaceRoot::open(&dir)?;
        assert!(load_jwt_keys(&root)?.is_empty());
        let keys = vec![JwtKey {
            name: "staging".into(),
            material: "top-secret-value".into(),
        }];
        save_jwt_keys(&root, &keys)?;
        assert_eq!(load_jwt_keys(&root)?, keys);
        assert!(!format!("{keys:?}").contains("top-secret-value"));
        std::fs::write(dir.join(JWT_KEYS_FILE), "{not json top-secret-value")?;
        let err = load_jwt_keys(&root).err().unwrap_or_default();
        assert!(!err.is_empty() && !err.contains("top-secret-value"));
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }
}
