use crate::error::Error;
use base64::{Engine as _, engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
    signature::{
        ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING,
        ECDSA_P384_SHA384_FIXED, ECDSA_P384_SHA384_FIXED_SIGNING,
        EcdsaKeyPair, KeyPair, RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512,
        RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512, RsaKeyPair, RsaParameters,
        RsaPublicKeyComponents, UnparsedPublicKey,
    },
};
use rsa::{
    RsaPrivateKey,
    pkcs1::DecodeRsaPrivateKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey},
    traits::PublicKeyParts,
};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr, sync::Arc};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SigningAlgorithm {
    RS256,
    RS384,
    RS512,
    PS256,
    PS384,
    PS512,
    ES256,
    ES384,
}

impl SigningAlgorithm {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::RS256 => "RS256",
            Self::RS384 => "RS384",
            Self::RS512 => "RS512",
            Self::PS256 => "PS256",
            Self::PS384 => "PS384",
            Self::PS512 => "PS512",
            Self::ES256 => "ES256",
            Self::ES384 => "ES384",
        }
    }

    pub fn hash_bits(&self) -> usize {
        match self {
            Self::RS256 | Self::PS256 | Self::ES256 => 256,
            Self::RS384 | Self::PS384 | Self::ES384 => 384,
            Self::RS512 | Self::PS512 => 512,
        }
    }

    pub fn is_rsa(&self) -> bool {
        matches!(
            self,
            Self::RS256 | Self::RS384 | Self::RS512 | Self::PS256 | Self::PS384 | Self::PS512
        )
    }

    pub fn is_ec(&self) -> bool {
        matches!(self, Self::ES256 | Self::ES384)
    }
}

impl fmt::Display for SigningAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SigningAlgorithm {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "RS256" => Ok(Self::RS256),
            "RS384" => Ok(Self::RS384),
            "RS512" => Ok(Self::RS512),
            "PS256" => Ok(Self::PS256),
            "PS384" => Ok(Self::PS384),
            "PS512" => Ok(Self::PS512),
            "ES256" => Ok(Self::ES256),
            "ES384" => Ok(Self::ES384),
            other => Err(Error::Crypto(format!("unsupported signing algorithm: {other}"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(rename = "use", skip_serializing_if = "Option::is_none")]
    pub key_use: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub e: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwkSet {
    pub keys: Vec<Jwk>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtHeader {
    pub alg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
}

#[derive(Clone)]
pub struct SigningKey {
    kid: String,
    alg: SigningAlgorithm,
    jwk: Jwk,
    inner: SigningKeyInner,
}

#[derive(Clone)]
enum SigningKeyInner {
    Rsa(Arc<RsaKeyPair>),
    Ec(Arc<EcdsaKeyPair>),
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("kid", &self.kid)
            .field("alg", &self.alg)
            .finish()
    }
}

impl SigningKey {
    pub fn generate_rsa(bits: usize) -> Result<Self, Error> {
        if bits < 2048 {
            return Err(Error::Crypto("RSA key size must be at least 2048 bits".into()));
        }
        let mut rng = rand::rngs::OsRng;
        let private_key = RsaPrivateKey::new(&mut rng, bits)
            .map_err(|e| Error::Crypto(format!("RSA key generation failed: {e}")))?;
        let der = private_key
            .to_pkcs8_der()
            .map_err(|e| Error::Crypto(format!("PKCS#8 encoding failed: {e}")))?;
        let kid = random_hex(16);
        Self::from_rsa_private_key(&private_key, der.as_bytes(), SigningAlgorithm::RS256, kid)
    }

    pub fn from_rsa_pkcs8_der(
        der: &[u8],
        alg: SigningAlgorithm,
        kid: impl Into<String>,
    ) -> Result<Self, Error> {
        if !alg.is_rsa() {
            return Err(Error::Crypto(format!("algorithm {alg} is not an RSA algorithm")));
        }
        let private_key = RsaPrivateKey::from_pkcs8_der(der)
            .map_err(|e| Error::Crypto(format!("invalid PKCS#8 RSA key: {e}")))?;
        Self::from_rsa_private_key(&private_key, der, alg, kid.into())
    }

    pub fn from_rsa_pem(
        pem: &str,
        alg: SigningAlgorithm,
        kid: impl Into<String>,
    ) -> Result<Self, Error> {
        if !alg.is_rsa() {
            return Err(Error::Crypto(format!("algorithm {alg} is not an RSA algorithm")));
        }
        let private_key = RsaPrivateKey::from_pkcs8_pem(pem)
            .or_else(|_| RsaPrivateKey::from_pkcs1_pem(pem))
            .map_err(|e| Error::Crypto(format!("invalid RSA PEM key: {e}")))?;
        let der = private_key
            .to_pkcs8_der()
            .map_err(|e| Error::Crypto(format!("PKCS#8 encoding failed: {e}")))?;
        Self::from_rsa_private_key(&private_key, der.as_bytes(), alg, kid.into())
    }

    fn from_rsa_private_key(
        private_key: &RsaPrivateKey,
        pkcs8_der: &[u8],
        alg: SigningAlgorithm,
        kid: String,
    ) -> Result<Self, Error> {
        let pair = RsaKeyPair::from_pkcs8(pkcs8_der)
            .map_err(|e| Error::Crypto(format!("ring failed to parse RSA PKCS#8 key: {e}")))?;
        let pub_key = private_key.to_public_key();
        let n = URL_SAFE_NO_PAD.encode(pub_key.n().to_bytes_be());
        let e = URL_SAFE_NO_PAD.encode(pub_key.e().to_bytes_be());

        let jwk = Jwk {
            kty: "RSA".into(),
            key_use: Some("sig".into()),
            kid: Some(kid.clone()),
            alg: Some(alg.as_str().into()),
            n: Some(n),
            e: Some(e),
            crv: None,
            x: None,
            y: None,
        };

        Ok(Self {
            kid,
            alg,
            jwk,
            inner: SigningKeyInner::Rsa(Arc::new(pair)),
        })
    }

    pub fn generate_es256() -> Result<Self, Error> {
        Self::generate_ec(SigningAlgorithm::ES256)
    }

    pub fn generate_es384() -> Result<Self, Error> {
        Self::generate_ec(SigningAlgorithm::ES384)
    }

    fn generate_ec(alg: SigningAlgorithm) -> Result<Self, Error> {
        let rng = SystemRandom::new();
        let (ring_alg, crv, coord_len) = match alg {
            SigningAlgorithm::ES256 => (&ECDSA_P256_SHA256_FIXED_SIGNING, "P-256", 32),
            SigningAlgorithm::ES384 => (&ECDSA_P384_SHA384_FIXED_SIGNING, "P-384", 48),
            _ => return Err(Error::Crypto(format!("algorithm {alg} is not an EC algorithm"))),
        };
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(ring_alg, &rng)
            .map_err(|_| Error::Crypto("EC key generation failed".into()))?;
        let pair = EcdsaKeyPair::from_pkcs8(ring_alg, pkcs8.as_ref(), &rng)
            .map_err(|_| Error::Crypto("EC key parse failed".into()))?;

        let pub_bytes = pair.public_key().as_ref();
        if pub_bytes.len() != 1 + 2 * coord_len || pub_bytes[0] != 0x04 {
            return Err(Error::Crypto("unexpected EC public key encoding".into()));
        }
        let x = URL_SAFE_NO_PAD.encode(&pub_bytes[1..1 + coord_len]);
        let y = URL_SAFE_NO_PAD.encode(&pub_bytes[1 + coord_len..]);
        let kid = random_hex(16);

        let jwk = Jwk {
            kty: "EC".into(),
            key_use: Some("sig".into()),
            kid: Some(kid.clone()),
            alg: Some(alg.as_str().into()),
            n: None,
            e: None,
            crv: Some(crv.into()),
            x: Some(x),
            y: Some(y),
        };

        Ok(Self {
            kid,
            alg,
            jwk,
            inner: SigningKeyInner::Ec(Arc::new(pair)),
        })
    }

    pub fn with_kid(mut self, kid: impl Into<String>) -> Self {
        let kid = kid.into();
        self.jwk.kid = Some(kid.clone());
        self.kid = kid;
        self
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    pub fn alg(&self) -> SigningAlgorithm {
        self.alg
    }

    pub fn public_jwk(&self) -> &Jwk {
        &self.jwk
    }

    pub fn sign_jwt(&self, typ: &str, claims: &serde_json::Value) -> Result<String, Error> {
        let header = JwtHeader {
            alg: self.alg.as_str().into(),
            kid: Some(self.kid.clone()),
            typ: Some(typ.into()),
        };
        let header_json = serde_json::to_vec(&header)
            .map_err(|e| Error::Crypto(format!("JWT header serialization failed: {e}")))?;
        let claims_json = serde_json::to_vec(claims)
            .map_err(|e| Error::Crypto(format!("JWT claims serialization failed: {e}")))?;

        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header_json),
            URL_SAFE_NO_PAD.encode(claims_json)
        );

        let rng = SystemRandom::new();
        let sig_bytes = match &self.inner {
            SigningKeyInner::Rsa(pair) => {
                let padding: &'static dyn ring::signature::RsaEncoding = match self.alg {
                    SigningAlgorithm::RS256 => &RSA_PKCS1_SHA256,
                    SigningAlgorithm::RS384 => &RSA_PKCS1_SHA384,
                    SigningAlgorithm::RS512 => &RSA_PKCS1_SHA512,
                    SigningAlgorithm::PS256 => &RSA_PSS_SHA256,
                    SigningAlgorithm::PS384 => &RSA_PSS_SHA384,
                    SigningAlgorithm::PS512 => &RSA_PSS_SHA512,
                    _ => unreachable!(),
                };
                let mut sig = vec![0u8; pair.public().modulus_len()];
                pair.sign(padding, &rng, signing_input.as_bytes(), &mut sig)
                    .map_err(|_| Error::Crypto("RSA signing failed".into()))?;
                sig
            }
            SigningKeyInner::Ec(pair) => {
                let sig = pair
                    .sign(&rng, signing_input.as_bytes())
                    .map_err(|_| Error::Crypto("ECDSA signing failed".into()))?;
                sig.as_ref().to_vec()
            }
        };

        Ok(format!("{}.{}", signing_input, URL_SAFE_NO_PAD.encode(sig_bytes)))
    }
}

pub fn decode_jwt_header_unverified(token: &str) -> Result<JwtHeader, Error> {
    let header_b64 = token
        .split('.')
        .next()
        .ok_or_else(|| Error::Crypto("malformed JWT".into()))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|e| Error::Crypto(format!("invalid JWT header base64: {e}")))?;
    serde_json::from_slice(&bytes)
        .map_err(|e| Error::Crypto(format!("invalid JWT header JSON: {e}")))
}

impl Jwk {
    pub fn verify_jwt(&self, token: &str) -> Result<(JwtHeader, serde_json::Value), Error> {
        let mut parts = token.split('.');
        let header_b64 = parts.next().ok_or_else(|| Error::Crypto("malformed JWT".into()))?;
        let payload_b64 = parts.next().ok_or_else(|| Error::Crypto("malformed JWT".into()))?;
        let sig_b64 = parts.next().ok_or_else(|| Error::Crypto("malformed JWT".into()))?;
        if parts.next().is_some() {
            return Err(Error::Crypto("malformed JWT: too many segments".into()));
        }

        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_b64)
            .map_err(|e| Error::Crypto(format!("invalid JWT header base64: {e}")))?;
        let header: JwtHeader = serde_json::from_slice(&header_bytes)
            .map_err(|e| Error::Crypto(format!("invalid JWT header JSON: {e}")))?;

        if header.alg.eq_ignore_ascii_case("none") {
            return Err(Error::Crypto("unsigned 'none' JWT algorithm is rejected".into()));
        }

        let token_alg = SigningAlgorithm::from_str(&header.alg)?;
        if let Some(key_alg) = &self.alg
            && key_alg != token_alg.as_str()
        {
            return Err(Error::Crypto(format!(
                "JWT alg '{}' does not match JWK alg '{}'",
                token_alg, key_alg
            )));
        }

        let sig = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|e| Error::Crypto(format!("invalid JWT signature base64: {e}")))?;
        let signing_input = format!("{header_b64}.{payload_b64}");

        match self.kty.as_str() {
            "RSA" => {
                let n = URL_SAFE_NO_PAD
                    .decode(self.n.as_deref().ok_or_else(|| Error::Crypto("JWK missing n".into()))?)
                    .map_err(|e| Error::Crypto(format!("invalid JWK n: {e}")))?;
                let e = URL_SAFE_NO_PAD
                    .decode(self.e.as_deref().ok_or_else(|| Error::Crypto("JWK missing e".into()))?)
                    .map_err(|e| Error::Crypto(format!("invalid JWK e: {e}")))?;
                let ring_alg: &'static RsaParameters = match token_alg {
                    SigningAlgorithm::RS256 => &ring::signature::RSA_PKCS1_2048_8192_SHA256,
                    SigningAlgorithm::RS384 => &ring::signature::RSA_PKCS1_2048_8192_SHA384,
                    SigningAlgorithm::RS512 => &ring::signature::RSA_PKCS1_2048_8192_SHA512,
                    SigningAlgorithm::PS256 => &ring::signature::RSA_PSS_2048_8192_SHA256,
                    SigningAlgorithm::PS384 => &ring::signature::RSA_PSS_2048_8192_SHA384,
                    SigningAlgorithm::PS512 => &ring::signature::RSA_PSS_2048_8192_SHA512,
                    _ => return Err(Error::Crypto(format!("RSA key cannot verify {token_alg}"))),
                };
                RsaPublicKeyComponents { n, e }
                    .verify(ring_alg, signing_input.as_bytes(), &sig)
                    .map_err(|_| Error::Crypto("JWT RSA signature verification failed".into()))?;
            }
            "EC" => {
                let crv = self.crv.as_deref().ok_or_else(|| Error::Crypto("JWK missing crv".into()))?;
                let (ring_alg, coord_len) = match (token_alg, crv) {
                    (SigningAlgorithm::ES256, "P-256") => (&ECDSA_P256_SHA256_FIXED, 32),
                    (SigningAlgorithm::ES384, "P-384") => (&ECDSA_P384_SHA384_FIXED, 48),
                    _ => {
                        return Err(Error::Crypto(format!(
                            "EC curve '{crv}' cannot verify {token_alg}"
                        )))
                    }
                };
                let x = URL_SAFE_NO_PAD
                    .decode(self.x.as_deref().ok_or_else(|| Error::Crypto("JWK missing x".into()))?)
                    .map_err(|e| Error::Crypto(format!("invalid JWK x: {e}")))?;
                let y = URL_SAFE_NO_PAD
                    .decode(self.y.as_deref().ok_or_else(|| Error::Crypto("JWK missing y".into()))?)
                    .map_err(|e| Error::Crypto(format!("invalid JWK y: {e}")))?;
                if x.len() != coord_len || y.len() != coord_len {
                    return Err(Error::Crypto("invalid EC coordinate length in JWK".into()));
                }
                let mut uncompressed = Vec::with_capacity(1 + 2 * coord_len);
                uncompressed.push(0x04);
                uncompressed.extend_from_slice(&x);
                uncompressed.extend_from_slice(&y);
                UnparsedPublicKey::new(ring_alg, &uncompressed)
                    .verify(signing_input.as_bytes(), &sig)
                    .map_err(|_| Error::Crypto("JWT ECDSA signature verification failed".into()))?;
            }
            other => return Err(Error::Crypto(format!("unsupported JWK key type: {other}"))),
        }

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|e| Error::Crypto(format!("invalid JWT payload base64: {e}")))?;
        let claims: serde_json::Value = serde_json::from_slice(&payload_bytes)
            .map_err(|e| Error::Crypto(format!("invalid JWT payload JSON: {e}")))?;

        Ok((header, claims))
    }
}

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    SystemRandom::new()
        .fill(&mut buf)
        .expect("system RNG should not fail");
    buf
}

pub fn random_handle(bytes: usize) -> String {
    URL_SAFE_NO_PAD.encode(random_bytes(bytes))
}

pub fn random_hex(bytes: usize) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let raw = random_bytes(bytes);
    let mut out = String::with_capacity(raw.len() * 2);
    for b in raw {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

pub fn random_user_code() -> String {
    // Unambiguous RFC 8628 base-20 character set (no 0/O, 1/I/L)
    const ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";
    let raw = random_bytes(8);
    let mut code = String::with_capacity(9);
    for (i, b) in raw.into_iter().enumerate() {
        if i == 4 {
            code.push('-');
        }
        code.push(ALPHABET[(b as usize) % ALPHABET.len()] as char);
    }
    code
}

pub fn sha256_base64(input: &str) -> String {
    let d = digest::digest(&digest::SHA256, input.as_bytes());
    STANDARD.encode(d.as_ref())
}

pub fn sha512_base64(input: &str) -> String {
    let d = digest::digest(&digest::SHA512, input.as_bytes());
    STANDARD.encode(d.as_ref())
}

pub fn sha256_base64url(input: &str) -> String {
    let d = digest::digest(&digest::SHA256, input.as_bytes());
    URL_SAFE_NO_PAD.encode(d.as_ref())
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Computes `at_hash` / `c_hash` / `s_hash` per OIDC Core 1.0 §3.3.2.11.
pub fn create_hash_claim(value: &str, alg: SigningAlgorithm) -> String {
    let d = match alg.hash_bits() {
        256 => digest::digest(&digest::SHA256, value.as_bytes()),
        384 => digest::digest(&digest::SHA384, value.as_bytes()),
        512 => digest::digest(&digest::SHA512, value.as_bytes()),
        _ => unreachable!(),
    };
    let half = d.as_ref().len() / 2;
    URL_SAFE_NO_PAD.encode(&d.as_ref()[..half])
}

/// Computes OIDC Session Management 1.0 `session_state`.
pub fn compute_session_state(client_id: &str, origin: &str, session_id: &str, salt: &str) -> String {
    let input = format!("{client_id} {origin} {session_id} {salt}");
    let d = digest::digest(&digest::SHA256, input.as_bytes());
    let mut hex = String::with_capacity(d.as_ref().len() * 2 + 1 + salt.len());
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in d.as_ref() {
        hex.push(HEX[(b >> 4) as usize] as char);
        hex.push(HEX[(b & 0xf) as usize] as char);
    }
    hex.push('.');
    hex.push_str(salt);
    hex
}

/// Verifies PKCE code_verifier against code_challenge per RFC 7636.
pub fn verify_pkce(verifier: &str, challenge: &str, method: &str) -> bool {
    if !(43..=128).contains(&verifier.len()) {
        return false;
    }
    if !verifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return false;
    }

    match method {
        "S256" => {
            let computed = sha256_base64url(verifier);
            constant_time_eq(computed.as_bytes(), challenge.as_bytes())
        }
        "plain" => constant_time_eq(verifier.as_bytes(), challenge.as_bytes()),
        _ => false,
    }
}
