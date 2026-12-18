use crate::{
    error::Error,
    util::{
        PemKind, b64_encode, b64url_decode, b64url_encode, decode_pem_block, now_unix,
        parse_rsa_public_key_der,
    },
};
use aws_lc_rs::{
    constant_time, digest,
    rand::{SecureRandom, SystemRandom},
    rsa::KeySize,
    signature::{
        ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING,
        ECDSA_P384_SHA384_FIXED, ECDSA_P384_SHA384_FIXED_SIGNING,
        EcdsaKeyPair, KeyPair, RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512,
        RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512, RsaEncoding, RsaKeyPair, RsaParameters,
        RsaPublicKeyComponents, UnparsedPublicKey,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::json;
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwk: Option<serde_json::Value>,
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
    pub fn generate_rsa(alg: SigningAlgorithm) -> Result<Self, Error> {
        Self::generate_rsa_with_size(2048, alg)
    }

    pub fn generate_rsa_with_size(bits: usize, alg: SigningAlgorithm) -> Result<Self, Error> {
        if !alg.is_rsa() {
            return Err(Error::Crypto(format!("algorithm {alg} is not an RSA algorithm")));
        }
        let key_size = match bits {
            2048 => KeySize::Rsa2048,
            3072 => KeySize::Rsa3072,
            4096 => KeySize::Rsa4096,
            _ => {
                return Err(Error::Crypto(format!(
                    "unsupported RSA key size {bits} (supported: 2048, 3072, 4096)"
                )))
            }
        };
        let pair = RsaKeyPair::generate(key_size)
            .map_err(|_| Error::Crypto("RSA key generation failed".into()))?;
        let kid = random_hex(16);
        Self::from_rsa_pair(pair, alg, kid)
    }

    pub fn generate_es256() -> Result<Self, Error> {
        Self::generate_ec(SigningAlgorithm::ES256)
    }

    pub fn generate_es384() -> Result<Self, Error> {
        Self::generate_ec(SigningAlgorithm::ES384)
    }

    pub fn from_rsa_pkcs8_der(
        der: &[u8],
        alg: SigningAlgorithm,
        kid: impl Into<String>,
    ) -> Result<Self, Error> {
        if !alg.is_rsa() {
            return Err(Error::Crypto(format!("algorithm {alg} is not an RSA algorithm")));
        }
        let pair = RsaKeyPair::from_pkcs8(der)
            .map_err(|e| Error::Crypto(format!("invalid PKCS#8 RSA key: {e}")))?;
        Self::from_rsa_pair(pair, alg, kid.into())
    }

    pub fn from_rsa_pkcs1_der(
        der: &[u8],
        alg: SigningAlgorithm,
        kid: impl Into<String>,
    ) -> Result<Self, Error> {
        if !alg.is_rsa() {
            return Err(Error::Crypto(format!("algorithm {alg} is not an RSA algorithm")));
        }
        let pair = RsaKeyPair::from_der(der)
            .map_err(|e| Error::Crypto(format!("invalid PKCS#1 RSA key: {e}")))?;
        Self::from_rsa_pair(pair, alg, kid.into())
    }

    pub fn from_rsa_pem(
        pem: &str,
        alg: SigningAlgorithm,
        kid: impl Into<String>,
    ) -> Result<Self, Error> {
        if !alg.is_rsa() {
            return Err(Error::Crypto(format!("algorithm {alg} is not an RSA algorithm")));
        }
        let (kind, der) = decode_pem_block(pem)?;
        match kind {
            PemKind::Pkcs8PrivateKey => Self::from_rsa_pkcs8_der(&der, alg, kid),
            PemKind::Pkcs1RsaPrivateKey => Self::from_rsa_pkcs1_der(&der, alg, kid),
        }
    }

    fn from_rsa_pair(
        pair: RsaKeyPair,
        alg: SigningAlgorithm,
        kid: String,
    ) -> Result<Self, Error> {
        let (n_bytes, e_bytes) = parse_rsa_public_key_der(pair.public_key().as_ref())?;
        let jwk = Jwk {
            kty: "RSA".into(),
            key_use: Some("sig".into()),
            kid: Some(kid.clone()),
            alg: Some(alg.as_str().into()),
            n: Some(b64url_encode(&n_bytes)),
            e: Some(b64url_encode(&e_bytes)),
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

    pub fn from_ec_pkcs8_der(
        der: &[u8],
        alg: SigningAlgorithm,
        kid: impl Into<String>,
    ) -> Result<Self, Error> {
        let (ec_alg, crv, coord_len) = Self::ec_params(alg)?;
        let pair = EcdsaKeyPair::from_pkcs8(ec_alg, der)
            .map_err(|e| Error::Crypto(format!("invalid PKCS#8 EC key: {e}")))?;
        Self::from_ec_pair(pair, alg, crv, coord_len, kid.into())
    }

    pub fn to_pkcs8_der(&self) -> Result<Vec<u8>, Error> {
        match &self.inner {
            SigningKeyInner::Ec(pair) => pair
                .to_pkcs8v1()
                .map(|doc| doc.as_ref().to_vec())
                .map_err(|_| Error::Crypto("EC PKCS#8 export failed".into())),
            SigningKeyInner::Rsa(_) => Err(Error::Crypto(
                "RSA private key export is not supported by aws-lc-rs; import PEM/PKCS#8 directly or use EC keys for generated persistence".into(),
            )),
        }
    }

    fn ec_params(alg: SigningAlgorithm) -> Result<(&'static aws_lc_rs::signature::EcdsaSigningAlgorithm, &'static str, usize), Error> {
        match alg {
            SigningAlgorithm::ES256 => Ok((&ECDSA_P256_SHA256_FIXED_SIGNING, "P-256", 32)),
            SigningAlgorithm::ES384 => Ok((&ECDSA_P384_SHA384_FIXED_SIGNING, "P-384", 48)),
            _ => Err(Error::Crypto(format!("algorithm {alg} is not an EC algorithm"))),
        }
    }

    fn generate_ec(alg: SigningAlgorithm) -> Result<Self, Error> {
        let (ec_alg, crv, coord_len) = Self::ec_params(alg)?;
        let pair = EcdsaKeyPair::generate(ec_alg)
            .map_err(|_| Error::Crypto("EC key generation failed".into()))?;
        Self::from_ec_pair(pair, alg, crv, coord_len, random_hex(16))
    }

    fn from_ec_pair(
        pair: EcdsaKeyPair,
        alg: SigningAlgorithm,
        crv: &str,
        coord_len: usize,
        kid: String,
    ) -> Result<Self, Error> {
        let pub_bytes = pair.public_key().as_ref();
        if pub_bytes.len() != 1 + 2 * coord_len || pub_bytes[0] != 0x04 {
            return Err(Error::Crypto("unexpected EC public key encoding".into()));
        }
        let x = b64url_encode(&pub_bytes[1..1 + coord_len]);
        let y = b64url_encode(&pub_bytes[1 + coord_len..]);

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

    pub fn sign_raw(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let rng = SystemRandom::new();
        match &self.inner {
            SigningKeyInner::Rsa(pair) => {
                let padding: &'static dyn RsaEncoding = match self.alg {
                    SigningAlgorithm::RS256 => &RSA_PKCS1_SHA256,
                    SigningAlgorithm::RS384 => &RSA_PKCS1_SHA384,
                    SigningAlgorithm::RS512 => &RSA_PKCS1_SHA512,
                    SigningAlgorithm::PS256 => &RSA_PSS_SHA256,
                    SigningAlgorithm::PS384 => &RSA_PSS_SHA384,
                    SigningAlgorithm::PS512 => &RSA_PSS_SHA512,
                    _ => unreachable!(),
                };
                let mut sig = vec![0u8; pair.public_modulus_len()];
                pair.sign(padding, &rng, message, &mut sig)
                    .map_err(|_| Error::Crypto("RSA signing failed".into()))?;
                Ok(sig)
            }
            SigningKeyInner::Ec(pair) => {
                let sig = pair
                    .sign(&rng, message)
                    .map_err(|_| Error::Crypto("ECDSA signing failed".into()))?;
                Ok(sig.as_ref().to_vec())
            }
        }
    }

    pub fn sign_jwt(&self, typ: &str, claims: &serde_json::Value) -> Result<String, Error> {
        let header = JwtHeader {
            alg: self.alg.as_str().into(),
            kid: Some(self.kid.clone()),
            typ: Some(typ.into()),
            jwk: None,
        };
        self.sign_jwt_with_header(&header, claims)
    }

    pub fn sign_jwt_with_header(
        &self,
        header: &JwtHeader,
        claims: &serde_json::Value,
    ) -> Result<String, Error> {
        let header_json = serde_json::to_vec(header)
            .map_err(|e| Error::Crypto(format!("JWT header serialization failed: {e}")))?;
        let claims_json = serde_json::to_vec(claims)
            .map_err(|e| Error::Crypto(format!("JWT claims serialization failed: {e}")))?;

        let signing_input = format!(
            "{}.{}",
            b64url_encode(&header_json),
            b64url_encode(&claims_json)
        );
        let sig_bytes = self.sign_raw(signing_input.as_bytes())?;
        Ok(format!("{signing_input}.{}", b64url_encode(&sig_bytes)))
    }

    /// Creates a signed RFC 9449 DPoP proof JWT (`typ: "dpop+jwt"` with embedded public `jwk`).
    pub fn sign_dpop_proof(
        &self,
        htm: &str,
        htu: &str,
        nonce: Option<&str>,
        access_token_for_ath: Option<&str>,
    ) -> Result<String, Error> {
        let mut pub_jwk = serde_json::Map::new();
        pub_jwk.insert("kty".into(), json!(self.jwk.kty));
        if let Some(crv) = &self.jwk.crv {
            pub_jwk.insert("crv".into(), json!(crv));
        }
        if let Some(x) = &self.jwk.x {
            pub_jwk.insert("x".into(), json!(x));
        }
        if let Some(y) = &self.jwk.y {
            pub_jwk.insert("y".into(), json!(y));
        }
        if let Some(n) = &self.jwk.n {
            pub_jwk.insert("n".into(), json!(n));
        }
        if let Some(e) = &self.jwk.e {
            pub_jwk.insert("e".into(), json!(e));
        }

        let header = JwtHeader {
            alg: self.alg.as_str().into(),
            kid: None,
            typ: Some("dpop+jwt".into()),
            jwk: Some(serde_json::Value::Object(pub_jwk)),
        };

        let mut claims = serde_json::Map::new();
        claims.insert("jti".into(), json!(random_hex(16)));
        claims.insert("htm".into(), json!(htm));
        claims.insert("htu".into(), json!(htu));
        claims.insert("iat".into(), json!(now_unix()));
        if let Some(n) = nonce {
            claims.insert("nonce".into(), json!(n));
        }
        if let Some(at) = access_token_for_ath {
            claims.insert("ath".into(), json!(sha256_base64url(at)));
        }

        self.sign_jwt_with_header(&header, &serde_json::Value::Object(claims))
    }
}

pub fn decode_jwt_header_unverified(token: &str) -> Result<JwtHeader, Error> {
    let header_b64 = token
        .split('.')
        .next()
        .ok_or_else(|| Error::Crypto("malformed JWT".into()))?;
    let bytes = b64url_decode(header_b64)?;
    serde_json::from_slice(&bytes)
        .map_err(|e| Error::Crypto(format!("invalid JWT header JSON: {e}")))
}

impl Jwk {
    /// Parses a public JWK JSON value, rejecting any private key parameters (RFC 7517 / RFC 9449 §4.2).
    pub fn from_public_json(val: &serde_json::Value) -> Result<Self, Error> {
        let obj = val
            .as_object()
            .ok_or_else(|| Error::Crypto("JWK must be a JSON object".into()))?;
        for forbidden in ["d", "p", "q", "dp", "dq", "qi", "oth"] {
            if obj.contains_key(forbidden) {
                return Err(Error::Crypto(format!(
                    "embedded JWK must not contain private member '{forbidden}'"
                )));
            }
        }
        serde_json::from_value(val.clone())
            .map_err(|e| Error::Crypto(format!("invalid JWK structure: {e}")))
    }

    /// Computes RFC 7638 JWK SHA-256 Thumbprint (`jkt`).
    pub fn thumbprint(&self) -> Result<String, Error> {
        let canonical = match self.kty.as_str() {
            "EC" => {
                let crv = self.crv.as_deref().ok_or_else(|| Error::Crypto("EC JWK missing crv".into()))?;
                let x = self.x.as_deref().ok_or_else(|| Error::Crypto("EC JWK missing x".into()))?;
                let y = self.y.as_deref().ok_or_else(|| Error::Crypto("EC JWK missing y".into()))?;
                // RFC 7638 lexicographical order: crv, kty, x, y
                format!(r#"{{"crv":"{crv}","kty":"EC","x":"{x}","y":"{y}"}}"#)
            }
            "RSA" => {
                let e = self.e.as_deref().ok_or_else(|| Error::Crypto("RSA JWK missing e".into()))?;
                let n = self.n.as_deref().ok_or_else(|| Error::Crypto("RSA JWK missing n".into()))?;
                // RFC 7638 lexicographical order: e, kty, n
                format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#)
            }
            other => return Err(Error::Crypto(format!("unsupported JWK kty for thumbprint: {other}"))),
        };
        Ok(sha256_base64url(&canonical))
    }

    pub fn verify_raw(
        &self,
        alg: SigningAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        match self.kty.as_str() {
            "RSA" => {
                let n = b64url_decode(
                    self.n
                        .as_deref()
                        .ok_or_else(|| Error::Crypto("JWK missing n".into()))?,
                )?;
                let e = b64url_decode(
                    self.e
                        .as_deref()
                        .ok_or_else(|| Error::Crypto("JWK missing e".into()))?,
                )?;
                let verify_alg: &'static RsaParameters = match alg {
                    SigningAlgorithm::RS256 => &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256,
                    SigningAlgorithm::RS384 => &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA384,
                    SigningAlgorithm::RS512 => &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA512,
                    SigningAlgorithm::PS256 => &aws_lc_rs::signature::RSA_PSS_2048_8192_SHA256,
                    SigningAlgorithm::PS384 => &aws_lc_rs::signature::RSA_PSS_2048_8192_SHA384,
                    SigningAlgorithm::PS512 => &aws_lc_rs::signature::RSA_PSS_2048_8192_SHA512,
                    _ => return Err(Error::Crypto(format!("RSA key cannot verify {alg}"))),
                };
                RsaPublicKeyComponents { n, e }
                    .verify(verify_alg, message, signature)
                    .map_err(|_| Error::Crypto("RSA signature verification failed".into()))
            }
            "EC" => {
                let crv = self
                    .crv
                    .as_deref()
                    .ok_or_else(|| Error::Crypto("JWK missing crv".into()))?;
                let (ring_alg, coord_len) = match (alg, crv) {
                    (SigningAlgorithm::ES256, "P-256") => (&ECDSA_P256_SHA256_FIXED, 32),
                    (SigningAlgorithm::ES384, "P-384") => (&ECDSA_P384_SHA384_FIXED, 48),
                    _ => {
                        return Err(Error::Crypto(format!(
                            "EC curve '{crv}' cannot verify {alg}"
                        )))
                    }
                };
                let x = b64url_decode(
                    self.x
                        .as_deref()
                        .ok_or_else(|| Error::Crypto("JWK missing x".into()))?,
                )?;
                let y = b64url_decode(
                    self.y
                        .as_deref()
                        .ok_or_else(|| Error::Crypto("JWK missing y".into()))?,
                )?;
                if x.len() != coord_len || y.len() != coord_len {
                    return Err(Error::Crypto("invalid EC coordinate length in JWK".into()));
                }
                let mut uncompressed = Vec::with_capacity(1 + 2 * coord_len);
                uncompressed.push(0x04);
                uncompressed.extend_from_slice(&x);
                uncompressed.extend_from_slice(&y);
                UnparsedPublicKey::new(ring_alg, &uncompressed)
                    .verify(message, signature)
                    .map_err(|_| Error::Crypto("ECDSA signature verification failed".into()))
            }
            other => Err(Error::Crypto(format!("unsupported JWK key type: {other}"))),
        }
    }

    pub fn verify_jwt(&self, token: &str) -> Result<(JwtHeader, serde_json::Value), Error> {
        let mut parts = token.split('.');
        let header_b64 = parts.next().ok_or_else(|| Error::Crypto("malformed JWT".into()))?;
        let payload_b64 = parts.next().ok_or_else(|| Error::Crypto("malformed JWT".into()))?;
        let sig_b64 = parts.next().ok_or_else(|| Error::Crypto("malformed JWT".into()))?;
        if parts.next().is_some() {
            return Err(Error::Crypto("malformed JWT: too many segments".into()));
        }

        let header_bytes = b64url_decode(header_b64)?;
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

        let sig = b64url_decode(sig_b64)?;
        let signing_input = format!("{header_b64}.{payload_b64}");
        self.verify_raw(token_alg, signing_input.as_bytes(), &sig)?;

        let payload_bytes = b64url_decode(payload_b64)?;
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
    b64url_encode(&random_bytes(bytes))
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
    b64_encode(d.as_ref())
}

pub fn sha512_base64(input: &str) -> String {
    let d = digest::digest(&digest::SHA512, input.as_bytes());
    b64_encode(d.as_ref())
}

pub fn sha256_base64url(input: &str) -> String {
    let d = digest::digest(&digest::SHA256, input.as_bytes());
    b64url_encode(d.as_ref())
}

pub fn sha256_bytes_b64(input: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, input);
    b64_encode(d.as_ref())
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    constant_time::verify_slices_are_equal(a, b).is_ok()
}

pub fn create_hash_claim(value: &str, alg: SigningAlgorithm) -> String {
    let d = match alg.hash_bits() {
        256 => digest::digest(&digest::SHA256, value.as_bytes()),
        384 => digest::digest(&digest::SHA384, value.as_bytes()),
        512 => digest::digest(&digest::SHA512, value.as_bytes()),
        _ => unreachable!(),
    };
    let half = d.as_ref().len() / 2;
    b64url_encode(&d.as_ref()[..half])
}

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
