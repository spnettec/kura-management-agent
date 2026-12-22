// SPDX-License-Identifier: EPL-2.0
//! Verify authorization bytes once. Pin the operation, signer, target
//! credentials and generation until a durable, exclusive use record exists.
use super::*;
use base64::{
    Engine,
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
};
use ring::signature::{ED25519, UnparsedPublicKey};
pub const ROTATE: &str = "YOFC-AGENT-SIGNER-ROTATION-v1";
pub const TRANSFER: &str = "YOFC-AGENT-TRANSFER-v1";
pub struct Token {
    pub raw: Zeroizing<Vec<u8>>,
    pub signer: Vec<u8>,
    pub claims: Json,
    key: &'static str,
}
fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}
fn window(claims: &Json, time: u64) -> Result<()> {
    let expires = claims["expiresAtUnixMs"]
        .as_u64()
        .context("missing authorization expiry")?;
    ensure!(
        expires > time && expires - time <= 900_000,
        "authorization expired or unbounded"
    );
    Ok(())
}
impl Token {
    pub fn read(path: &Path, kind: &str, required: &Json) -> Result<Self> {
        Self::verify(
            Zeroizing::new(read(path, 65536)?),
            public_key(Path::new(SIGNER))?,
            kind,
            required,
            now()?,
        )
    }
    fn verify(
        raw: Zeroizing<Vec<u8>>,
        signer: Vec<u8>,
        kind: &str,
        required: &Json,
        time: u64,
    ) -> Result<Self> {
        let key = match kind {
            ROTATE => "rotationId",
            TRANSFER => "transferId",
            _ => bail!("unknown authorization purpose"),
        };
        let lines = std::str::from_utf8(&raw)?.lines().collect::<Vec<_>>();
        ensure!(
            lines.len() == 3 && lines[0] == kind,
            "incorrect authorization type"
        );
        let body = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(lines[1])
                .or_else(|_| URL_SAFE.decode(lines[1]))?,
        );
        let sig = hex::decode(lines[2])?;
        ensure!(
            (1..=16384).contains(&body.len()) && sig.len() == 64,
            "invalid authorization size"
        );
        let der = spki(&signer)?;
        UnparsedPublicKey::new(&ED25519, &der[12..])
            .verify(&body, &sig)
            .map_err(|_| anyhow::anyhow!("authorization signature rejected"))?;
        let claims = decode(&*body)?;
        ensure!(
            object(required)?
                .iter()
                .all(|(k, v)| claims.get(k) == Some(v)),
            "authorization differs from reviewed request"
        );
        window(&claims, time)?;
        gateway(field(&claims, key)?)?;
        Ok(Self {
            raw,
            signer,
            claims,
            key,
        })
    }
    pub fn id(&self) -> Result<&str> {
        field(&self.claims, self.key)
    }
    pub fn consume(&self, dir: &Path, mut receipt: Json) -> Result<()> {
        let at = now()?;
        window(&self.claims, at)?;
        ensure!(
            public_key(Path::new(SIGNER))? == self.signer,
            "registered authority changed during review"
        );
        let op = self.id()?;
        mkdir(dir)?;
        receipt[self.key] = json!(op);
        receipt["tokenSha256"] = json!(sha(&*self.raw));
        receipt["signerSha256"] = json!(sha(&self.signer));
        receipt["consumedAtUnixMs"] = json!(at);
        create(dir.join(format!("{op}.json")), encode(&receipt)?)
            .context("could not consume authorization once")
    }
    pub fn active(&self, settings: &Settings) -> Result<()> {
        let mut command = cmd(DAEMON);
        command
            .args(["check-transfer-revocation", "--transfer-id", self.id()?])
            .env("RUST_LOG", "error");
        for k in BINDING {
            command.env(k, value(settings, k)?);
        }
        run(&mut command, &[], 65536, 60)
            .context("original center did not confirm ACTIVE transfer")?;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    #[test]
    fn authorization_is_tied_to_issuer_generation_destination_and_time() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
        let mut der = hex::decode("302a300506032b6570032100").unwrap();
        der.extend_from_slice(key.public_key().as_ref());
        let signer = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(der)
        )
        .into_bytes();
        let required = json!({"fromBindingGeneration":7,"newEndpoint":"https://host"});
        let body=encode(&json!({"transferId":"gw-request","expiresAtUnixMs":900001,"fromBindingGeneration":7,"newEndpoint":"https://host"})).unwrap();
        let payload = URL_SAFE_NO_PAD.encode(&body);
        let material = |bytes: &[u8]| {
            Zeroizing::new(
                format!(
                    "{TRANSFER}\n{payload}\n{}\n",
                    hex::encode(key.sign(bytes).as_ref())
                )
                .into_bytes(),
            )
        };
        let verify = |r: &Json, n| Token::verify(material(&body), signer.clone(), TRANSFER, r, n);
        assert_eq!(verify(&required, 1).unwrap().id().unwrap(), "gw-request");
        assert!(verify(&required, 0).is_err());
        assert!(verify(&required, 900001).is_err());
        assert!(verify(&json!({"fromBindingGeneration":8}), 1).is_err());
        assert!(verify(&json!({"newEndpoint":"https://other"}), 1).is_err());
        assert!(Token::verify(material(&body), signer.clone(), ROTATE, &required, 1).is_err());
        assert!(Token::verify(material(b"different"), signer, TRANSFER, &required, 1).is_err());
    }
}
