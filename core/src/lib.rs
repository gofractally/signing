//! Generic BIP32 secp256k1 key isolation and ECDSA signing of an exact 32-byte digest.
//! No transactions, Bitcoin networks, addresses, fees, proofs or application policy.
use bip32::secp256k1 as k256;
use bip32::{ChildNumber, ExtendedKey, ExtendedKeyAttrs, Prefix, XPrv, XPub};
use k256::ecdsa::{
    signature::hazmat::{PrehashSigner, PrehashVerifier},
    Signature,
};
pub type Result<T> = std::result::Result<T, String>;
fn error(e: impl std::fmt::Display) -> String {
    e.to_string()
}
fn path(path: &[u32]) -> Result<impl Iterator<Item = Result<ChildNumber>> + '_> {
    if path.len() > 8 {
        return Err("Derivation path limit".into());
    }
    Ok(path
        .iter()
        .map(|i| ChildNumber::new(*i, false).map_err(error)))
}
fn private(seed: &str, key_id: u32, children: &[u32]) -> Result<XPrv> {
    let mut key = XPrv::new(hex::decode(seed).map_err(error)?).map_err(error)?;
    // Every owner receives its own hardened branch; child-private leaks cannot cross owner branches.
    key = key
        .derive_child(ChildNumber::new(key_id, true).map_err(error)?)
        .map_err(error)?;
    for child in path(children)? {
        key = key.derive_child(child?).map_err(error)?;
    }
    Ok(key)
}
pub fn public_key(seed: &str, key_id: u32) -> Result<String> {
    Ok(private(seed, key_id, &[])?
        .public_key()
        .to_string(Prefix::XPUB))
}
/// Parse the provider's Base58Check publication once. The service and
/// bridge policies retain the standard 78-byte serialized public key.
pub fn public_root_bytes(text: &str) -> Result<[u8; 78]> {
    let root: ExtendedKey = text.parse().map_err(error)?;
    if !root.prefix.is_public() {
        return Err("Expected an extended public key".into());
    }
    let mut bytes = [0; 78];
    bytes[..4].copy_from_slice(&root.prefix.to_bytes());
    bytes[4] = root.attrs.depth;
    bytes[5..9].copy_from_slice(&root.attrs.parent_fingerprint);
    bytes[9..13].copy_from_slice(&root.attrs.child_number.to_bytes());
    bytes[13..45].copy_from_slice(&root.attrs.chain_code);
    bytes[45..].copy_from_slice(&root.key_bytes);
    // Validate the compressed key before committing a publication.
    XPub::try_from(root).map_err(error)?;
    Ok(bytes)
}
fn public_root(bytes: &[u8]) -> Result<XPub> {
    let b: &[u8; 78] = bytes
        .try_into()
        .map_err(|_| "Expected a 78-byte public root")?;
    let key = k256::ecdsa::VerifyingKey::from_sec1_bytes(&b[45..]).map_err(error)?;
    Ok(XPub::new(
        key,
        ExtendedKeyAttrs {
            depth: b[4],
            parent_fingerprint: b[5..9].try_into().unwrap(),
            child_number: ChildNumber::from_bytes(b[9..13].try_into().unwrap()),
            chain_code: b[13..45].try_into().unwrap(),
        },
    ))
}
/// Only the external daemon snapshot needs Base58Check text.
pub fn display_root(bytes: &[u8]) -> Result<String> {
    if bytes.is_empty() {
        return Ok(String::new());
    }
    let root = public_root(bytes)?;
    let prefix = Prefix::from_bytes(bytes[..4].try_into().unwrap()).map_err(error)?;
    Ok(root.to_string(prefix))
}
pub fn child_public(root: &str, children: &[u32]) -> Result<String> {
    child_public_bytes(&public_root_bytes(root)?, children).map(hex::encode)
}
pub fn child_public_bytes(root: &[u8], children: &[u32]) -> Result<[u8; 33]> {
    let mut key = public_root(root)?;
    for child in path(children)? {
        key = key.derive_child(child?).map_err(error)?;
    }
    Ok(key.to_bytes())
}
pub fn valid_hash(hash: &str) -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(hash, &mut bytes).map_err(|_| "Expected a 32-byte digest")?;
    Ok(bytes)
}
/// Decode once when accepting a provider's external publication.
pub fn signature_bytes(signature: &str) -> Result<[u8; 64]> {
    let mut bytes = [0; 64];
    hex::decode_to_slice(signature, &mut bytes).map_err(|_| "Expected a 64-byte signature")?;
    Ok(bytes)
}
pub fn display_bytes(value: &[u8]) -> String {
    hex::encode(value)
}
pub fn sign(seed: &str, key_id: u32, children: &[u32], hash: &str) -> Result<String> {
    let key = private(seed, key_id, children)?;
    let signature: Signature = key
        .private_key()
        .sign_prehash(&valid_hash(hash)?)
        .map_err(error)?;
    Ok(hex::encode(
        signature.normalize_s().unwrap_or(signature).to_bytes(),
    ))
}
pub fn verify(public: &str, hash: &str, signature: &str) -> Result<()> {
    verify_bytes(
        &hex::decode(public).map_err(error)?,
        &valid_hash(hash)?,
        &signature_bytes(signature)?,
    )
}
pub fn verify_bytes(public: &[u8], digest: &[u8; 32], signature: &[u8]) -> Result<()> {
    let key = k256::ecdsa::VerifyingKey::from_sec1_bytes(public).map_err(error)?;
    let sig = Signature::from_slice(signature).map_err(error)?;
    if sig.normalize_s().is_some() {
        return Err("High-S signature rejected".into());
    }
    key.verify_prehash(digest, &sig).map_err(error)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generic_prehash_signature_and_owner_branch_isolation() {
        let seed = "07".repeat(32);
        let root = public_key(&seed, 1).unwrap();
        let hash = "ab".repeat(32);
        let public = child_public(&root, &[0, 9]).unwrap();
        let sig = sign(&seed, 1, &[0, 9], &hash).unwrap();
        verify(&public, &hash, &sig).unwrap();
        let encoded = public_root_bytes(&root).unwrap();
        assert_eq!(display_root(&encoded).unwrap(), root);
        assert_eq!(display_root(&[]).unwrap(), "");
        assert!(child_public_bytes(&encoded[..77], &[]).is_err());
        assert!(public_root_bytes("bad").is_err());
        let pk = child_public_bytes(&encoded, &[0, 9]).unwrap();
        let canonical: XPub = root.parse().unwrap();
        assert_eq!(
            child_public_bytes(&encoded, &[]).unwrap(),
            canonical.to_bytes()
        );
        let raw = signature_bytes(&sig).unwrap();
        assert_eq!(display_bytes(&pk), public);
        assert_eq!(display_bytes(&raw), sig);
        verify_bytes(&pk, &[0xab; 32], &raw).unwrap();
        assert!(verify_bytes(&pk, &[0xac; 32], &raw).is_err());
        assert!(signature_bytes("01").is_err());
        assert!(signature_bytes(&"gg".repeat(64)).is_err());
        assert!(verify(&public, &"ac".repeat(32), &sig).is_err());
        let other = child_public(&public_key(&seed, 2).unwrap(), &[0, 9]).unwrap();
        assert!(verify(&other, &hash, &sig).is_err());
        assert!(child_public(&root, &[1 << 31]).is_err());
        assert!(valid_hash("ab").is_err());
    }
}
