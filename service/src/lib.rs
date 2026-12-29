use psibase::*;
#[psibase::service_tables]
pub mod tables {
    use super::*;
    #[table(name = "SigningConfigTable", index = 0)]
    #[derive(
        Clone,
        Debug,
        psio::PsszPack,
        psio::PsszUnpack,
        psio::PsszView,
        psio::ToPsszSchema,
        psio::JsonText,
        psio::Serde,
    )]
    pub struct SigningConfig {
        pub deployment: [u8; 32],
        pub providers: Vec<AccountNumber>,
        pub next_key: u32,
        pub next_request: u64,
    }
    impl SigningConfig {
        #[primary_key]
        fn pk(&self) {}
    }
    #[table(name = "KeyTable", index = 1)]
    #[derive(
        Clone,
        Debug,
        psio::PsszPack,
        psio::PsszUnpack,
        psio::PsszView,
        psio::ToPsszSchema,
        psio::JsonText,
        psio::Serde,
    )]
    pub struct Key {
        #[primary_key]
        pub id: u32,
        pub owner: AccountNumber,
        pub provider: AccountNumber,
        /// Empty until publication, then a serialized BIP32 public key (78 bytes).
        pub public_root: Vec<u8>,
        pub requested_block: u32,
        pub published_block: u32,
    }
    impl Key {
        #[secondary_key(1)]
        fn by_provider(&self) -> (AccountNumber, u32) {
            (self.provider, self.id)
        }
    }
    #[table(name = "HashRequestTable", index = 2)]
    #[derive(
        Clone,
        Debug,
        psio::PsszPack,
        psio::PsszUnpack,
        psio::PsszView,
        psio::ToPsszSchema,
        psio::JsonText,
        psio::Serde,
    )]
    pub struct HashRequest {
        #[primary_key]
        pub id: u64,
        pub key: u32,
        pub provider: AccountNumber,
        pub path: Vec<u32>,
        pub hash: [u8; 32],
        pub public_key: [u8; 33],
        pub requested_block: u32,
        pub signature: Vec<u8>,
        pub complete: bool,
    }
    impl HashRequest {
        #[secondary_key(1)]
        fn by_pending(&self) -> (AccountNumber, bool, u64) {
            (self.provider, self.complete, self.id)
        }
    }
    #[table(name = "PendingKeyTable", index = 3)]
    #[derive(
        Clone,
        Debug,
        psio::PsszPack,
        psio::PsszUnpack,
        psio::PsszView,
        psio::ToPsszSchema,
        psio::JsonText,
        psio::Serde,
    )]
    pub struct PendingKey {
        #[primary_key]
        pub id: u32,
        pub provider: AccountNumber,
    }
    impl PendingKey {
        #[secondary_key(1)]
        fn by_provider(&self) -> (AccountNumber, u32) {
            (self.provider, self.id)
        }
    }
}
pub use signing_core::{display_bytes, display_root};
pub use tables::*;
fn must<T>(r: signing_core::Result<T>) -> T {
    r.unwrap_or_else(|e| abort_message(&e))
}
/// Borrow just the fixed fields of the host block. Its variable part can
/// include the entire producer set. The host owns this trusted response.
pub fn block_info() -> (u32, u32, u32) {
    let act = psibase::services::transact::Wrapper::pack_from(get_service()).currentBlock();
    let bytes = call_or_abort(act.sender, act.service, act.method, &act.rawData, 0);
    let block = psio::PsszView::<BlockHeader>::trusted(&bytes);
    (
        block.blockNum().get(),
        block.commitNum().get(),
        u32::from_le_bytes(block.time().bytes().try_into().unwrap()),
    )
}
fn config() -> SigningConfig {
    SigningConfigTable::read()
        .get_index_pk()
        .get(&())
        .expect("Signing service not initialized")
}
#[psibase::service(name = "signhash", tables = "tables")]
#[allow(non_snake_case)]
pub mod service {
    use super::*;
    #[action]
    fn init(deployment: [u8; 32], providers: Vec<AccountNumber>) {
        assert_eq!(
            get_sender(),
            Wrapper::SERVICE,
            "Signing initialization authority"
        );
        assert!(
            SigningConfigTable::read().get_index_pk().get(&()).is_none(),
            "Signing service already initialized"
        );
        assert!(
            !providers.is_empty() && providers.len() <= 32,
            "Provider limit"
        );
        let mut distinct = providers.clone();
        distinct.sort_by_key(|a| a.value);
        distinct.dedup();
        assert_eq!(
            distinct.len(),
            providers.len(),
            "Duplicate signing provider"
        );
        SigningConfigTable::read_write()
            .put(&SigningConfig {
                deployment,
                providers,
                next_key: 1,
                next_request: 1,
            })
            .unwrap();
    }
    #[action]
    fn newKey(provider: AccountNumber) -> u32 {
        let mut c = config();
        assert!(c.providers.contains(&provider), "Unknown signing provider");
        let id = c.next_key;
        assert!(id < 1 << 31, "Key namespace exhausted");
        c.next_key += 1;
        KeyTable::read_write()
            .put(&Key {
                id,
                owner: get_sender(),
                provider,
                public_root: Vec::new(),
                requested_block: block_info().0,
                published_block: 0,
            })
            .unwrap();
        PendingKeyTable::read_write()
            .put(&PendingKey { id, provider })
            .unwrap();
        SigningConfigTable::read_write().put(&c).unwrap();
        id
    }
    #[action]
    fn publishKey(key: u32, public_root: String) {
        let mut k = KeyTable::read()
            .get_index_pk()
            .get(&key)
            .expect("Unknown signing key");
        assert_eq!(
            get_sender(),
            k.provider,
            "Key publication requires designated provider"
        );
        assert!(k.public_root.is_empty(), "Public key is immutable");
        let (block_num, commit_num, _) = block_info();
        assert!(commit_num >= k.requested_block, "Key request is not final");
        k.public_root = must(signing_core::public_root_bytes(&public_root)).to_vec();
        k.published_block = block_num;
        KeyTable::read_write().put(&k).unwrap();
        if let Some(p) = PendingKeyTable::read().get_index_pk().get(&key) {
            PendingKeyTable::read_write().remove(&p);
        }
    }
    #[action]
    fn requestHash(key: u32, path: Vec<u32>, hash: [u8; 32]) -> u64 {
        let k = KeyTable::read()
            .get_index_pk()
            .get(&key)
            .expect("Unknown signing key");
        assert_eq!(
            get_sender(),
            k.owner,
            "Only key owner may request signatures"
        );
        assert!(!k.public_root.is_empty(), "Public key is not ready");
        let public_key = must(signing_core::child_public_bytes(&k.public_root, &path));
        let mut c = config();
        let id = c.next_request;
        c.next_request = c
            .next_request
            .checked_add(1)
            .expect("Signing request IDs exhausted");
        HashRequestTable::read_write()
            .put(&HashRequest {
                id,
                key,
                provider: k.provider,
                path,
                hash,
                public_key,
                requested_block: block_info().0,
                signature: Vec::new(),
                complete: false,
            })
            .unwrap();
        SigningConfigTable::read_write().put(&c).unwrap();
        id
    }
    #[action]
    fn publishSig(request: u64, signature: [u8; 64]) {
        let mut r = HashRequestTable::read()
            .get_index_pk()
            .get(&request)
            .expect("Unknown hash request");
        assert!(r.signature.is_empty(), "Signature already published");
        assert!(
            block_info().1 >= r.requested_block,
            "Signing request is not final"
        );
        must(signing_core::verify_bytes(
            &r.public_key,
            &r.hash,
            &signature,
        ));
        r.signature = signature.into();
        r.complete = true;
        HashRequestTable::read_write().put(&r).unwrap();
    }
    #[action]
    fn getKey(key: u32) -> Key {
        KeyTable::read()
            .get_index_pk()
            .get(&key)
            .expect("Unknown signing key")
    }
    /// A request, or none. For another app's query service, which cannot
    /// open this service's tables: it asks.
    #[action]
    fn findRequest(request: u64) -> Option<HashRequest> {
        HashRequestTable::read().get_index_pk().get(&request)
    }
    #[action]
    fn getRequest(request: u64) -> HashRequest {
        HashRequestTable::read()
            .get_index_pk()
            .get(&request)
            .expect("Unknown hash request")
    }
}

#[cfg(test)]
mod tests;
