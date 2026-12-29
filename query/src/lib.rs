//! signhash+1: the signing app's query service.
//!
//! `GET /snapshot?provider=<account>` is what a provider's daemon polls: the
//! service's configuration, that provider's keys still to be published and
//! requests still to be signed (at most 256 of each), and the block the
//! answer is of. Rows are found by the provider's number, and each row of
//! that provider's says its provider IN THE SPELLING THE QUESTION USED: an
//! account's number has more than one spelling (a name that does not fit
//! the short form is also written `#...`), and the daemon tells an answer
//! to its own question by the name it asked with. It reads `signhash`'s tables as its numbered sub-account
//! (the sub-accounts of one primary share read access), so it needs no flag.
#[psibase::service(name = "signhash+1")]
#[allow(non_snake_case)]
pub mod service {
    use psibase::*;
    use signing::{HashRequestTable, KeyTable, PendingKeyTable, SigningConfigTable};
    // The daemon speaks HTTP JSON. Keep this external representation
    // separate from the stored PSSZ rows, with no intermediate value tree.
    #[derive(psio::JsonText)]
    struct Snapshot {
        config: Option<Config>,
        keys: Vec<PendingKey>,
        requests: Vec<PendingRequest>,
        block_num: u32,
        commit_num: u32,
        now: i64,
    }

    #[derive(psio::JsonText)]
    struct Config {
        deployment: String,
        providers: Vec<AccountNumber>,
        next_key: u32,
        next_request: u64,
    }

    #[derive(psio::JsonText)]
    struct PendingKey {
        id: u32,
        owner: AccountNumber,
        provider: String,
        public_root: String,
        requested_block: u32,
        published_block: u32,
    }

    #[derive(psio::JsonText)]
    struct PendingRequest {
        id: u64,
        key: u32,
        provider: String,
        path: Vec<u32>,
        hash: String,
        public_key: String,
        requested_block: u32,
        signature: String,
        complete: bool,
    }

    #[action]
    #[allow(unused_variables)]
    fn serveSys(
        request: HttpRequest,
        socket: Option<i32>,
        user: Option<AccountNumber>,
    ) -> Option<HttpReply> {
        assert_eq!(
            get_sender(),
            psibase::services::http_server::SERVICE,
            "Native HTTP server required"
        );
        let target = request.target.to_string_lossy();
        if request.method == "GET" && target.starts_with("/snapshot?provider=") {
            let asked = target.strip_prefix("/snapshot?provider=")?;
            let provider: AccountNumber = asked.parse().ok()?;
            // A row of the asked provider's, with its provider written as
            // the question wrote it. A row of anybody else's keeps the
            // number's own text.
            let written = |of: AccountNumber| {
                if of == provider {
                    asked.to_string()
                } else {
                    of.to_string()
                }
            };
            let (block_num, commit_num, time) = signing::block_info();
            let requests: Vec<_> = HashRequestTable::read()
                .get_index_by_pending()
                .range((provider, false, 0)..=(provider, false, u64::MAX))
                .take(256)
                .collect();
            let mut keys = std::collections::BTreeMap::new();
            for pending in PendingKeyTable::read()
                .get_index_by_provider()
                .range((provider, 0)..=(provider, u32::MAX))
                .take(256)
            {
                if let Some(key) = KeyTable::read().get_index_pk().get(&pending.id) {
                    keys.insert(key.id, key);
                }
            }
            for r in &requests {
                if let std::collections::btree_map::Entry::Vacant(entry) = keys.entry(r.key) {
                    if let Some(key) = KeyTable::read().get_index_pk().get(&r.key) {
                        entry.insert(key);
                    }
                }
            }
            let body = psio::to_json(&Snapshot {
                config: SigningConfigTable::read()
                    .get_index_pk()
                    .get(&())
                    .map(|row| Config {
                        deployment: signing::display_bytes(&row.deployment),
                        providers: row.providers,
                        next_key: row.next_key,
                        next_request: row.next_request,
                    }),
                keys: keys
                    .into_values()
                    .map(|k| PendingKey {
                        id: k.id,
                        owner: k.owner,
                        provider: written(k.provider),
                        public_root: signing::display_root(&k.public_root)
                            .expect("stored public root"),
                        requested_block: k.requested_block,
                        published_block: k.published_block,
                    })
                    .collect(),
                requests: requests
                    .into_iter()
                    .map(|r| PendingRequest {
                        id: r.id,
                        key: r.key,
                        provider: written(r.provider),
                        path: r.path,
                        hash: signing::display_bytes(&r.hash),
                        public_key: signing::display_bytes(&r.public_key),
                        requested_block: r.requested_block,
                        signature: signing::display_bytes(&r.signature),
                        complete: r.complete,
                    })
                    .collect(),
                block_num,
                commit_num,
                now: time.into(),
            });
            return Some(HttpReply {
                status: 200,
                contentType: "application/json".into(),
                body: body.into_bytes().into(),
                headers: vec![HttpHeader {
                    name: "Cache-Control".into(),
                    value: "no-store".into(),
                }],
            });
        }
        // Then the two helpers a command line uses to pack an action, and
        // last the app's folder: its listing, manifest and schemas are served
        // from there (an account with a query service gets no site behind
        // its back: packages/user/Ipfs/APP.md).
        serve_action_templates::<signing::Wrapper>(&request)
            .or_else(|| serve_pack_action::<signing::Wrapper>(&request))
            .or_else(|| serve_site(&request, "site"))
    }
}
