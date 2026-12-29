//! The user store, checked by the real thing.

use ulna_auth::{Credential, Login, PasswordAuthenticator, StaticStore, Verdict};

/// Knows alice, whose password is wonderland.
pub fn check(login: &Login) -> Verdict {
    let mut store = StaticStore::default();
    store.insert(b"alice", Credential::cleartext(b"wonderland").unwrap());
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(PasswordAuthenticator::new().check(&store, login))
        .unwrap()
        .verdict
}
