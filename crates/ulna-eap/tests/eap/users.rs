//! The user store, checked by the real thing.

use ulna_auth::{Login, Password, StaticStore, Verdict, check_login};

/// Knows alice, whose password is wonderland.
pub fn check(login: &Login) -> Verdict {
    let mut store = StaticStore::default();
    store.insert(b"alice", Password::new("wonderland").unwrap());
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(check_login(&store, login))
        .unwrap()
        .verdict
}
