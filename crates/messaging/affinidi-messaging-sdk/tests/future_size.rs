//! How large the futures of the receive and request calls are.
//!
//! A caller holds the future of what it awaits inline, and so does its own
//! caller, up to the task. A debug build also copies each of them on the stack,
//! so a few KiB here became hundreds in an application, and overflowed the
//! 2 MiB stack of a tokio worker thread. When a limit fails, `Box::pin` the
//! large part inside the SDK rather than raise it.
#![cfg(feature = "tsp")]

use std::sync::Arc;

use affinidi_messaging_sdk::{ATM, config::ATMConfig, profiles::ATMProfile};
use affinidi_tdk_common::{TDKSharedState, config::TDKConfig};

const DID: &str = "did:key:z6MkiToqovww7vYtxm1xNM15u9JzqzUFZ1k7s7MazYJUyAxv";

#[tokio::test]
async fn a_caller_holds_small_futures() {
    let tdk = TDKConfig::builder()
        .with_load_environment(false)
        .build()
        .unwrap();
    let tdk = Arc::new(TDKSharedState::new(tdk).await.unwrap());
    let atm = ATM::new(ATMConfig::builder().build().unwrap(), tdk)
        .await
        .unwrap();
    let profile = ATMProfile::new(&atm, None, DID.to_string(), Some(DID.to_string()))
        .await
        .unwrap();
    let profile = Arc::new(profile);
    let (pickup, tasks, tsp) = (atm.message_pickup(), atm.trust_tasks(), atm.tsp());

    let too_large: Vec<_> = [
        ("unpack", size_of_val(&atm.unpack("")), 1024),
        ("tsp unpack", size_of_val(&tsp.unpack(&profile, "")), 1024),
        (
            "live_stream_next",
            size_of_val(&pickup.live_stream_next(&profile, None, true)),
            1024,
        ),
        (
            "send_delivery_request",
            size_of_val(&pickup.send_delivery_request(&profile, None, true)),
            7 * 1024,
        ),
        (
            "send_delivery_request_frames",
            size_of_val(&pickup.send_delivery_request_frames(&profile, None, true)),
            7 * 1024,
        ),
        ("ping", size_of_val(&tasks.ping(&profile, None)), 11 * 1024),
        (
            "account_get",
            size_of_val(&tasks.account_get(&profile, None)),
            11 * 1024,
        ),
    ]
    .into_iter()
    .filter(|(_, size, limit)| size > limit)
    .collect();
    assert!(too_large.is_empty(), "(call, bytes, limit): {too_large:#?}");
}
