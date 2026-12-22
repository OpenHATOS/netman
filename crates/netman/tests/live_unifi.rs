#[path = "support/live.rs"]
mod live;

#[test]
#[ignore = "requires explicit opt-in and a service socket"]
fn live_unifi() {
    assert!(
        std::env::var("NETMAN_LIVE_TEST").as_deref() == Ok("1"),
        "set NETMAN_LIVE_TEST=1 to opt in"
    );
    let socket = std::env::var_os("NETMAN_LIVE_SOCKET").expect("NETMAN_LIVE_SOCKET is required");
    live::run_socket(std::path::Path::new(&socket));
}
