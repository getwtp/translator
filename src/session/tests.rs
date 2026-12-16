use super::*;

fn cap(id: u8, required: bool, value: &[u8]) -> Cap {
    Cap::new(id, required, value)
}

#[test]
fn stream_ids_are_the_sessions_and_are_never_reused() {
    let mut s = Session::new(4, Vec::new());
    assert_eq!(s.allocate().unwrap(), 1);
    assert_eq!(s.allocate().unwrap(), 2);
    assert_eq!(s.next_stream, 3);
}

#[test]
fn a_token_is_consumed_by_the_carrier_that_presents_it() {
    let mut s = Session::new(4, Vec::new());
    s.rotate_token(b"abc".to_vec());
    assert_eq!(s.take_token(), b"abc");
    assert!(
        s.take_token().is_empty(),
        "a single-use token cannot be presented twice"
    );
}

#[test]
fn a_session_capability_that_disagrees_keeps_the_carrier_out() {
    let mut s = Session::new(4, Vec::new());
    assert!(s.agree_caps(&[cap(caps::PRIORITY, false, &[1])]));
    assert!(s.agree_caps(&[cap(caps::PRIORITY, false, &[1])]));
    assert!(
        !s.agree_caps(&[cap(caps::PRIORITY, false, &[0])]),
        "§3.5: session-scoped values must not change between carriers"
    );
    assert!(
        s.agree_caps(&[
            cap(caps::PRIORITY, false, &[1]),
            cap(caps::DATAGRAM_RELIABILITY, false, &[0])
        ]),
        "a carrier-scoped capability may differ"
    );
}
