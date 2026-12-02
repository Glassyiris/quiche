// Copyright (C) 2026, The quiche-honk authors.
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
//     * Redistributions of source code must retain the above copyright notice,
//       this list of conditions and the following disclaimer.
//     * Redistributions in binary form must reproduce the above copyright
//       notice, this list of conditions and the following disclaimer in the
//       documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
// LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
// CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
// SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
// CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
// ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
// POSSIBILITY OF SUCH DAMAGE.

use super::*;
use crate::frame::Frame;
use crate::test_utils::Pipe;

fn path(conn: &Connection, pid: usize) -> PathStats {
    conn.paths.get(pid).unwrap().stats()
}

fn ping(conn: &mut Connection, now: Instant) -> u64 {
    conn.send_ack_eliciting().unwrap();
    conn.send_on_path_with_meta_at(
        &mut [0; 1500],
        None,
        None,
        now,
        SendMode::Normal,
        |_, _| {},
    )
    .unwrap();
    conn.pkt_num_spaces[packet::Epoch::Application]
        .largest_tx_pkt_num
        .unwrap()
}

fn ack(
    src: &mut Connection, dst: &mut Connection, from: SocketAddr,
    numbers: &[u64], now: Instant,
) -> Result<usize> {
    let mut ranges = ranges::RangeSet::default();
    for &pn in numbers {
        ranges.insert(pn..pn + 1);
    }
    let frame = Frame::ACK {
        ranges,
        ack_delay: 0,
        ecn_counts: None,
    };
    let mut buf = [0; 1500];
    let n = test_utils::encode_pkt(src, Type::Short, &[frame], &mut buf)?;
    let to = dst.paths.get_active()?.local_addr();
    dst.recv_at(&mut buf[..n], RecvInfo { from, to }, now)
}

#[rstest]
fn multi_packet_ack_counts(#[values("cubic", "bbr2_gcongestion")] cc: &str) {
    let mut cfg = Pipe::default_config(cc).unwrap();
    cfg.set_active_connection_id_limit(2);
    let mut p = pipe_with_exchanged_cids(&mut cfg, 16, 16, 1);
    let alternate: SocketAddr = "127.0.0.1:5678".parse().unwrap();
    p.client.probe_path(alternate, Pipe::server_addr()).unwrap();
    p.advance().unwrap();
    let tx = p.server.paths.get_active_path_id().unwrap();
    let rx = p
        .server
        .paths
        .path_id_from_addrs(&(Pipe::server_addr(), alternate))
        .unwrap();
    assert_ne!(tx, rx);
    let before = path(&p.server, tx);
    let other = path(&p.server, rx);
    let now = Instant::now();
    let numbers: Vec<_> = (0..3).map(|_| ping(&mut p.server, now)).collect();
    assert_eq!(
        path(&p.server, tx).sent_ack_eliciting,
        before.sent_ack_eliciting + 3
    );
    for i in 1..=2 {
        ack(
            &mut p.client,
            &mut p.server,
            alternate,
            &numbers,
            now + Duration::from_micros(i),
        )
        .unwrap();
        let sent = path(&p.server, tx);
        let received = path(&p.server, rx);
        assert_eq!(sent.acked_ack_eliciting, before.acked_ack_eliciting + 3);
        assert_eq!(received.acked_ack_eliciting, other.acked_ack_eliciting);
        assert_eq!(sent.ack_frames_rx, before.ack_frames_rx);
        assert_eq!(received.ack_frames_rx, other.ack_frames_rx + i);
        assert_eq!(sent.congestion_events, before.congestion_events);
    }
}

#[test]
fn pure_close_packets_do_not_count_as_ack_eliciting() {
    for app in [false, true] {
        let mut p = Pipe::new("cubic").unwrap();
        p.handshake().unwrap();
        p.advance().unwrap();
        let pid = p.client.paths.get_active_path_id().unwrap();
        let before = path(&p.client, pid);
        p.client.close(app, 0, b"done").unwrap();
        let mut buf = [0; 1200];
        let (n, _) = p.client.send(&mut buf).unwrap();
        let frames =
            test_utils::decode_pkt(&mut p.server, &mut buf[..n]).unwrap();
        assert!(matches!(
            (app, frames.as_slice()),
            (true, [Frame::ApplicationClose { .. }]) |
                (false, [Frame::ConnectionClose { .. }])
        ));
        let after = path(&p.client, pid);
        assert_eq!(after.sent, before.sent + 1);
        assert_eq!(after.sent_ack_eliciting, before.sent_ack_eliciting);
    }
}

#[rstest]
fn loss_batches_and_probes(
    #[values("cubic", "bbr2_gcongestion")] cc: &str,
    #[values(false, true)] probe: bool, #[values(false, true)] timer: bool,
) {
    let mut cfg = Pipe::default_config(cc).unwrap();
    cfg.set_max_send_udp_payload_size(1400);
    cfg.discover_pmtu(probe);
    let mut p = Pipe::with_config(&mut cfg).unwrap();
    p.handshake().unwrap();
    p.advance().unwrap();
    let pid = p.client.paths.get_active_path_id().unwrap();
    let before = path(&p.client, pid);
    let now = Instant::now() + Duration::from_millis(20);
    if probe {
        p.client.revalidate_pmtu();
        let (n, _) = p
            .client
            .send_on_path_with_meta_at(
                &mut [0; 1500],
                None,
                None,
                now,
                SendMode::Normal,
                |_, _| {},
            )
            .unwrap();
        assert_eq!(n, 1400);
    } else {
        ping(&mut p.client, now);
        ping(&mut p.client, now);
    }
    assert_eq!(
        path(&p.client, pid).sent_pmtud_probes,
        before.sent_pmtud_probes + u64::from(probe)
    );
    let numbers: Vec<_> = (0..if timer { 1 } else { 3 })
        .map(|_| ping(&mut p.client, now))
        .collect();
    let recv = now + Duration::from_micros(1);
    ack(
        &mut p.server,
        &mut p.client,
        Pipe::server_addr(),
        &numbers,
        recv,
    )
    .unwrap();
    let mut after_time = recv;
    if timer {
        let pre = path(&p.client, pid);
        assert_eq!(
            (pre.lost_pmtud_probes, pre.congestion_events),
            (before.lost_pmtud_probes, before.congestion_events)
        );
        after_time = p.client.timeout_instant().unwrap();
        p.client.on_timeout_at(after_time);
    }
    for repeat in [false, true] {
        if repeat {
            ack(
                &mut p.server,
                &mut p.client,
                Pipe::server_addr(),
                &numbers,
                after_time,
            )
            .unwrap();
        }
        let after = path(&p.client, pid);
        assert_eq!(
            after.lost_pmtud_probes,
            before.lost_pmtud_probes + u64::from(probe)
        );
        assert_eq!(
            after.congestion_events,
            before.congestion_events + u64::from(!probe)
        );
    }
}

fn control_frames(p: &mut Pipe) -> Result<Vec<Frame>> {
    let mut buf = [0; 1500];
    let (n, _) = p.client.send_on_path_with_meta_at(
        &mut buf,
        None,
        None,
        Instant::now(),
        SendMode::ControlOnly,
        |_, _| {},
    )?;
    test_utils::decode_pkt(&mut p.server, &mut buf[..n])
}

#[test]
fn advertise_window_floors() {
    let mut cfg = Pipe::default_config("cubic").unwrap();
    cfg.set_initial_max_streams_bidi(10);
    let mut p = Pipe::with_config(&mut cfg).unwrap();
    p.handshake().unwrap();
    p.advance().unwrap();
    p.server.stream_send(1, b"abc", false).unwrap();
    let flight = test_utils::emit_flight(&mut p.server).unwrap();
    test_utils::process_flight(&mut p.client, flight).unwrap();
    assert_eq!(p.client.stream_recv(1, &mut [0; 1]), Ok((1, false)));
    // No ACK remains to wake the selector on behalf of a missing credit flag.
    control_frames(&mut p).unwrap();
    p.client.get_or_create_stream(2, true).unwrap(); // local uni: send only
    p.client
        .get_or_create_stream(5, false)
        .unwrap()
        .recv
        .write(RangeBuf::from(b"z", 4, true))
        .unwrap(); // known final offset, still has a hole
    p.client
        .get_or_create_stream(9, false)
        .unwrap()
        .recv
        .reset(42, 0)
        .unwrap();
    p.client
        .get_or_create_stream(13, false)
        .unwrap()
        .recv
        .shutdown()
        .unwrap();
    let pre = p.client.flow_control_stats();
    assert_eq!(
        (
            pre.rx_data,
            pre.rx_consumed,
            pre.rx_max_data,
            pre.rx_window,
            pre.max_stream_rx_window
        ),
        (3, 1, 30, 30, 15)
    );
    assert_eq!((pre.tx_data, pre.tx_max_data), (0, 30));
    p.client.ensure_recv_window_lower_bound(40, 18);
    let pending = p.client.flow_control_stats();
    assert_eq!(
        (
            pending.rx_max_data,
            pending.rx_window,
            pending.max_stream_rx_window
        ),
        (30, 40, 18)
    );
    let frames = control_frames(&mut p).unwrap();
    assert!(frames.contains(&Frame::MaxData { max: 41 }));
    let credits: Vec<_> = frames
        .iter()
        .filter_map(|f| match f {
            Frame::MaxStreamData { stream_id, max } => Some((*stream_id, *max)),
            _ => None,
        })
        .collect();
    assert_eq!(credits, [(1, 19)]);
    assert_eq!(p.client.flow_control_stats().rx_max_data, 41);
    p.client.ensure_recv_window_lower_bound(40, 18);
    assert_eq!(control_frames(&mut p), Err(Error::Done));
    let new = &p.client.get_or_create_stream(17, false).unwrap().recv;
    assert_eq!((new.max_data(), new.window()), (15, 18));
    let frames = control_frames(&mut p).unwrap();
    assert!(frames.contains(&Frame::MaxStreamData {
        stream_id: 17,
        max: 18
    }));
    assert_eq!(control_frames(&mut p), Err(Error::Done));
}

#[test]
fn stream_floor_coupled_conn_bump_advertises_max_data() {
    let mut cfg = Pipe::default_config("cubic").unwrap();
    cfg.set_initial_max_stream_data_bidi_remote(20);
    let mut p = Pipe::with_config(&mut cfg).unwrap();
    p.handshake().unwrap();
    p.server.stream_send(1, b"x", false).unwrap();
    p.advance().unwrap();
    assert_eq!(p.client.flow_control_stats().max_stream_rx_window, 20);
    p.client.ensure_recv_window_lower_bound(0, 24);
    assert_eq!(p.client.flow_control_stats().rx_max_data, 30);
    assert_eq!(p.server.flow_control_stats().tx_max_data, 30);
    let mut buf = [0; 1200];
    let (n, _) = p
        .client
        .send_on_path_with_meta_at(
            &mut buf,
            None,
            None,
            Instant::now(),
            SendMode::ControlOnly,
            |_, _| {},
        )
        .unwrap();
    p.server_recv(&mut buf[..n]).unwrap();
    assert_eq!(p.server.flow_control_stats().tx_max_data, 36);
    p.client.ensure_recv_window_lower_bound(36, 0);
    assert_eq!(p.client.flow_control_stats().rx_max_data, 36);
    assert_eq!(control_frames(&mut p), Err(Error::Done));
}

#[test]
fn zero_capacity_is_not_an_eviction() {
    let mut cfg = Pipe::default_config("cubic").unwrap();
    cfg.enable_dgram(true, 0, 2);
    let mut p = Pipe::with_config(&mut cfg).unwrap();
    p.handshake().unwrap();
    p.advance().unwrap();
    p.client.dgram_send(b"test").unwrap();
    let mut wire = [0; 1200];
    let (n, _) = p.client.send(&mut wire).unwrap();
    p.server_recv(&mut wire[..n]).unwrap();
    assert_eq!(p.server.dgram_recv(&mut wire), Err(Error::Done));
    assert_eq!(p.server.stats().dgram_recv_dropped, 0);
}

#[test]
fn window_credit_stops_at_varint_max() {
    let cap = octets::MAX_VAR_INT;
    let mut fc = flowcontrol::FlowControl::new(cap - 1, 10, u64::MAX);
    fc.add_consumed(cap - 2);
    assert!(fc.ensure_window_lower_bound(cap));
    assert_eq!(fc.max_data_next(), cap);
    fc.update_max_data(Instant::now());
    assert_eq!(fc.max_data(), cap);
    assert!(!fc.should_update_max_data());
}
