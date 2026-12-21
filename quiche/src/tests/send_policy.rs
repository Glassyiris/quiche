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

fn send(
    conn: &mut Connection, buf: &mut [u8], now: Instant, mode: SendMode,
) -> Result<(usize, StreamRanges)> {
    let mut ranges = StreamRanges::new();
    let (n, _) =
        conn.send_on_path_with_meta_at(buf, None, None, now, mode, |id, r| {
            ranges.push((id, r))
        })?;
    Ok((n, ranges))
}

fn wire_ranges(frames: &[Frame]) -> StreamRanges {
    frames
        .iter()
        .filter_map(|f| match f {
            Frame::Stream { stream_id, data } if !data.is_empty() =>
                Some((*stream_id, data.off()..data.max_off())),
            _ => None,
        })
        .collect()
}

#[test]
fn control_only_full_duplex() {
    let mut cfg = Pipe::default_config("cubic").unwrap();
    cfg.enable_dgram(true, 5, 5);
    cfg.set_max_send_udp_payload_size(1400);
    let mut p = Pipe::with_config(&mut cfg).unwrap();
    p.handshake().unwrap();
    p.advance().unwrap();
    let now = Instant::now();
    let mut buf = [0; 1500];
    p.client.stream_send(0, b"queued", true).unwrap();
    p.client.dgram_send(b"message").unwrap();
    p.server.stream_send(1, b"123456789", false).unwrap();
    let (n, _) = p.server.send(&mut buf).unwrap();
    p.client_recv(&mut buf[..n]).unwrap();
    assert_eq!(p.client.stream_recv(1, &mut buf), Ok((9, false)));
    let fairness = p.client.emit_dgram;
    let (n, ranges) =
        send(&mut p.client, &mut buf, now, SendMode::ControlOnly).unwrap();
    let frames = test_utils::decode_pkt(&mut p.server, &mut buf[..n]).unwrap();
    assert!(frames.iter().any(|f| matches!(f, Frame::ACK { .. })));
    assert!(frames.iter().any(
        |f| matches!(f, Frame::MaxStreamData { stream_id: 1, max } if *max > 15)
    ));
    assert!(
        !frames
            .iter()
            .any(|f| matches!(f, Frame::Stream { .. } | Frame::Datagram { .. })),
        "{frames:?}"
    );
    assert!(ranges.is_empty());
    assert_eq!(p.client.emit_dgram, fairness);
    p.client.send_ack_eliciting().unwrap();
    assert_eq!(
        send(&mut p.client, &mut buf, now, SendMode::ControlOnly),
        Err(Error::Done)
    );
    let mut normal = Vec::new();
    for _ in 0..2 {
        let (n, ranges) =
            send(&mut p.client, &mut buf, now, SendMode::Normal).unwrap();
        let frames =
            test_utils::decode_pkt(&mut p.server, &mut buf[..n]).unwrap();
        assert_eq!(ranges, wire_ranges(&frames));
        normal.extend(frames);
    }
    assert!(normal.iter().any(|f| matches!(f,Frame::Stream {stream_id:0,data} if data.fin() && &data[..] == b"queued")));
    assert!(normal
        .iter()
        .any(|f| matches!(f,Frame::Datagram {data} if data == b"message")));
}

#[test]
fn control_only_ack_ignores_future_data_pacing_deadline() {
    let mut cfg = Pipe::default_config("brutal").unwrap();
    cfg.set_brutal_rate_bps(800_000);
    let mut p = Pipe::with_config(&mut cfg).unwrap();
    p.handshake().unwrap();
    p.advance().unwrap();
    let now = Instant::now() + Duration::from_secs(1);
    let mut buf = [0; 1200];
    p.client.stream_send(0, b"paced", false).unwrap();
    let (_, data) = p
        .client
        .send_on_path_with_meta_at(
            &mut buf,
            None,
            None,
            now,
            SendMode::Normal,
            |_, _| {},
        )
        .unwrap();
    assert!(data.at > now);
    p.client.stream_send(0, b"queued", false).unwrap();
    p.server.send_ack_eliciting().unwrap();
    let (n, _) = send(&mut p.server, &mut buf, now, SendMode::Normal).unwrap();
    p.client
        .recv_at(
            &mut buf[..n],
            RecvInfo {
                from: Pipe::server_addr(),
                to: Pipe::client_addr(),
            },
            now,
        )
        .unwrap();
    let (n, ack) = p
        .client
        .send_on_path_with_meta_at(
            &mut buf,
            None,
            None,
            now,
            SendMode::ControlOnly,
            |_, _| panic!("unexpected STREAM"),
        )
        .unwrap();
    let frames = test_utils::decode_pkt(&mut p.server, &mut buf[..n]).unwrap();
    assert!(
        matches!(frames.as_slice(), [Frame::ACK { .. }]),
        "{frames:?}"
    );
    assert_eq!(ack.at, now);
    assert_eq!(
        p.client.get_next_release_time().unwrap().time(now),
        Some(data.at)
    );
}

#[test]
fn normal_urgent_close_and_pto_ignore_future_data_pacing_deadline() {
    let mut cfg = Pipe::default_config("brutal").unwrap();
    cfg.set_brutal_rate_bps(800_000);
    let mut p = Pipe::with_config(&mut cfg).unwrap();
    p.handshake().unwrap();
    p.advance().unwrap();
    let now = Instant::now() + Duration::from_secs(1);
    let mut buf = [0; 1200];
    let normal = |conn: &mut Connection, buf: &mut [u8]| {
        conn.send_on_path_with_meta_at(
            buf,
            None,
            None,
            now,
            SendMode::Normal,
            |_, _| {},
        )
        .unwrap()
    };
    p.client.stream_send(0, b"paced", false).unwrap();
    let (_, data) = normal(&mut p.client, &mut buf);
    assert!(data.at > now);
    p.client
        .paths
        .get_active_mut()
        .unwrap()
        .recovery
        .inc_loss_probes(packet::Epoch::Application);
    let (n, probe) = normal(&mut p.client, &mut buf);
    let frames = test_utils::decode_pkt(&mut p.server, &mut buf[..n]).unwrap();
    assert!(frames.iter().any(|f| matches!(f, Frame::Ping { .. })));
    assert_eq!(probe.at, now);

    p.client.close(false, 0, b"done").unwrap();
    let (n, close) = normal(&mut p.client, &mut buf);
    let frames = test_utils::decode_pkt(&mut p.server, &mut buf[..n]).unwrap();
    assert!(frames
        .iter()
        .any(|f| matches!(f, Frame::ConnectionClose { .. })));
    assert_eq!(close.at, now);
    assert!(p.client.is_draining());
    assert!(!p.client.has_urgent_send());
    assert_eq!(
        p.client.get_next_release_time().unwrap().time(now),
        Some(data.at)
    );

    let mut fresh = Pipe::with_config(&mut cfg).unwrap();
    let (_, initial) = normal(&mut fresh.client, &mut buf);
    assert_eq!(initial.at, now);
    assert!(!fresh.client.is_established());
    fresh.client.on_timeout_at(fresh.client.idle_timer.unwrap());
    assert!(fresh.client.is_closed());
    assert!(!fresh.client.has_urgent_send());
}

#[test]
fn control_only_requeues_ack_declared_stream_loss() {
    let mut p = Pipe::new("cubic").unwrap();
    p.handshake().unwrap();
    p.advance().unwrap();
    let now = Instant::now();
    let mut buf = [0; 1200];
    p.client.stream_send(0, b"retry", true).unwrap();
    let (_, first) =
        send(&mut p.client, &mut buf, now, SendMode::Normal).unwrap();
    assert_eq!(first.as_slice(), &[(0, 0..5)]);
    // Drop the STREAM packet; the peer's ACK declares it lost.
    test_utils::trigger_ack_based_loss(&mut p.client, &mut p.server);
    assert!(p
        .client
        .paths
        .get_active()
        .unwrap()
        .recovery
        .has_lost_frames(packet::Epoch::Application));
    assert_eq!(
        send(
            &mut p.client,
            &mut buf,
            Instant::now(),
            SendMode::ControlOnly
        ),
        Err(Error::Done)
    );
    let (n, retry) =
        send(&mut p.client, &mut buf, Instant::now(), SendMode::Normal).unwrap();
    assert_eq!(retry, first);
    p.server_recv(&mut buf[..n]).unwrap();
    assert_eq!(p.server.stream_recv(0, &mut buf), Ok((5, true)));
    assert_eq!(&buf[..5], b"retry");
}

#[test]
fn control_only_defers_pmtu_and_requested_ping() {
    let mut cfg = Pipe::default_config("cubic").unwrap();
    cfg.set_max_send_udp_payload_size(1400);
    cfg.discover_pmtu(true);
    let mut p = Pipe::with_config(&mut cfg).unwrap();
    p.handshake().unwrap();
    p.advance().unwrap();
    p.client.revalidate_pmtu();
    let before = p
        .client
        .paths
        .get_active()
        .unwrap()
        .recovery
        .max_datagram_size();
    let mut buf = [0; 1500];
    let now = Instant::now();
    p.client.send_ack_eliciting().unwrap();
    assert_eq!(
        send(&mut p.client, &mut buf, now, SendMode::ControlOnly),
        Err(Error::Done)
    );
    let path = p.client.paths.get_active().unwrap();
    assert_eq!(path.recovery.max_datagram_size(), before);
    assert!(
        path.pmtud.as_ref().unwrap().should_probe() && path.needs_ack_eliciting
    );
    let (n, _) = send(&mut p.client, &mut buf, now, SendMode::Normal).unwrap();
    assert_eq!(n, 1400);
}

fn sent_packet_budget_pipe(cc: &str, limit: usize) -> Pipe {
    let brutal = cc == "brutal";
    let mut cfg =
        Pipe::default_config(if brutal { "bbr2_gcongestion" } else { cc })
            .unwrap();
    cfg.set_max_outstanding_sent_packets(NonZeroUsize::new(limit));
    cfg.set_initial_max_data(16_384);
    cfg.set_initial_max_stream_data_bidi_remote(16_384);
    cfg.enable_dgram(true, 32, 32);
    let mut p = Pipe::with_config(&mut cfg).unwrap();
    p.handshake().unwrap();
    p.advance().unwrap();
    if brutal {
        p.server.enable_brutal(12_500_000).unwrap();
    }

    p
}

#[rstest]
fn sent_packet_budget_reserves_control_and_resumes_data(
    #[values("brutal", "bbr2_gcongestion", "cubic")] cc: &str,
) {
    let mut p = sent_packet_budget_pipe(cc, 32);

    // Delay this PING so it can't acknowledge any of the following flight.
    let mut ping = [0; 1200];
    p.client.send_ack_eliciting().unwrap();
    let (ping_len, _) = p.client.send(&mut ping).unwrap();

    // Fill 30 packet slots without exhausting the byte-based cwnd.
    let mut buf = [0; 1200];
    for i in 0..30 {
        if i % 5 == 0 {
            assert_eq!(p.server.stream_send(1, &[42; 1000], false), Ok(1000));
        } else {
            p.server.dgram_send(&[i]).unwrap();
        }
        let (n, _) = p.server.send(&mut buf).unwrap();
        p.client_recv(&mut buf[..n]).unwrap();
    }
    assert_eq!(p.server.tracked_sent_packets(), 30);
    assert_eq!(p.server.stream_send(1, &[42], true), Ok(1));
    p.server.dgram_send(&[30]).unwrap();
    p.server.send_ack_eliciting().unwrap();
    let last_tx = p.server.last_tx_data;
    assert_eq!(p.server.send(&mut buf), Err(Error::Done));
    assert_eq!(p.server.last_tx_data, last_tx);
    assert!(p.server.local_error().is_none());

    // Use both reserved slots, first for the ACK and then a PTO probe.
    p.server_recv(&mut ping[..ping_len]).unwrap();
    let (n, _) = p.server.send(&mut buf).unwrap();
    let frames =
        test_utils::decode_pkt(&mut p.client, &mut buf[..n].to_vec()).unwrap();
    assert!(matches!(frames.as_slice(), [Frame::ACK { .. }]));
    p.client_recv(&mut buf[..n]).unwrap();
    p.server
        .paths
        .get_active_mut()
        .unwrap()
        .recovery
        .inc_loss_probes(packet::Epoch::Application);
    let (n, _) = p.server.send(&mut buf).unwrap();
    let frames =
        test_utils::decode_pkt(&mut p.client, &mut buf[..n].to_vec()).unwrap();
    assert!(frames.iter().any(|f| matches!(f, Frame::Ping { .. })));
    p.client_recv(&mut buf[..n]).unwrap();
    assert_eq!(p.server.tracked_sent_packets(), 32);
    assert_eq!(p.server.dgram_send_queue_len(), 1);
    assert_eq!(p.server.send(&mut buf), Err(Error::Done));
    assert!(p.server.local_error().is_none());

    p.advance().unwrap();
    let mut stream = [0; 6001];
    assert_eq!(p.client.stream_recv(1, &mut stream), Ok((6001, true)));
    assert_eq!(stream, [42; 6001]);
    for i in (0..30).filter(|i| i % 5 != 0).chain([30]) {
        assert_eq!(p.client.dgram_recv(&mut buf), Ok(1));
        assert_eq!(buf[0], i);
    }
}

#[rstest]
fn tiny_sent_packet_budget_allows_one_data_packet(#[values(1, 2)] limit: usize) {
    let mut p = Pipe::new("cubic").unwrap();
    p.handshake().unwrap();
    p.advance().unwrap();
    // The handshake itself needs more than one control packet.
    p.server.max_outstanding_sent_packets = NonZeroUsize::new(limit);
    let mut buf = [0; 1200];
    p.server.stream_send(1, b"a", false).unwrap();
    let (n, _) = p.server.send(&mut buf).unwrap();
    p.client_recv(&mut buf[..n]).unwrap();
    p.server.stream_send(1, b"b", true).unwrap();
    assert_eq!(p.server.send(&mut buf), Err(Error::Done));
    assert_eq!(p.server.tracked_sent_packets(), 1);
    assert!(p.server.local_error().is_none());
    p.advance().unwrap();
    assert_eq!(p.client.stream_recv(1, &mut buf), Ok((2, true)));
    assert_eq!(&buf[..2], b"ab");
}

// Fill the data budget with STREAM packets interleaved with DATAGRAMs.
fn send_mixed_flight(p: &mut Pipe, count: u8, deliver: Range<u8>) {
    let mut buf = [0; 1200];
    for i in 0..count {
        if i % 5 == 0 {
            assert_eq!(p.server.stream_send(1, &[i], false), Ok(1));
        } else {
            p.server.dgram_send(&[i]).unwrap();
        }
        let (n, _) = p.server.send(&mut buf).unwrap();
        if deliver.contains(&i) {
            p.client_recv(&mut buf[..n]).unwrap();
        }
    }
    assert_eq!(p.server.tracked_sent_packets(), usize::from(count));
}

#[rstest]
fn sent_packet_budget_reclaims_lost_head_before_retransmit(
    #[values("brutal", "bbr2_gcongestion", "cubic")] cc: &str,
) {
    let mut p = sent_packet_budget_pipe(cc, 32);
    send_mixed_flight(&mut p, 30, 1..30);

    // A single ACK declares the first STREAM lost but leaves the whole
    // flight in the recovery queue, with no timer to remove it later.
    let mut buf = [0; 1200];
    let (n, _) = p.client.send(&mut buf).unwrap();
    p.server_recv(&mut buf[..n]).unwrap();
    let recovery = &p.server.paths.get_active().unwrap().recovery;
    assert_eq!(recovery.bytes_in_flight(), 0);
    assert_eq!(recovery.loss_detection_timer(), None);
    assert_eq!(p.server.tracked_sent_packets(), 30);

    let (n, retry) =
        send(&mut p.server, &mut buf, Instant::now(), SendMode::Normal).unwrap();
    assert_eq!(p.server.tracked_sent_packets(), 1);
    assert_eq!(retry.as_slice(), &[(1, 0..1)]);
    p.client_recv(&mut buf[..n]).unwrap();
    assert_eq!(p.server.stream_send(1, &[30], true), Ok(1));
    p.advance().unwrap();
    assert_eq!(p.client.stream_recv(1, &mut buf), Ok((7, true)));
    assert_eq!(&buf[..7], &[0, 5, 10, 15, 20, 25, 30]);
    assert!(p.server.local_error().is_none());
}

#[rstest]
fn sent_packet_budget_reclaims_lost_head_with_in_flight_tail(
    #[values("cubic", "bbr2_gcongestion", "brutal")] cc: &str,
) {
    let mut p = sent_packet_budget_pipe(cc, 32);
    send_mixed_flight(&mut p, 30, 1..29);

    // The ACK declares the first STREAM lost but leaves the last DATAGRAM
    // in flight. Without reclaiming the prefix, data stays backpressured.
    let mut buf = [0; 1200];
    let (n, _) = p.client.send(&mut buf).unwrap();
    p.server_recv(&mut buf[..n]).unwrap();
    let recovery = &p.server.paths.get_active().unwrap().recovery;
    assert!(recovery.bytes_in_flight() > 0);
    assert!(recovery.loss_detection_timer().is_some());
    assert_eq!(p.server.tracked_sent_packets(), 30);

    let (n, retry) =
        send(&mut p.server, &mut buf, Instant::now(), SendMode::Normal).unwrap();
    assert_eq!(p.server.tracked_sent_packets(), 2);
    assert_eq!(retry.as_slice(), &[(1, 0..1)]);
    p.client_recv(&mut buf[..n]).unwrap();
    assert_eq!(p.client.stream_recv(1, &mut buf), Ok((6, false)));
    assert_eq!(&buf[..6], &[0, 5, 10, 15, 20, 25]);
    assert!(p.server.local_error().is_none());
}

#[rstest]
fn sent_packet_budget_reclaims_losses_before_control_only_ack(
    #[values("brutal", "bbr2_gcongestion", "cubic")] cc: &str,
) {
    let mut p = sent_packet_budget_pipe(cc, 48);
    send_mixed_flight(&mut p, 45, 0..0);
    let mut buf = [0; 1200];

    // Drain both PTOs completely. Only the last of the three probes arrives.
    let mut now = Instant::now();
    for probes in [46..=46, 47..=48] {
        now = p.server.timeout_instant().unwrap();
        p.server.on_timeout_at(now);
        for tracked in probes {
            let (n, ranges) =
                send(&mut p.server, &mut buf, now, SendMode::Normal).unwrap();
            assert!(ranges.is_empty());
            assert_eq!(p.server.tracked_sent_packets(), tracked);
            if tracked == 48 {
                p.client_recv(&mut buf[..n]).unwrap();
            }
        }
        let recovery = &p.server.paths.get_active().unwrap().recovery;
        assert_eq!(recovery.loss_probes(packet::Epoch::Application), 0);
    }

    // ACK only the last probe and send a new request in the same packet.
    p.client.stream_send(0, b"request", true).unwrap();
    let (n, _) = p.client.send(&mut buf).unwrap();
    now += Duration::from_millis(1);
    p.server
        .recv_at(
            &mut buf[..n],
            RecvInfo {
                from: Pipe::client_addr(),
                to: Pipe::server_addr(),
            },
            now,
        )
        .unwrap();
    assert_eq!(p.server.tracked_sent_packets(), 48);
    let (n, ranges) =
        send(&mut p.server, &mut buf, now, SendMode::ControlOnly).unwrap();
    assert!(p.server.tracked_sent_packets() < 45);
    assert!(ranges.is_empty());
    let frames =
        test_utils::decode_pkt(&mut p.client, &mut buf[..n].to_vec()).unwrap();
    assert!(frames.iter().any(|f| matches!(f, Frame::ACK { .. })));
    assert!(p.server.local_error().is_none());
    p.client_recv(&mut buf[..n]).unwrap();

    let (n, retry) =
        send(&mut p.server, &mut buf, now, SendMode::Normal).unwrap();
    assert_eq!(retry.as_slice(), &[(1, 0..9)]);
    p.client_recv(&mut buf[..n]).unwrap();
    assert_eq!(p.client.stream_recv(1, &mut buf), Ok((9, false)));
    assert_eq!(&buf[..9], &[0, 5, 10, 15, 20, 25, 30, 35, 40]);
    assert!(p.server.local_error().is_none());
}

#[rstest]
fn sent_packet_budget_elicits_ack_in_last_data_slot(
    #[values(1, 2, 16, 25)] limit: usize,
) {
    let mut cfg = Pipe::default_config("cubic").unwrap();
    cfg.set_initial_max_stream_data_bidi_remote(64);
    let mut p = Pipe::with_config(&mut cfg).unwrap();
    p.handshake().unwrap();
    p.advance().unwrap();
    p.server.max_outstanding_sent_packets = NonZeroUsize::new(limit);

    check_ack_budget_boundary(&mut p, (limit - 1).max(1));
}

fn check_ack_budget_boundary(p: &mut Pipe, data_budget: usize) {
    // Flush each ACK before the application writes its response. Only the
    // last ACK needs a PING, even below recovery's usual 24-packet threshold.
    let mut buf = [0; 1200];
    let tracked = p.server.tracked_sent_packets();
    assert!(tracked < data_budget);
    for i in tracked + 1..=data_budget {
        assert_eq!(p.client.stream_send(0, b"a", i == data_budget), Ok(1));
        let (n, _) = p.client.send(&mut buf).unwrap();
        p.server_recv(&mut buf[..n]).unwrap();
        let (n, info) = p.server.send(&mut buf).unwrap();
        assert_eq!(info.to, Pipe::client_addr());
        assert_eq!(p.server.tracked_sent_packets(), i);
        let frames =
            test_utils::decode_pkt(&mut p.client, &mut buf[..n].to_vec())
                .unwrap();
        assert!(frames.iter().any(|f| matches!(f, Frame::ACK { .. })));
        assert_eq!(
            frames.iter().any(|f| matches!(f, Frame::Ping { .. })),
            i == data_budget
        );
        p.client_recv(&mut buf[..n]).unwrap();
    }
    assert_eq!(p.server.stream_send(0, b"response", true), Ok(8));
    p.advance().unwrap();
    assert_eq!(p.client.stream_recv(0, &mut buf), Ok((8, true)));
    assert_eq!(&buf[..8], b"response");
    assert!(p.server.local_error().is_none());
    assert!(p.client.local_error().is_none());
}

#[rstest]
fn sent_packet_budget_elicit_ack_reserves_ping_space(
    #[values(1, 8)] limit: usize,
) {
    let mut p = Pipe::new("cubic").unwrap();
    p.handshake().unwrap();
    p.advance().unwrap();
    let mut buf = [0; 1200];

    // Accumulate only ACKs before applying the limit, leaving one free slot.
    for _ in 1..limit {
        p.client.stream_send(0, b"a", false).unwrap();
        let (n, _) = p.client.send(&mut buf).unwrap();
        p.server_recv(&mut buf[..n]).unwrap();
        let (n, _) = p.server.send(&mut buf).unwrap();
        p.client_recv(&mut buf[..n]).unwrap();
    }
    p.server.max_outstanding_sent_packets = NonZeroUsize::new(limit);
    p.client.stream_send(0, b"b", true).unwrap();
    let (n, _) = p.client.send(&mut buf).unwrap();
    p.server_recv(&mut buf[..n]).unwrap();
    let recovery = &p.server.paths.get_active().unwrap().recovery;
    assert_eq!(recovery.bytes_in_flight(), 0);
    assert_eq!(recovery.loss_detection_timer(), None);
    assert_eq!(p.server.tracked_sent_packets(), limit - 1);

    // Send at the receive timestamp so the ACK delay has a known wire size.
    let epoch = packet::Epoch::Application;
    let space = &p.server.pkt_num_spaces[epoch];
    let now = space.largest_rx_pkt_time;
    let ack = Frame::ACK {
        ack_delay: 0,
        ranges: space.recv_pkt_need_ack.clone(),
        ecn_counts: None,
    };
    let largest = recovery.get_largest_acked_on_epoch(epoch).unwrap_or(0);
    let ack_only = 1 +
        p.server.destination_id().len() +
        packet::pkt_num_len(p.server.next_pkt_num, largest) +
        p.server.crypto_ctx[epoch].crypto_overhead().unwrap() +
        ack.wire_len();
    assert_eq!(
        send(&mut p.server, &mut buf[..ack_only], now, SendMode::Normal),
        Err(Error::Done)
    );
    assert_eq!(p.server.tracked_sent_packets(), limit - 1);
    assert!(p.server.local_error().is_none());

    let (n, _) = send(
        &mut p.server,
        &mut buf[..ack_only + 1],
        now,
        SendMode::Normal,
    )
    .unwrap();
    assert_eq!(n, ack_only + 1);
    let frames =
        test_utils::decode_pkt(&mut p.client, &mut buf[..n].to_vec()).unwrap();
    assert!(matches!(frames.as_slice(), [
        Frame::ACK { .. },
        Frame::Ping { .. }
    ]));
    p.client_recv(&mut buf[..n]).unwrap();
    p.advance().unwrap();
    assert_eq!(p.server.tracked_sent_packets(), 0);
    assert_eq!(p.server.stream_send(0, b"response", true), Ok(8));
    assert!(p.server.local_error().is_none());
}

#[test]
fn sent_packet_budget_ignores_failed_path_recovery_state() {
    let mut cfg = Pipe::default_config("cubic").unwrap();
    cfg.set_active_connection_id_limit(2);
    cfg.set_max_outstanding_sent_packets(NonZeroUsize::new(16));
    let mut p = pipe_with_exchanged_cids(&mut cfg, 16, 16, 1);
    let mut buf = [0; 1200];
    let client_addr_2 = "127.0.0.1:5678".parse().unwrap();
    p.client
        .probe_path(client_addr_2, Pipe::server_addr())
        .unwrap();
    let (n, info) = p.client.send(&mut buf).unwrap();
    assert_eq!(info.from, client_addr_2);
    p.server
        .recv(&mut buf[..n], RecvInfo {
            from: info.from,
            to: info.to,
        })
        .unwrap();

    // Drop every server probe on the second path and expire its timer.
    let mut now = Instant::now();
    for _ in 0..MAX_PROBING_TIMEOUTS {
        let (_, info) = p
            .server
            .send_on_path_with_meta_at(
                &mut buf,
                None,
                None,
                now,
                SendMode::Normal,
                |_, _| {},
            )
            .unwrap();
        assert_eq!(info.to, client_addr_2);
        let path = p.server.paths.get(1).unwrap();
        now = path.recovery.loss_detection_timer().unwrap();
        p.server.on_timeout_at(now);
    }
    let failed = p.server.paths.get(1).unwrap();
    assert_eq!(failed.stats().validation_state, path::PathState::Failed);
    assert!(!failed.active());
    assert!(failed.recovery.bytes_in_flight() > 0);
    assert!(failed.recovery.loss_detection_timer().is_some());
    let active = p.server.paths.get_active().unwrap();
    assert_eq!(active.peer_addr(), Pipe::client_addr());
    assert_eq!(active.recovery.bytes_in_flight(), 0);
    assert_eq!(active.recovery.loss_detection_timer(), None);

    // Failed probes still count toward the connection-wide budget, but
    // can't elicit an ACK for the active path.
    check_ack_budget_boundary(&mut p, 15);
}

#[test]
fn sent_packet_budget_resumes_when_only_acks_remain() {
    let mut p = Pipe::new("cubic").unwrap();
    p.handshake().unwrap();
    p.advance().unwrap();
    p.server.max_outstanding_sent_packets = NonZeroUsize::new(8);
    let mut buf = [0; 1200];

    // Hold back the ACK for the only in-flight packet until seven ACK-only
    // packets have filled the rest of the table.
    p.server.stream_send(1, b"a", true).unwrap();
    let (n, _) = p.server.send(&mut buf).unwrap();
    p.client_recv(&mut buf[..n]).unwrap();
    let mut ack = [0; 1200];
    let (ack_len, _) = p.client.send(&mut ack).unwrap();

    // Send all stream packets before processing any server ACKs. Otherwise
    // packet-threshold loss detection can put the held ACK on a later packet.
    let mut stream_packets = Vec::new();
    for i in 1..=7 {
        p.client.stream_send(0, b"a", i == 7).unwrap();
        let (n, _) = p.client.send(&mut buf).unwrap();
        stream_packets.push(buf[..n].to_vec());
    }

    let mut server_acks = Vec::new();
    for mut pkt in stream_packets {
        p.server_recv(&mut pkt).unwrap();
        let (n, _) = p.server.send(&mut buf).unwrap();
        server_acks.push(buf[..n].to_vec());
        let frames =
            test_utils::decode_pkt(&mut p.client, &mut buf[..n]).unwrap();
        assert!(!frames.is_empty());
        assert!(frames.iter().all(|f| matches!(f, Frame::ACK { .. })));
    }

    for mut pkt in server_acks {
        p.client_recv(&mut pkt).unwrap();
    }
    assert_eq!(p.server.tracked_sent_packets(), 8);
    p.server_recv(&mut ack[..ack_len]).unwrap();
    let recovery = &p.server.paths.get_active().unwrap().recovery;
    assert_eq!(recovery.bytes_in_flight(), 0);
    assert_eq!(recovery.loss_detection_timer(), None);
    assert_eq!(p.server.tracked_sent_packets(), 7);

    assert_eq!(p.server.stream_send(0, b"response", true), Ok(8));
    let (n, _) = p.server.send(&mut buf).unwrap();
    assert_eq!(p.server.tracked_sent_packets(), 8);
    p.client_recv(&mut buf[..n]).unwrap();
    p.advance().unwrap();
    assert_eq!(p.server.tracked_sent_packets(), 0);
    assert_eq!(p.client.stream_recv(0, &mut buf), Ok((8, true)));
    assert_eq!(&buf[..8], b"response");
    assert!(p.server.local_error().is_none());
    assert!(p.client.local_error().is_none());
}

#[test]
fn stream_metadata_matches_wire() {
    let mut cfg = Pipe::default_config("cubic").unwrap();
    cfg.set_initial_max_data(8192);
    cfg.set_initial_max_stream_data_bidi_remote(8192);
    let mut p = Pipe::with_config(&mut cfg).unwrap();
    p.handshake().unwrap();
    p.advance().unwrap();
    let now = Instant::now();
    let mut buf = [0; 250];
    assert_eq!(
        p.client.stream_send_offset(0),
        Err(Error::InvalidStreamState(0))
    );
    assert!(p.client.streams.get(0).is_none());
    let data = [0x12; 900];
    assert_eq!(p.client.stream_send(0, &data, false), Ok(data.len()));
    assert_eq!(p.client.stream_send_offset(0), Ok(900));
    assert_eq!(
        p.client.send_on_path_with_meta_at(
            &mut [],
            None,
            None,
            now,
            SendMode::Normal,
            |_, _| panic!("failed datagram")
        ),
        Err(Error::BufferTooShort)
    );
    let bad = "127.0.0.1:9".parse().unwrap();
    assert_eq!(
        p.client.send_on_path_with_meta_at(
            &mut buf,
            Some(bad),
            Some(bad),
            now,
            SendMode::Normal,
            |_, _| panic!("failed path")
        ),
        Err(Error::InvalidState)
    );
    let mut end = 0;
    while end < 900 {
        let (n, ranges) =
            send(&mut p.client, &mut buf, now, SendMode::Normal).unwrap();
        let frames =
            test_utils::decode_pkt(&mut p.server, &mut buf[..n]).unwrap();
        assert_eq!(ranges, wire_ranges(&frames));
        assert_eq!(ranges.len(), 1);
        assert_eq!(ranges[0].1.start, end);
        end = ranges[0].1.end;
        assert!(end <= 900);
    }
    p.client.stream_send(0, b"", true).unwrap();
    let (n, ranges) =
        send(&mut p.client, &mut buf, now, SendMode::Normal).unwrap();
    let frames = test_utils::decode_pkt(&mut p.server, &mut buf[..n]).unwrap();
    assert!(frames.iter().any(|f| matches!(f,Frame::Stream {data,..} if data.is_empty() && data.fin() && data.off()==900)));
    assert!(ranges.is_empty());
}

#[cfg(feature = "fuzzing")]
#[test]
fn fuzzing_multistream_metadata() {
    let mut p = Pipe::new("cubic").unwrap();
    p.handshake().unwrap();
    p.advance().unwrap();
    for id in [0, 4, 8] {
        p.client.stream_send(id, b"abc", true).unwrap();
    }
    let mut buf = [0; 1200];
    let (n, ranges) =
        send(&mut p.client, &mut buf, Instant::now(), SendMode::Normal).unwrap();
    let frames = test_utils::decode_pkt(&mut p.server, &mut buf[..n]).unwrap();
    assert_eq!(ranges, wire_ranges(&frames));
    assert_eq!(ranges.as_slice(), &[(0, 0..3), (4, 0..3), (8, 0..3)]);
}

#[cfg(not(feature = "fuzzing"))]
#[test]
fn injected_ack_delay() {
    let mut cfg = Pipe::default_config("cubic").unwrap();
    cfg.set_ack_delay_exponent(3);
    let mut p = Pipe::with_config(&mut cfg).unwrap();
    p.handshake().unwrap();
    p.advance().unwrap();
    let now = Instant::now() + Duration::from_secs(4);
    let mut buf = [0; 1200];
    p.server.send_ack_eliciting().unwrap();
    let (n, si) = p
        .server
        .send_on_path_with_meta_at(
            &mut buf,
            None,
            None,
            now,
            SendMode::Normal,
            |_, _| {},
        )
        .unwrap();
    p.client
        .recv_at(
            &mut buf[..n],
            RecvInfo {
                from: si.from,
                to: si.to,
            },
            now,
        )
        .unwrap();
    let (n, _) = send(
        &mut p.client,
        &mut buf,
        now + Duration::from_millis(16),
        SendMode::ControlOnly,
    )
    .unwrap();
    let frames = test_utils::decode_pkt(&mut p.server, &mut buf[..n]).unwrap();
    assert!(
        frames.iter().any(|f| matches!(f, Frame::ACK {
            ack_delay: 2000,
            ..
        })),
        "{frames:?}"
    );
}

#[test]
fn urgent_keyed_pto_and_idle() {
    let mut p = Pipe::new("cubic").unwrap();
    assert!(p.client.has_urgent_send());
    p.handshake().unwrap();
    p.advance().unwrap();
    let now = Instant::now() + Duration::from_secs(1);
    let mut buf = [0; 1200];
    p.client.stream_send(0, b"lost", true).unwrap();
    assert!(!p.client.has_urgent_send());
    let epoch = packet::Epoch::Initial;
    p.client
        .paths
        .get_active_mut()
        .unwrap()
        .recovery
        .inc_loss_probes(epoch);
    assert!(!p.client.has_urgent_send());
    send(&mut p.client, &mut buf, now, SendMode::Normal).unwrap();
    let deadline = p.client.timeout_instant().unwrap();
    p.client.on_timeout_at(deadline - Duration::from_nanos(1));
    assert!(!p.client.has_urgent_send());
    p.client.on_timeout_at(deadline);
    assert!(p.client.has_urgent_send());
    let (n, _) =
        send(&mut p.client, &mut buf, deadline, SendMode::ControlOnly).unwrap();
    let frames = test_utils::decode_pkt(&mut p.server, &mut buf[..n]).unwrap();
    assert!(frames.iter().any(|f| matches!(f, Frame::Ping { .. })));
    assert!(wire_ranges(&frames).is_empty());
    let (n, ranges) =
        send(&mut p.client, &mut buf, deadline, SendMode::Normal).unwrap();
    assert_eq!(ranges.as_slice(), &[(0, 0..4)]);
    assert!(test_utils::decode_pkt(&mut p.server,&mut buf[..n]).unwrap().iter().any(|f| matches!(f,Frame::Stream{data,..} if data.fin() && &data[..]==b"lost")));
    p.client.close(false, 0, b"done").unwrap();
    assert!(p.client.has_urgent_send());
    let idle = p.server.idle_timer.unwrap();
    p.server.on_timeout_at(idle);
    assert!(p.server.is_timed_out());
}

#[test]
fn zerortt_committed_prefix() {
    let mut cfg = Pipe::default_config_no_pq("cubic").unwrap();
    cfg.enable_early_data();
    let mut first = Pipe::with_config(&mut cfg).unwrap();
    first.handshake().unwrap();
    let mut p = Pipe::with_config(&mut cfg).unwrap();
    p.client
        .set_session(first.client.session().unwrap())
        .unwrap();
    let initial = test_utils::emit_flight(&mut p.client).unwrap();
    test_utils::process_flight(&mut p.server, initial).unwrap();
    p.client.stream_send(0, b"prefix", true).unwrap();
    let mut buf = [0; 1200];
    let (n, ranges) =
        send(&mut p.client, &mut buf, Instant::now(), SendMode::Normal).unwrap();
    // A 0-RTT packet does not terminate coalescing: the next inner send is
    // Done.
    assert_eq!(
        Header::from_slice(&mut buf[..n], 0).unwrap().ty,
        Type::ZeroRTT
    );
    p.server_recv(&mut buf[..n]).unwrap();
    assert_eq!(ranges.as_slice(), &[(0, 0..6)]);
    assert_eq!(p.server.stream_recv(0, &mut buf), Ok((6, true)));
    assert_eq!(&buf[..6], b"prefix");
}

#[test]
fn connection_enable_brutal_switches_from_bbr_and_rejects_invalid_states() {
    let mut cfg = Pipe::default_config("bbr2").unwrap();
    cfg.set_active_connection_id_limit(2);
    cfg.set_initial_rtt(Duration::from_millis(50));
    cfg.set_initial_max_data(10_000_000);
    cfg.set_initial_max_stream_data_bidi_local(10_000_000);
    cfg.set_initial_max_stream_data_bidi_remote(10_000_000);
    let mut bbr = pipe_with_exchanged_cids(&mut cfg, 16, 16, 1);

    let in_flight =
        |c: &Connection| c.paths.get_active().unwrap().recovery.bytes_in_flight();
    let active_stats =
        |c: &Connection| c.path_stats().find(|p| p.active).unwrap();
    let deliver_at = |dst: &mut Connection, pkt: &mut [u8], from, to, at| {
        dst.recv_at(pkt, RecvInfo { from, to }, at).unwrap();
    };

    assert_eq!(bbr.client.brutal_rate_bytes_per_sec(), None);
    assert_eq!(bbr.client.enable_brutal(0), Err(Error::InvalidState));
    assert_eq!(
        bbr.client.enable_brutal(u64::MAX / 8 + 1),
        Err(Error::InvalidState)
    );
    assert_eq!(bbr.client.brutal_rate_bytes_per_sec(), None);

    // Switch to Brutal while a BBR2 data packet is genuinely in flight.
    let now = Instant::now();
    let mut buf = [0; 1500];
    bbr.client.stream_send(0, b"in-flight-bbr", false).unwrap();
    let (inflight_len, _) =
        send(&mut bbr.client, &mut buf, now, SendMode::Normal).unwrap();
    assert!(in_flight(&bbr.client) > 0);

    bbr.client.enable_brutal(1_250_000).unwrap();
    assert_eq!(bbr.client.brutal_rate_bytes_per_sec(), Some(1_250_000));
    assert_eq!(active_stats(&bbr.client).delivery_rate, 1_250_000);
    assert!(in_flight(&bbr.client) > 0);

    bbr.server_recv(&mut buf[..inflight_len]).unwrap();
    let mut rx = [0; 64];
    assert_eq!(bbr.server.stream_recv(0, &mut rx), Ok((13, false)));
    assert_eq!(&rx[..13], b"in-flight-bbr");

    bbr.client.stream_send(0, b"after-brutal", true).unwrap();
    bbr.advance().unwrap();
    assert_eq!(bbr.server.stream_recv(0, &mut rx), Ok((12, true)));
    assert_eq!(&rx[..12], b"after-brutal");

    // Drive post-switch 20% packet loss over the wire to trigger +25% Brutal
    // loss compensation and 2*BDP cwnd growth, then decay after 5 seconds.
    let mut now = Instant::now() + Duration::from_secs(1);
    let rtt = Duration::from_millis(50);
    let payload = [b'x'; 1000];
    for i in 0..65usize {
        bbr.client.stream_send(4, &payload, false).unwrap();
        let (n, _) =
            send(&mut bbr.client, &mut buf, now, SendMode::Normal).unwrap();
        // Drop 20% of the first 60 packets, then deliver 5 trailing packets so
        // packet-threshold ACK loss declares every dropped packet lost.
        if !(i < 60 && i % 5 == 0) {
            deliver_at(
                &mut bbr.server,
                &mut buf[..n],
                Pipe::client_addr(),
                Pipe::server_addr(),
                now + rtt / 2,
            );
        }
        if i % 4 == 3 || i == 64 {
            while let Ok((ack_len, _)) =
                send(&mut bbr.server, &mut buf, now + rtt / 2, SendMode::Normal)
            {
                deliver_at(
                    &mut bbr.client,
                    &mut buf[..ack_len],
                    Pipe::server_addr(),
                    Pipe::client_addr(),
                    now + rtt,
                );
            }
        }
        now += Duration::from_millis(2);
    }

    let boosted = bbr.client.brutal_rate_bytes_per_sec().unwrap();
    assert!(
        boosted > 1_250_000 && boosted <= 1_562_500,
        "expected Brutal loss compensation in (1_250_000, 1_562_500], got {boosted}"
    );
    let boosted_stats = active_stats(&bbr.client);
    assert_eq!(boosted_stats.delivery_rate, boosted);
    assert_eq!(boosted_stats.max_bandwidth, Some(boosted));
    let expected_boosted_cwnd =
        (u128::from(boosted) * boosted_stats.rtt.as_nanos() * 2 / 1_000_000_000)
            as usize;
    assert_eq!(boosted_stats.cwnd, expected_boosted_cwnd);

    // After 5 seconds without fresh losses, sending decays back to base rate.
    let after_window = now + Duration::from_secs(6);
    bbr.client.stream_send(4, b"decay", true).unwrap();
    send(&mut bbr.client, &mut buf, after_window, SendMode::Normal).unwrap();
    assert_eq!(bbr.client.brutal_rate_bytes_per_sec(), Some(1_250_000));
    let decayed_stats = active_stats(&bbr.client);
    assert_eq!(decayed_stats.delivery_rate, 1_250_000);
    assert!(decayed_stats.cwnd < boosted_stats.cwnd);

    // A migrated path created after enable_brutal inherits recovery_config.
    let alternate: SocketAddr = "127.0.0.1:5678".parse().unwrap();
    bbr.client.migrate_source(alternate).unwrap();
    assert_eq!(bbr.client.brutal_rate_bytes_per_sec(), Some(1_250_000));
    let migrated_stats = active_stats(&bbr.client);
    assert_eq!(migrated_stats.local_addr, alternate);
    assert_eq!(migrated_stats.delivery_rate, 1_250_000);

    let assert_rejects = |conn: &mut Connection| {
        assert_eq!(conn.enable_brutal(1_250_000), Err(Error::InvalidState));
        assert_eq!(conn.brutal_rate_bytes_per_sec(), None);
    };

    let mut no_pacing_cfg = Pipe::default_config("bbr2").unwrap();
    no_pacing_cfg.enable_pacing(false);
    let mut no_pacing = Pipe::with_config(&mut no_pacing_cfg).unwrap();
    no_pacing.handshake().unwrap();
    assert_rejects(&mut no_pacing.client);

    let mut cubic = Pipe::new("cubic").unwrap();
    cubic.handshake().unwrap();
    assert_rejects(&mut cubic.client);
}
