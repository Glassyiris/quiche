use crate::packet;
use crate::recovery::OnLossDetectionTimeoutOutcome;
use crate::recovery::INITIAL_TIME_THRESHOLD_OVERHEAD;
use crate::recovery::TIME_THRESHOLD_OVERHEAD_MULTIPLIER;
use crate::Error;
use crate::Result;

use std::collections::VecDeque;
use std::time::Duration;
use std::time::Instant;

use smallvec::SmallVec;

#[cfg(feature = "qlog")]
use qlog::events::EventData;

#[cfg(feature = "qlog")]
use crate::recovery::QlogMetrics;

use crate::frame;

use crate::recovery::bytes_in_flight::BytesInFlight;
use crate::recovery::gcongestion::Bandwidth;
use crate::recovery::rtt::RttStats;
use crate::recovery::CongestionControlAlgorithm;
use crate::recovery::HandshakeStatus;
use crate::recovery::LossDetectionTimer;
use crate::recovery::OnAckReceivedOutcome;
use crate::recovery::RangeSet;
use crate::recovery::RecoveryConfig;
use crate::recovery::RecoveryOps;
use crate::recovery::RecoveryStats;
use crate::recovery::ReleaseDecision;
use crate::recovery::Sent;
use crate::recovery::StartupExit;
use crate::recovery::GRANULARITY;
use crate::recovery::INITIAL_PACKET_THRESHOLD;
use crate::recovery::INITIAL_TIME_THRESHOLD;
use crate::recovery::MAX_OUTSTANDING_NON_ACK_ELICITING;
use crate::recovery::MAX_PACKET_THRESHOLD;
use crate::recovery::MAX_PTO_PROBES_COUNT;
use crate::recovery::MINIMUM_WINDOW_PACKETS;
use crate::recovery::PACKET_REORDER_TIME_THRESHOLD;

use super::bbr2::BBRv2;
use super::brutal::Brutal;
use super::pacer::Pacer;
use super::Acked;
use super::CongestionControl;
use super::GccSender;
use super::Lost;

// Congestion Control
const MAX_WINDOW_PACKETS: usize = 20_000;

#[derive(Debug)]
struct SentPacket {
    pkt_num: u64,
    status: SentStatus,
}

#[derive(Debug)]
enum SentStatus {
    Sent {
        time_sent: Instant,
        ack_eliciting: bool,
        in_flight: bool,
        has_data: bool,
        is_pmtud_probe: bool,
        sent_bytes: usize,
        frames: SmallVec<[frame::Frame; 1]>,
    },
    Acked,
    Lost,
}

impl SentStatus {
    fn ack(&mut self) -> Self {
        std::mem::replace(self, SentStatus::Acked)
    }

    fn lose(&mut self) -> Self {
        if !matches!(self, SentStatus::Acked) {
            std::mem::replace(self, SentStatus::Lost)
        } else {
            SentStatus::Acked
        }
    }
}

#[derive(Default)]
struct RecoveryEpoch {
    /// The time the most recent ack-eliciting packet was sent.
    time_of_last_ack_eliciting_packet: Option<Instant>,

    /// The largest packet number acknowledged in the packet number space so
    /// far.
    largest_acked_packet: Option<u64>,

    /// The time at which the next packet in that packet number space can be
    /// considered lost based on exceeding the reordering window in time.
    loss_time: Option<Instant>,

    /// An association of packet numbers in a packet number space to information
    /// about them.
    sent_packets: VecDeque<SentPacket>,

    loss_probes: usize,
    pkts_in_flight: usize,

    acked_frames: VecDeque<frame::Frame>,

    // Frames scheduled for retransmission due to PTO are tracked
    // separately so we can check that frames were drained before
    // generating more PTO probes.
    lost_frames_ack: VecDeque<frame::Frame>,
    lost_frames_pto: VecDeque<frame::Frame>,

    /// The largest packet number sent in the packet number space so far.
    #[allow(dead_code)]
    test_largest_sent_pkt_num_on_path: Option<u64>,
}

struct AckedDetectionResult {
    acked_bytes: usize,
    spurious_losses: usize,
    spurious_pkt_thresh: Option<u64>,
    acked_ack_eliciting: usize,
}

struct LossDetectionResult {
    lost_bytes: usize,
    lost_packets: usize,

    pmtud_lost_bytes: usize,
    pmtud_lost_packets: SmallVec<[u64; 1]>,
}

impl RecoveryEpoch {
    /// Stops tracking sent packets, schedules the frames of unacknowledged
    /// ones for retransmission and returns the number of bytes they had in
    /// flight.
    fn abandon(&mut self, cc: &mut Pacer) -> usize {
        let unacked_bytes = self
            .sent_packets
            .drain(..)
            .map(|p| {
                if let SentPacket {
                    status:
                        SentStatus::Sent {
                            in_flight,
                            sent_bytes,
                            frames,
                            ..
                        },
                    pkt_num,
                } = p
                {
                    cc.on_packet_neutered(pkt_num);

                    // Datagrams are never retransmitted, so requeueing them
                    // would only count them as lost. MTU probes are still
                    // requeued, as PMTUD does not probe again until the
                    // previous probe is acked or lost.
                    self.lost_frames_ack.extend(frames.into_iter().filter(|f| {
                        !matches!(f, frame::Frame::DatagramHeader { .. })
                    }));

                    if in_flight {
                        return sent_bytes;
                    }
                }
                0
            })
            .sum();

        self.time_of_last_ack_eliciting_packet = None;
        self.loss_time = None;
        self.loss_probes = 0;
        self.pkts_in_flight = 0;

        unacked_bytes
    }

    /// Discard the Epoch state and return the total size of unacked packets
    /// that were discarded
    fn discard(&mut self, cc: &mut Pacer) -> usize {
        let unacked_bytes = self.abandon(cc);

        std::mem::take(&mut self.sent_packets);
        self.clear_lost_frames();
        std::mem::take(&mut self.acked_frames);

        unacked_bytes
    }

    // `peer_sent_ack_ranges` should not be used without validation.
    fn detect_and_remove_acked_packets(
        &mut self, peer_sent_ack_ranges: &RangeSet, newly_acked: &mut Vec<Acked>,
        skip_pn: Option<u64>, trace_id: &str,
    ) -> Result<AckedDetectionResult> {
        newly_acked.clear();

        let mut acked_bytes = 0;
        let mut spurious_losses = 0;
        let mut spurious_pkt_thresh = None;
        let mut acked_ack_eliciting = 0;

        let largest_ack_received = peer_sent_ack_ranges.last().unwrap();
        let largest_acked = self
            .largest_acked_packet
            .unwrap_or(0)
            .max(largest_ack_received);

        for peer_sent_range in peer_sent_ack_ranges.iter() {
            if skip_pn.is_some_and(|skip_pn| peer_sent_range.contains(&skip_pn)) {
                // https://www.rfc-editor.org/rfc/rfc9000#section-13.1
                // An endpoint SHOULD treat receipt of an acknowledgment
                // for a packet it did not send as
                // a connection error of type PROTOCOL_VIOLATION
                return Err(Error::OptimisticAckDetected);
            }

            // Because packets always have incrementing numbers, they are always
            // in sorted order.
            let start = if self
                .sent_packets
                .front()
                .filter(|e| e.pkt_num >= peer_sent_range.start)
                .is_some()
            {
                // Usually it will be the first packet.
                0
            } else {
                self.sent_packets
                    .binary_search_by_key(&peer_sent_range.start, |p| p.pkt_num)
                    .unwrap_or_else(|e| e)
            };

            for SentPacket { pkt_num, status } in
                self.sent_packets.range_mut(start..)
            {
                if *pkt_num < peer_sent_range.end {
                    match status.ack() {
                        SentStatus::Sent {
                            time_sent,
                            in_flight,
                            has_data,
                            is_pmtud_probe,
                            sent_bytes,
                            frames,
                            ack_eliciting,
                        } => {
                            if in_flight {
                                self.pkts_in_flight -= 1;
                                acked_bytes += sent_bytes;
                            }
                            newly_acked.push(Acked {
                                pkt_num: *pkt_num,
                                time_sent,
                                is_retransmissible: in_flight &&
                                    has_data &&
                                    !is_pmtud_probe,
                            });

                            self.acked_frames.extend(frames);

                            acked_ack_eliciting += usize::from(ack_eliciting);

                            trace!("{trace_id} packet newly acked {pkt_num}");
                        },

                        SentStatus::Acked => {},
                        SentStatus::Lost => {
                            // An acked packet was already declared lost
                            spurious_losses += 1;
                            spurious_pkt_thresh
                                .get_or_insert(largest_acked - *pkt_num + 1);
                        },
                    }
                } else {
                    break;
                }
            }
        }

        self.drain_acked_and_lost_packets();

        Ok(AckedDetectionResult {
            acked_bytes,
            spurious_losses,
            spurious_pkt_thresh,
            acked_ack_eliciting,
        })
    }

    fn detect_and_remove_lost_packets(
        &mut self, loss_delay: Duration, pkt_thresh: Option<u64>, now: Instant,
        newly_lost: &mut Vec<Lost>,
    ) -> LossDetectionResult {
        newly_lost.clear();
        let mut lost_bytes = 0;
        self.loss_time = None;

        let lost_send_time = now.checked_sub(loss_delay).unwrap();
        let largest_acked = self.largest_acked_packet.unwrap_or(0);
        let mut pmtud_lost_bytes = 0;
        let mut pmtud_lost_packets = SmallVec::new();

        for SentPacket { pkt_num, status } in &mut self.sent_packets {
            if *pkt_num > largest_acked {
                break;
            }

            if let SentStatus::Sent { time_sent, .. } = status {
                let loss_by_time = *time_sent <= lost_send_time;
                let loss_by_pkt = match pkt_thresh {
                    Some(pkt_thresh) => largest_acked >= *pkt_num + pkt_thresh,
                    None => false,
                };

                if loss_by_time || loss_by_pkt {
                    if let SentStatus::Sent {
                        in_flight,
                        has_data,
                        sent_bytes,
                        frames,
                        is_pmtud_probe,
                        ..
                    } = status.lose()
                    {
                        self.lost_frames_ack.extend(frames);

                        if in_flight {
                            self.pkts_in_flight -= 1;

                            if is_pmtud_probe {
                                pmtud_lost_bytes += sent_bytes;
                                pmtud_lost_packets.push(*pkt_num);
                                // Do not track PMTUD probes losses
                                continue;
                            }

                            lost_bytes += sent_bytes;
                        }

                        newly_lost.push(Lost {
                            packet_number: *pkt_num,
                            bytes_lost: sent_bytes,
                            is_retransmissible: in_flight && has_data,
                        });
                    }
                } else {
                    self.loss_time = Some(*time_sent + loss_delay);
                    break;
                }
            }
        }

        LossDetectionResult {
            lost_bytes,
            lost_packets: newly_lost.len(),

            pmtud_lost_bytes,
            pmtud_lost_packets,
        }
    }

    /// Remove packets that were already handled from the front of the queue,
    /// but avoid removing packets from the middle of the queue to avoid
    /// compaction
    fn drain_acked_and_lost_packets(&mut self) {
        while let Some(SentPacket {
            status: SentStatus::Acked | SentStatus::Lost,
            ..
        }) = self.sent_packets.front()
        {
            self.sent_packets.pop_front();
        }
    }

    fn least_unacked(&self) -> u64 {
        for pkt in self.sent_packets.iter() {
            if let SentPacket {
                pkt_num,
                status: SentStatus::Sent { .. },
            } = pkt
            {
                return *pkt_num;
            }
        }

        self.largest_acked_packet.unwrap_or(0) + 1
    }

    /// Returns the next lost frame, trying ACK-based lost frames first,
    /// then PTO-based lost frames.
    fn next_lost_frame(&mut self) -> Option<frame::Frame> {
        self.lost_frames_ack
            .pop_front()
            .or_else(|| self.lost_frames_pto.pop_front())
    }

    /// Returns true if there are any lost frames (ACK or PTO).
    fn has_lost_frames(&self) -> bool {
        !self.lost_frames_ack.is_empty() || !self.lost_frames_pto.is_empty()
    }

    /// Returns the total count of lost frames (ACK + PTO).
    #[cfg(test)]
    fn lost_frames_count(&self) -> usize {
        self.lost_frames_ack.len() + self.lost_frames_pto.len()
    }

    /// Clears all lost frames (both ACK and PTO).
    fn clear_lost_frames(&mut self) {
        self.lost_frames_ack.clear();
        self.lost_frames_pto.clear();
    }
}

struct LossThreshold {
    pkt_thresh: Option<u64>,
    time_thresh: f64,

    // # Experiment: enable_relaxed_loss_threshold
    //
    // If `Some` this will disable pkt_thresh on the first loss and then double
    // time_thresh on subsequent loss.
    //
    // The actual threshold is calcualted as `1.0 +
    // INITIAL_TIME_THRESHOLD_OVERHEAD` and equivalent to the initial value
    // of INITIAL_TIME_THRESHOLD.
    time_thresh_overhead: Option<f64>,
}

impl LossThreshold {
    fn new(recovery_config: &RecoveryConfig) -> Self {
        let time_thresh_overhead =
            if recovery_config.enable_relaxed_loss_threshold {
                Some(INITIAL_TIME_THRESHOLD_OVERHEAD)
            } else {
                None
            };
        LossThreshold {
            pkt_thresh: Some(INITIAL_PACKET_THRESHOLD),
            time_thresh: INITIAL_TIME_THRESHOLD,
            time_thresh_overhead,
        }
    }

    fn pkt_thresh(&self) -> Option<u64> {
        self.pkt_thresh
    }

    fn time_thresh(&self) -> f64 {
        self.time_thresh
    }

    fn on_spurious_loss(&mut self, new_pkt_thresh: u64) {
        match &mut self.time_thresh_overhead {
            Some(time_thresh_overhead) => {
                if self.pkt_thresh.is_some() {
                    // Disable packet threshold on first spurious loss.
                    self.pkt_thresh = None;
                } else {
                    // Double time threshold but cap it at `1.0`, which ends up
                    // being 2x the RTT.
                    *time_thresh_overhead *= TIME_THRESHOLD_OVERHEAD_MULTIPLIER;
                    *time_thresh_overhead = time_thresh_overhead.min(1.0);

                    self.time_thresh = 1.0 + *time_thresh_overhead;
                }
            },
            None => {
                let new_packet_threshold = self
                    .pkt_thresh
                    .expect("packet threshold should always be Some when `enable_relaxed_loss_threshold` is false")
                    .max(new_pkt_thresh.min(MAX_PACKET_THRESHOLD));
                self.pkt_thresh = Some(new_packet_threshold);

                self.time_thresh = PACKET_REORDER_TIME_THRESHOLD;
            },
        }
    }
}

pub struct GRecovery {
    epochs: [RecoveryEpoch; packet::Epoch::count()],

    loss_timer: LossDetectionTimer,

    pto_count: u32,

    rtt_stats: RttStats,

    recovery_stats: RecoveryStats,

    pub lost_count: usize,

    pub lost_spurious_count: usize,

    loss_thresh: LossThreshold,

    bytes_in_flight: BytesInFlight,

    pub bytes_lost: u64,

    time_sent_set_to_now: bool,

    #[cfg(feature = "qlog")]
    qlog_metrics: QlogMetrics,

    #[cfg(feature = "qlog")]
    qlog_prev_cc_state: &'static str,

    /// How many non-ack-eliciting packets have been sent.
    outstanding_non_ack_eliciting: usize,

    /// A resusable list of acks.
    newly_acked: Vec<Acked>,

    /// A [`Vec`] that can be reused for calls of
    /// [`Self::detect_and_remove_lost_packets`] to avoid allocations
    lost_reuse: Vec<Lost>,

    pacer: Pacer,
}

impl GRecovery {
    pub fn new(recovery_config: &RecoveryConfig) -> Option<Self> {
        let cc = match recovery_config.cc_algorithm {
            CongestionControlAlgorithm::Bbr2Gcongestion => {
                let params = recovery_config.custom_bbr_params.as_ref();
                let max_window = params
                    .and_then(|p| p.max_window_packets)
                    .unwrap_or(MAX_WINDOW_PACKETS)
                    .max(recovery_config.initial_congestion_window_packets)
                    .max(MINIMUM_WINDOW_PACKETS);
                GccSender::Bbr2(BBRv2::new(
                    recovery_config.initial_congestion_window_packets,
                    max_window,
                    recovery_config.max_send_udp_payload_size,
                    recovery_config.initial_rtt,
                    params,
                ))
            },
            CongestionControlAlgorithm::Brutal =>
                GccSender::Brutal(Brutal::from_bytes_per_sec(
                    recovery_config.brutal_rate_bps / 8,
                    recovery_config.initial_rtt,
                    recovery_config.max_send_udp_payload_size,
                )),
            _ => return None,
        };

        Some(Self {
            epochs: Default::default(),
            rtt_stats: RttStats::new(
                recovery_config.initial_rtt,
                recovery_config.max_ack_delay,
            ),
            recovery_stats: RecoveryStats::default(),
            loss_timer: Default::default(),
            pto_count: 0,

            lost_count: 0,
            lost_spurious_count: 0,

            loss_thresh: LossThreshold::new(recovery_config),
            bytes_in_flight: Default::default(),
            bytes_lost: 0,

            time_sent_set_to_now: cc.time_sent_set_to_now(),

            #[cfg(feature = "qlog")]
            qlog_metrics: QlogMetrics::default(),

            #[cfg(feature = "qlog")]
            qlog_prev_cc_state: "",

            outstanding_non_ack_eliciting: 0,

            pacer: Pacer::new(recovery_config, cc),

            newly_acked: Vec::new(),
            lost_reuse: Vec::new(),
        })
    }

    pub(crate) fn enable_brutal(&mut self, bytes_per_sec: u64) {
        let sender = GccSender::Brutal(Brutal::from_bytes_per_sec(
            bytes_per_sec,
            self.rtt_stats.rtt(),
            self.pacer.mss,
        ));
        self.time_sent_set_to_now = sender.time_sent_set_to_now();
        self.pacer.replace_sender(sender);
    }

    pub(crate) fn brutal_rate_bytes_per_sec(&self) -> Option<u64> {
        self.pacer.is_brutal().then(|| {
            self.pacer
                .pacing_rate(self.bytes_in_flight.get(), &self.rtt_stats)
                .to_bytes_per_second()
        })
    }

    fn detect_and_remove_lost_packets(
        &mut self, epoch: packet::Epoch, now: Instant,
    ) -> OnLossDetectionTimeoutOutcome {
        let loss_delay =
            self.rtt_stats.loss_delay(self.loss_thresh.time_thresh());
        let lost = &mut self.lost_reuse;

        let LossDetectionResult {
            lost_bytes,
            lost_packets,
            pmtud_lost_bytes,
            pmtud_lost_packets,
        } = self.epochs[epoch].detect_and_remove_lost_packets(
            loss_delay,
            self.loss_thresh.pkt_thresh(),
            now,
            lost,
        );

        self.bytes_in_flight
            .saturating_subtract(lost_bytes + pmtud_lost_bytes, now);

        let lost_pmtud_probes = pmtud_lost_packets.len();
        for pkt in pmtud_lost_packets {
            self.pacer.on_packet_neutered(pkt);
        }

        OnLossDetectionTimeoutOutcome {
            lost_bytes,
            lost_packets,
            lost_pmtud_probes,
        }
    }

    fn loss_time_and_space(&self) -> (Option<Instant>, packet::Epoch) {
        let mut epoch = packet::Epoch::Initial;
        let mut time = self.epochs[epoch].loss_time;

        // Iterate over all packet number spaces starting from Handshake.
        for e in [packet::Epoch::Handshake, packet::Epoch::Application] {
            let new_time = self.epochs[e].loss_time;
            if time.is_none() || new_time < time {
                time = new_time;
                epoch = e;
            }
        }

        (time, epoch)
    }

    fn pto_time_and_space(
        &self, handshake_status: HandshakeStatus, now: Instant,
    ) -> (Option<Instant>, packet::Epoch) {
        let mut duration = self.pto() * 2_u32.saturating_pow(self.pto_count);

        // Arm PTO from now when there are no inflight packets.
        if self.bytes_in_flight.is_zero() {
            if handshake_status.has_handshake_keys {
                return (Some(now + duration), packet::Epoch::Handshake);
            } else {
                return (Some(now + duration), packet::Epoch::Initial);
            }
        }

        let mut pto_timeout = None;
        let mut pto_space = packet::Epoch::Initial;

        // Iterate over all packet number spaces.
        for &e in packet::Epoch::epochs(
            packet::Epoch::Initial..=packet::Epoch::Application,
        ) {
            if self.epochs[e].pkts_in_flight == 0 {
                continue;
            }

            if e == packet::Epoch::Application {
                // Skip Application Data until handshake completes.
                if !handshake_status.completed {
                    return (pto_timeout, pto_space);
                }

                // Include max_ack_delay and backoff for Application Data.
                duration += self.rtt_stats.max_ack_delay *
                    2_u32.saturating_pow(self.pto_count);
            }

            let new_time = self.epochs[e]
                .time_of_last_ack_eliciting_packet
                .map(|t| t + duration);

            if pto_timeout.is_none() || new_time < pto_timeout {
                pto_timeout = new_time;
                pto_space = e;
            }
        }

        (pto_timeout, pto_space)
    }

    fn set_loss_detection_timer(
        &mut self, handshake_status: HandshakeStatus, now: Instant,
    ) {
        if let (Some(earliest_loss_time), _) = self.loss_time_and_space() {
            // Time threshold loss detection.
            self.loss_timer.update(earliest_loss_time);
            return;
        }

        if self.bytes_in_flight.is_zero() &&
            handshake_status.peer_verified_address
        {
            self.loss_timer.clear();
            return;
        }

        // PTO timer.
        if let (Some(timeout), _) = self.pto_time_and_space(handshake_status, now)
        {
            self.loss_timer.update(timeout);
        } else {
            self.loss_timer.clear();
        }
    }
}

impl RecoveryOps for GRecovery {
    fn lost_count(&self) -> usize {
        self.lost_count
    }

    fn bytes_lost(&self) -> u64 {
        self.bytes_lost
    }

    fn should_elicit_ack(&self, epoch: packet::Epoch) -> bool {
        self.epochs[epoch].loss_probes > 0 ||
            self.outstanding_non_ack_eliciting >=
                MAX_OUTSTANDING_NON_ACK_ELICITING
    }

    fn next_acked_frame(&mut self, epoch: packet::Epoch) -> Option<frame::Frame> {
        self.epochs[epoch].acked_frames.pop_front()
    }

    fn next_lost_frame(&mut self, epoch: packet::Epoch) -> Option<frame::Frame> {
        self.epochs[epoch].next_lost_frame()
    }

    fn get_largest_acked_on_epoch(&self, epoch: packet::Epoch) -> Option<u64> {
        self.epochs[epoch].largest_acked_packet
    }

    fn has_lost_frames(&self, epoch: packet::Epoch) -> bool {
        self.epochs[epoch].has_lost_frames()
    }

    fn loss_probes(&self, epoch: packet::Epoch) -> usize {
        self.epochs[epoch].loss_probes
    }

    #[cfg(test)]
    fn inc_loss_probes(&mut self, epoch: packet::Epoch) {
        self.epochs[epoch].loss_probes += 1;
    }

    #[cfg(test)]
    fn lost_frames_count(&self, epoch: packet::Epoch) -> usize {
        self.epochs[epoch].lost_frames_count()
    }

    fn ping_sent(&mut self, epoch: packet::Epoch) {
        self.epochs[epoch].loss_probes =
            self.epochs[epoch].loss_probes.saturating_sub(1);
    }

    fn on_packet_sent(
        &mut self, pkt: Sent, epoch: packet::Epoch,
        handshake_status: HandshakeStatus, now: Instant, trace_id: &str,
    ) {
        let time_sent = if self.time_sent_set_to_now {
            now
        } else {
            self.get_next_release_time().time(now).unwrap_or(now)
        };

        let epoch = &mut self.epochs[epoch];

        let ack_eliciting = pkt.ack_eliciting;
        let in_flight = pkt.in_flight;
        let is_pmtud_probe = pkt.is_pmtud_probe;
        let pkt_num = pkt.pkt_num;
        let sent_bytes = pkt.size;

        if let Some(SentPacket { pkt_num, .. }) = epoch.sent_packets.back() {
            assert!(*pkt_num < pkt.pkt_num, "Packet numbers must increase");
        }

        let status = SentStatus::Sent {
            time_sent,
            ack_eliciting,
            in_flight,
            is_pmtud_probe,
            has_data: pkt.has_data,
            sent_bytes,
            frames: pkt.frames,
        };

        #[cfg(test)]
        {
            epoch.test_largest_sent_pkt_num_on_path = epoch
                .test_largest_sent_pkt_num_on_path
                .max(Some(pkt.pkt_num));
        }

        epoch.sent_packets.push_back(SentPacket { pkt_num, status });

        if ack_eliciting {
            epoch.time_of_last_ack_eliciting_packet = Some(time_sent);
            self.outstanding_non_ack_eliciting = 0;
        } else {
            self.outstanding_non_ack_eliciting += 1;
        }

        if in_flight {
            self.pacer.on_packet_sent(
                time_sent,
                self.bytes_in_flight.get(),
                pkt_num,
                sent_bytes,
                pkt.has_data,
                &self.rtt_stats,
            );

            self.bytes_in_flight.add(sent_bytes, now);
            epoch.pkts_in_flight += 1;
            self.set_loss_detection_timer(handshake_status, time_sent);
        }

        trace!("{trace_id} {self:?}");
    }

    fn get_packet_send_time(&self, now: Instant) -> Instant {
        self.pacer.get_next_release_time().time(now).unwrap_or(now)
    }

    // `peer_sent_ack_ranges` should not be used without validation.
    fn on_ack_received(
        &mut self, peer_sent_ack_ranges: &RangeSet, ack_delay: u64,
        epoch: packet::Epoch, handshake_status: HandshakeStatus, now: Instant,
        skip_pn: Option<u64>, trace_id: &str,
    ) -> Result<OnAckReceivedOutcome> {
        let prior_in_flight = self.bytes_in_flight.get();

        let AckedDetectionResult {
            acked_bytes,
            spurious_losses,
            spurious_pkt_thresh,
            acked_ack_eliciting,
        } = self.epochs[epoch].detect_and_remove_acked_packets(
            peer_sent_ack_ranges,
            &mut self.newly_acked,
            skip_pn,
            trace_id,
        )?;

        self.lost_spurious_count += spurious_losses;
        if let Some(thresh) = spurious_pkt_thresh {
            self.loss_thresh.on_spurious_loss(thresh);
        }

        if self.newly_acked.is_empty() {
            return Ok(OnAckReceivedOutcome {
                acked_bytes,
                spurious_losses,
                ..Default::default()
            });
        }

        self.bytes_in_flight.saturating_subtract(acked_bytes, now);

        let largest_newly_acked = self.newly_acked.last().unwrap();

        // Update `largest_acked_packet` based on the validated `newly_acked`
        // value.
        let largest_acked_pkt_num = self.epochs[epoch]
            .largest_acked_packet
            .unwrap_or(0)
            .max(largest_newly_acked.pkt_num);
        self.epochs[epoch].largest_acked_packet = Some(largest_acked_pkt_num);

        // Check if largest packet is newly acked.
        let update_rtt = largest_newly_acked.pkt_num == largest_acked_pkt_num &&
            acked_ack_eliciting > 0;
        if update_rtt {
            let latest_rtt = now - largest_newly_acked.time_sent;
            self.rtt_stats.update_rtt(
                latest_rtt,
                Duration::from_micros(ack_delay),
                now,
                handshake_status.completed,
            );
        }

        let loss = self.detect_and_remove_lost_packets(epoch, now);

        self.pacer.on_congestion_event(
            update_rtt,
            prior_in_flight,
            self.bytes_in_flight.get(),
            now,
            &self.newly_acked,
            &self.lost_reuse,
            self.epochs[epoch].least_unacked(),
            &self.rtt_stats,
            &mut self.recovery_stats,
        );

        self.pto_count = 0;
        self.lost_count += loss.lost_packets;

        self.set_loss_detection_timer(handshake_status, now);

        trace!("{trace_id} {self:?}");

        Ok(OnAckReceivedOutcome {
            lost_packets: loss.lost_packets,
            lost_bytes: loss.lost_bytes,
            lost_pmtud_probes: loss.lost_pmtud_probes,
            acked_ack_eliciting,
            acked_bytes,
            spurious_losses,
        })
    }

    fn on_loss_detection_timeout(
        &mut self, handshake_status: HandshakeStatus, now: Instant,
        trace_id: &str,
    ) -> OnLossDetectionTimeoutOutcome {
        let (earliest_loss_time, epoch) = self.loss_time_and_space();

        if earliest_loss_time.is_some() {
            let prior_in_flight = self.bytes_in_flight.get();

            let loss = self.detect_and_remove_lost_packets(epoch, now);

            self.pacer.on_congestion_event(
                false,
                prior_in_flight,
                self.bytes_in_flight.get(),
                now,
                &[],
                &self.lost_reuse,
                self.epochs[epoch].least_unacked(),
                &self.rtt_stats,
                &mut self.recovery_stats,
            );

            self.lost_count += loss.lost_packets;

            self.set_loss_detection_timer(handshake_status, now);

            trace!("{trace_id} {self:?}");
            return loss;
        }

        let epoch = if self.bytes_in_flight.get() > 0 {
            // Send new data if available, else retransmit old data. If neither
            // is available, send a single PING frame.
            let (_, e) = self.pto_time_and_space(handshake_status, now);

            e
        } else {
            // Client sends an anti-deadlock packet: Initial is padded to earn
            // more anti-amplification credit, a Handshake packet proves address
            // ownership.
            if handshake_status.has_handshake_keys {
                packet::Epoch::Handshake
            } else {
                packet::Epoch::Initial
            }
        };

        self.pto_count += 1;

        let epoch = &mut self.epochs[epoch];

        epoch.loss_probes = MAX_PTO_PROBES_COUNT.min(self.pto_count as usize);

        let sent_packets_iter_limit = if !epoch.lost_frames_pto.is_empty() {
            // Skip the search for frames to add to PTO probes if frames
            // added in a prior PTO haven't been processed yet.
            0
        } else {
            usize::MAX
        };

        // Skip packets that have already been acked or lost, and packets
        // that don't contain either CRYPTO or STREAM frames and only return as
        // many packets as the number of probe packets that will be sent.
        let unacked_frames = epoch
            .sent_packets
            .iter()
            .take(sent_packets_iter_limit)
            .filter_map(|p| {
                if let SentStatus::Sent {
                    has_data: true,
                    frames,
                    ..
                } = &p.status
                {
                    Some(frames)
                } else {
                    None
                }
            })
            .take(epoch.loss_probes)
            .flatten()
            .filter(|f| !matches!(f, frame::Frame::DatagramHeader { .. }));

        // Retransmit the frames from the oldest sent packets on PTO. However
        // the packets are not actually declared lost (so there is no effect to
        // congestion control), we just reschedule the data they carried.
        //
        // This will also trigger sending an ACK and retransmitting frames like
        // HANDSHAKE_DONE and MAX_DATA / MAX_STREAM_DATA as well, in addition
        // to CRYPTO and STREAM, if the original packet carried them.
        epoch.lost_frames_pto.extend(unacked_frames.cloned());

        self.pacer
            .on_retransmission_timeout(epoch.has_lost_frames());

        self.set_loss_detection_timer(handshake_status, now);

        trace!("{trace_id} {self:?}");
        OnLossDetectionTimeoutOutcome::default()
    }

    fn on_pkt_num_space_discarded(
        &mut self, epoch: packet::Epoch, handshake_status: HandshakeStatus,
        now: Instant,
    ) {
        let epoch = &mut self.epochs[epoch];
        self.bytes_in_flight
            .saturating_subtract(epoch.discard(&mut self.pacer), now);

        // Discarding a packet number space is forward progress, so the PTO
        // backoff starts over (RFC 9002, Appendix A.11).
        self.pto_count = 0;

        self.set_loss_detection_timer(handshake_status, now);
    }

    fn on_path_change(
        &mut self, epoch: packet::Epoch, now: Instant, _trace_id: &str,
    ) -> OnLossDetectionTimeoutOutcome {
        self.detect_and_remove_lost_packets(epoch, now)
    }

    fn on_path_abandoned(
        &mut self, epoch: packet::Epoch, handshake_status: HandshakeStatus,
        now: Instant,
    ) {
        let epoch = &mut self.epochs[epoch];
        self.bytes_in_flight
            .saturating_subtract(epoch.abandon(&mut self.pacer), now);
        self.set_loss_detection_timer(handshake_status, now);
    }

    fn loss_detection_timer(&self) -> Option<Instant> {
        self.loss_timer.time
    }

    fn cwnd(&self) -> usize {
        self.pacer.get_congestion_window()
    }

    fn cwnd_available(&self) -> usize {
        self.cwnd().saturating_sub(self.bytes_in_flight.get())
    }

    fn rtt(&self) -> Duration {
        self.rtt_stats.rtt()
    }

    fn min_rtt(&self) -> Option<Duration> {
        self.rtt_stats.min_rtt()
    }

    fn max_rtt(&self) -> Option<Duration> {
        self.rtt_stats.max_rtt()
    }

    fn rttvar(&self) -> Duration {
        self.rtt_stats.rttvar()
    }

    fn pto(&self) -> Duration {
        let r = &self.rtt_stats;
        r.rtt() + (r.rttvar() * 4).max(GRANULARITY)
    }

    /// The most recent data delivery rate estimate.
    fn delivery_rate(&self) -> Bandwidth {
        self.pacer.bandwidth_estimate(&self.rtt_stats)
    }

    fn max_bandwidth(&self) -> Option<Bandwidth> {
        Some(self.pacer.max_bandwidth())
    }

    fn rtt_persistent_jump_count(&self) -> u64 {
        self.pacer.rtt_persistent_jump_count()
    }

    /// Statistics from when a CCA first exited the startup phase.
    fn startup_exit(&self) -> Option<StartupExit> {
        self.recovery_stats.startup_exit
    }

    fn max_datagram_size(&self) -> usize {
        self.pacer.mss
    }

    fn pmtud_update_max_datagram_size(&mut self, new_max_datagram_size: usize) {
        self.pacer.update_mss(new_max_datagram_size);
    }

    fn update_max_datagram_size(&mut self, new_max_datagram_size: usize) {
        self.pmtud_update_max_datagram_size(
            self.max_datagram_size().min(new_max_datagram_size),
        )
    }

    // FIXME only used by gcongestion
    fn on_app_limited(&mut self) {
        self.pacer.on_app_limited(self.bytes_in_flight.get())
    }

    fn sent_packets_len(&self, epoch: packet::Epoch) -> usize {
        self.epochs[epoch].sent_packets.len()
    }

    #[cfg(test)]
    fn in_flight_count(&self, epoch: packet::Epoch) -> usize {
        self.epochs[epoch].pkts_in_flight
    }

    fn bytes_in_flight(&self) -> usize {
        self.bytes_in_flight.get()
    }

    fn bytes_in_flight_duration(&self) -> Duration {
        self.bytes_in_flight.get_duration()
    }

    #[cfg(test)]
    fn pacing_rate(&self) -> u64 {
        self.pacer
            .pacing_rate(self.bytes_in_flight.get(), &self.rtt_stats)
            .to_bytes_per_period(Duration::from_secs(1))
    }

    #[cfg(test)]
    fn pto_count(&self) -> u32 {
        self.pto_count
    }

    #[cfg(test)]
    fn pkt_thresh(&self) -> Option<u64> {
        self.loss_thresh.pkt_thresh()
    }

    #[cfg(test)]
    fn time_thresh(&self) -> f64 {
        self.loss_thresh.time_thresh()
    }

    #[cfg(test)]
    fn lost_spurious_count(&self) -> usize {
        self.lost_spurious_count
    }

    #[cfg(test)]
    fn detect_lost_packets_for_test(
        &mut self, epoch: packet::Epoch, now: Instant,
    ) -> (usize, usize) {
        let ret = self.detect_and_remove_lost_packets(epoch, now);
        self.epochs[epoch].drain_acked_and_lost_packets();
        (ret.lost_bytes, ret.lost_packets)
    }

    #[cfg(test)]
    fn largest_sent_pkt_num_on_path(&self, epoch: packet::Epoch) -> Option<u64> {
        self.epochs[epoch].test_largest_sent_pkt_num_on_path
    }

    #[cfg(any(test, feature = "qlog"))]
    fn app_limited(&self) -> bool {
        self.pacer.is_app_limited(self.bytes_in_flight.get())
    }

    // FIXME only used by congestion
    fn update_app_limited(&mut self, _v: bool) {
        // TODO
    }

    // FIXME only used by congestion
    fn delivery_rate_update_app_limited(&mut self, _v: bool) {
        // TODO
    }

    fn update_max_ack_delay(&mut self, max_ack_delay: Duration) {
        self.rtt_stats.max_ack_delay = max_ack_delay;
    }

    fn get_next_release_time(&self) -> ReleaseDecision {
        self.pacer.get_next_release_time()
    }

    fn gcongestion_enabled(&self) -> bool {
        true
    }

    #[cfg(feature = "qlog")]
    fn state_str(&self, _now: Instant) -> &'static str {
        self.pacer.state_str()
    }

    #[cfg(feature = "qlog")]
    fn get_updated_qlog_event_data(&mut self) -> Option<EventData> {
        let qlog_metrics = QlogMetrics {
            min_rtt: *self.rtt_stats.min_rtt,
            smoothed_rtt: self.rtt(),
            latest_rtt: self.rtt_stats.latest_rtt(),
            rttvar: self.rtt_stats.rttvar(),
            cwnd: self.cwnd() as u64,
            bytes_in_flight: self.bytes_in_flight.get() as u64,
            ssthresh: self.pacer.ssthresh(),

            pacing_rate: Some(
                self.pacer
                    .pacing_rate(self.bytes_in_flight.get(), &self.rtt_stats)
                    .to_bytes_per_second(),
            ),
            delivery_rate: Some(self.delivery_rate().to_bytes_per_second()),
            send_rate: self.pacer.send_rate().map(Bandwidth::to_bytes_per_second),
            ack_rate: self.pacer.ack_rate().map(Bandwidth::to_bytes_per_second),
            lost_packets: Some(self.lost_count as u64),
            lost_bytes: Some(self.bytes_lost),
            pto_count: Some(self.pto_count),
            app_limited: Some(self.app_limited()),
        };

        self.qlog_metrics.maybe_update(qlog_metrics)
    }

    #[cfg(feature = "qlog")]
    fn get_updated_qlog_cc_state(
        &mut self, now: Instant,
    ) -> Option<&'static str> {
        let cc_state = self.state_str(now);
        if cc_state != self.qlog_prev_cc_state {
            self.qlog_prev_cc_state = cc_state;
            Some(cc_state)
        } else {
            None
        }
    }

    fn send_quantum(&self) -> usize {
        let pacing_rate = self
            .pacer
            .pacing_rate(self.bytes_in_flight.get(), &self.rtt_stats);

        let floor = if pacing_rate < Bandwidth::from_kbits_per_second(1200) {
            self.max_datagram_size()
        } else {
            2 * self.max_datagram_size()
        };

        pacing_rate
            .to_bytes_per_period(
                ReleaseDecision::EQUAL_THRESHOLD.max(self.pacer.granularity),
            )
            .min(64 * 1024)
            .max(floor as u64) as usize
    }
}

impl std::fmt::Debug for GRecovery {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "timer={:?} ", self.loss_detection_timer())?;
        write!(f, "rtt_stats={:?} ", self.rtt_stats)?;
        write!(f, "bytes_in_flight={} ", self.bytes_in_flight.get())?;
        write!(f, "{:?} ", self.pacer)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;

    #[rstest::rstest]
    #[case::high_bdp(Some(32_768), 10, 32_768)]
    #[case::default(None, 10, 20_000)]
    #[case::initial_floor(Some(0), 10, 10)]
    #[case::two_packet_floor(Some(1), 1, 2)]
    #[case::wide_product(Some(usize::MAX / 2400), 10, usize::MAX / 2400)]
    #[case::saturated(Some(usize::MAX), 10, usize::MAX)]
    #[case::saturated_initial(Some(1), usize::MAX, usize::MAX)]
    fn bbr_window_ceiling(
        #[case] max_window_packets: Option<usize>, #[case] initial: usize,
        #[case] expected: usize,
    ) {
        let mut cfg = Config::new(crate::PROTOCOL_VERSION).unwrap();
        cfg.set_cc_algorithm_name("bbr2").unwrap();
        cfg.set_initial_congestion_window_packets(initial);
        cfg.set_custom_bbr_params(crate::BbrParams {
            // A high floor makes the cap observable on the very first ACK.
            min_cwnd_packets: Some(usize::MAX),
            max_window_packets,
            ..Default::default()
        });
        let mut r = GRecovery::new(&RecoveryConfig::from_config(&cfg)).unwrap();
        let now = Instant::now();
        let ack = Acked {
            pkt_num: 1,
            time_sent: now,
            is_retransmissible: true,
        };
        r.pacer.on_packet_sent(now, 0, 1, 1200, true, &r.rtt_stats);
        r.pacer.on_congestion_event(
            true,
            1200,
            0,
            now + r.rtt(),
            &[ack],
            &[],
            2,
            &r.rtt_stats,
            &mut r.recovery_stats,
        );
        assert_eq!(r.cwnd(), expected.saturating_mul(1200));
        r.pmtud_update_max_datagram_size(1452);
        assert_eq!(r.cwnd(), expected.saturating_mul(1452));
    }

    fn brutal_config() -> Config {
        let mut config = Config::new(crate::PROTOCOL_VERSION).unwrap();
        config.set_cc_algorithm_name("brutal").unwrap();
        config
    }

    #[test]
    fn brutal_window_and_loss() {
        let mut cfg = brutal_config();
        assert_eq!(cfg.cc_algorithm as u32, 6);
        let default = GRecovery::new(&RecoveryConfig::from_config(&cfg)).unwrap();
        assert_eq!(default.cwnd(), 832_500); // 2 * 10 Mbps * 333 ms
        cfg.set_initial_rtt(Duration::from_millis(200));
        cfg.set_brutal_rate_bps(8_000_000);
        cfg.set_max_pacing_rate(1); // Mbps; caps the pacer, not the window.
        let mut r = GRecovery::new(&RecoveryConfig::from_config(&cfg)).unwrap();
        let now = Instant::now();
        let rate = Bandwidth::from_mbits_per_second(8);
        assert_eq!(r.cwnd(), 400_000);
        assert_eq!(r.delivery_rate(), rate);
        assert_eq!(r.max_bandwidth(), Some(rate));
        let capped_rate = Bandwidth::from_mbits_per_second(1);
        assert_eq!(r.pacer.pacing_rate(0, &r.rtt_stats), capped_rate);

        let lost = [Lost {
            packet_number: 1,
            bytes_lost: 1200,
            is_retransmissible: true,
        }];
        r.pacer.on_packet_sent(now, 0, 1, 1200, true, &r.rtt_stats);
        r.pacer.on_congestion_event(
            false,
            1200,
            0,
            now,
            &[],
            &lost,
            2,
            &r.rtt_stats,
            &mut r.recovery_stats,
        );
        assert_eq!(r.cwnd(), 400_000);
        assert_eq!(r.pacer.pacing_rate(0, &r.rtt_stats), capped_rate);

        r.rtt_stats.update_rtt(
            Duration::from_millis(80),
            Duration::ZERO,
            now,
            true,
        );
        r.pacer.on_congestion_event(
            true,
            0,
            0,
            now,
            &[],
            &[],
            2,
            &r.rtt_stats,
            &mut r.recovery_stats,
        );
        assert_eq!(r.cwnd(), 160_000);
        assert_eq!(r.delivery_rate(), rate);
    }

    #[test]
    fn enable_brutal_switches_from_bbr_and_preserves_rtt() {
        let mut cfg = Config::new(crate::PROTOCOL_VERSION).unwrap();
        cfg.set_cc_algorithm_name("bbr2").unwrap();
        cfg.set_initial_rtt(Duration::from_millis(100));
        cfg.set_max_pacing_rate(8); // 8 Mbps = 1_000_000 B/s
        let mut r = GRecovery::new(&RecoveryConfig::from_config(&cfg)).unwrap();
        let now = Instant::now();
        // Send packets under BBR to populate burst/lumpy/release state.
        for pn in 0..60 {
            r.pacer.on_packet_sent(
                now,
                pn as usize * 1200,
                pn,
                1200,
                true,
                &r.rtt_stats,
            );
        }
        r.rtt_stats.update_rtt(
            Duration::from_millis(50),
            Duration::ZERO,
            now,
            true,
        );
        assert_eq!(r.brutal_rate_bytes_per_sec(), None);
        r.enable_brutal(2_500_000);
        assert_eq!(r.brutal_rate_bytes_per_sec(), Some(1_000_000));
        assert_eq!(r.cwnd(), 250_000); // 2 * 2_500_000 * 50 ms
        assert_eq!(r.delivery_rate().to_bytes_per_second(), 2_500_000);
        let release = r.get_next_release_time();
        assert!(!release.can_burst());
        assert_eq!(release.time(now), None);
        // Losses of pre-switch BBR packets are ignored by Brutal's tracker.
        let pre_switch_lost: Vec<Lost> = (0..60)
            .map(|pn| Lost {
                packet_number: pn,
                bytes_lost: 1200,
                is_retransmissible: true,
            })
            .collect();
        r.pacer.on_congestion_event(
            false,
            60 * 1200,
            0,
            now,
            &[],
            &pre_switch_lost,
            60,
            &r.rtt_stats,
            &mut r.recovery_stats,
        );
        assert_eq!(r.delivery_rate().to_bytes_per_second(), 2_500_000);
    }

    #[test]
    fn enable_brutal_resets_time_sent_set_to_now_and_supports_rate_updates() {
        let mut cfg = Config::new(crate::PROTOCOL_VERSION).unwrap();
        cfg.set_cc_algorithm_name("bbr2").unwrap();
        cfg.set_initial_rtt(Duration::from_millis(50));
        cfg.set_custom_bbr_params(crate::BbrParams {
            time_sent_set_to_now: Some(false),
            ..Default::default()
        });
        let mut r = GRecovery::new(&RecoveryConfig::from_config(&cfg)).unwrap();
        assert!(!r.time_sent_set_to_now);

        r.enable_brutal(2_500_000);
        assert!(r.time_sent_set_to_now);

        // Verify `on_packet_sent` records `now` rather than a future pacer
        // release deadline when measuring RTT after switching to Brutal.
        let now = Instant::now();
        let hs = HandshakeStatus {
            has_handshake_keys: true,
            peer_verified_address: true,
            completed: true,
        };
        let make_sent = |pkt_num: u64| Sent {
            pkt_num,
            frames: SmallVec::new(),
            time_sent: now,
            time_acked: None,
            time_lost: None,
            size: 1200,
            ack_eliciting: true,
            in_flight: true,
            delivered: 0,
            delivered_time: now,
            first_sent_time: now,
            is_app_limited: false,
            tx_in_flight: 0,
            lost: 0,
            has_data: true,
            is_pmtud_probe: false,
        };
        r.on_packet_sent(make_sent(0), packet::Epoch::Application, hs, now, "t");
        r.on_packet_sent(make_sent(1), packet::Epoch::Application, hs, now, "t");
        assert!(r.get_next_release_time().time(now).is_some());
        r.on_packet_sent(make_sent(2), packet::Epoch::Application, hs, now, "t");
        let mut acked = RangeSet::default();
        acked.insert(0..3);
        r.on_ack_received(
            &acked,
            0,
            packet::Epoch::Application,
            hs,
            now + Duration::from_millis(40),
            None,
            "t",
        )
        .unwrap();
        assert_eq!(r.rtt(), Duration::from_millis(40));

        // Repeated Brutal -> Brutal update replaces the rate, clears pending
        // deadlines, and isolates pre-update in-flight packets.
        for pn in 3..63 {
            r.pacer.on_packet_sent(now, 0, pn, 1200, true, &r.rtt_stats);
        }
        r.enable_brutal(4_000_000);
        assert_eq!(r.brutal_rate_bytes_per_sec(), Some(4_000_000));
        assert_eq!(r.cwnd(), 320_000); // 2 * 4_000_000 * 40 ms
        assert_eq!(r.get_next_release_time().time(now), None);

        let pre_update_lost: Vec<Lost> = (3..63)
            .map(|packet_number| Lost {
                packet_number,
                bytes_lost: 1200,
                is_retransmissible: true,
            })
            .collect();
        r.pacer.on_congestion_event(
            false,
            60 * 1200,
            0,
            now,
            &[],
            &pre_update_lost,
            63,
            &r.rtt_stats,
            &mut r.recovery_stats,
        );
        assert_eq!(r.brutal_rate_bytes_per_sec(), Some(4_000_000));

        let post_acked: Vec<Acked> = (63..103)
            .map(|pkt_num| {
                r.pacer
                    .on_packet_sent(now, 0, pkt_num, 1200, true, &r.rtt_stats);
                Acked {
                    pkt_num,
                    time_sent: now,
                    is_retransmissible: true,
                }
            })
            .collect();
        let post_lost: Vec<Lost> = (103..113)
            .map(|packet_number| {
                r.pacer.on_packet_sent(
                    now,
                    0,
                    packet_number,
                    1200,
                    true,
                    &r.rtt_stats,
                );
                Lost {
                    packet_number,
                    bytes_lost: 1200,
                    is_retransmissible: true,
                }
            })
            .collect();
        r.pacer.on_congestion_event(
            false,
            50 * 1200,
            0,
            now,
            &post_acked,
            &post_lost,
            113,
            &r.rtt_stats,
            &mut r.recovery_stats,
        );
        assert_eq!(r.brutal_rate_bytes_per_sec(), Some(5_000_000));
    }

    #[test]
    fn brutal_early_flight_drain_preserves_pacing_deadline() {
        let mut cfg = brutal_config();
        cfg.set_brutal_rate_bps(5_000_000);
        cfg.set_initial_rtt(Duration::from_micros(500));
        cfg.set_pacing_granularity(Duration::from_millis(1));
        let mut r = GRecovery::new(&RecoveryConfig::from_config(&cfg)).unwrap();
        let now = Instant::now();

        r.pacer.on_packet_sent(now, 0, 0, 1200, true, &r.rtt_stats);
        r.pacer
            .on_packet_sent(now, 1200, 1, 1200, true, &r.rtt_stats);
        let deadline = r.get_next_release_time().time(now).unwrap();
        assert!(!r.get_next_release_time().can_burst());

        // Flight drains before the pacing deadline on a low-RTT link; Brutal
        // has no unpaced burst allowance and must keep its pacing deadline.
        r.pacer.on_congestion_event(
            true,
            2400,
            0,
            now + Duration::from_micros(500),
            &[
                Acked {
                    pkt_num: 0,
                    time_sent: now,
                    is_retransmissible: true,
                },
                Acked {
                    pkt_num: 1,
                    time_sent: now,
                    is_retransmissible: true,
                },
            ],
            &[],
            2,
            &r.rtt_stats,
            &mut r.recovery_stats,
        );
        let after = r.get_next_release_time();
        assert!(!after.can_burst());
        assert_eq!(after.time(now), Some(deadline));
    }

    #[cfg(feature = "qlog")]
    #[test]
    fn enable_brutal_updates_qlog_cc_state() {
        let mut cfg = Config::new(crate::PROTOCOL_VERSION).unwrap();
        cfg.set_cc_algorithm_name("bbr2").unwrap();
        let mut r = GRecovery::new(&RecoveryConfig::from_config(&cfg)).unwrap();
        let now = Instant::now();
        assert_ne!(r.state_str(now), "brutal");
        assert!(r.get_updated_qlog_cc_state(now).is_some());

        r.enable_brutal(2_500_000);
        assert_eq!(r.state_str(now), "brutal");
        assert_eq!(r.get_updated_qlog_cc_state(now), Some("brutal"));
        assert_eq!(r.get_updated_qlog_cc_state(now), None);
    }

    #[test]
    fn brutal_mss_floor() {
        let mut cfg = brutal_config();
        cfg.set_brutal_rate_bps(7);
        let mut r = GRecovery::new(&RecoveryConfig::from_config(&cfg)).unwrap();
        assert_eq!(r.delivery_rate().to_bytes_per_second(), 1);
        assert_eq!(r.cwnd(), 12_000);
        r.pmtud_update_max_datagram_size(1472);
        assert_eq!(r.cwnd(), 14_720);
        let b = Brutal::from_bytes_per_sec(u64::MAX, Duration::MAX, 1200);
        assert_eq!(b.get_congestion_window(), usize::MAX);
        assert!(b.can_send(usize::MAX - 1));
        assert!(b.is_cwnd_limited(usize::MAX));
    }

    #[test]
    fn bbr_userspace_quantum_keeps_the_byte_ceiling() {
        let mut cfg = Config::new(crate::PROTOCOL_VERSION).unwrap();
        cfg.set_cc_algorithm_name("bbr2").unwrap();
        cfg.set_custom_bbr_params(crate::BbrParams {
            initial_pacing_rate_bytes_per_second: Some(80_000_000),
            ..Default::default()
        });
        let quantum = |config: &Config| {
            GRecovery::new(&RecoveryConfig::from_config(config))
                .unwrap()
                .send_quantum()
        };
        assert_eq!(quantum(&cfg), 4000);
        cfg.set_pacing_granularity(Duration::from_millis(1));
        assert_eq!(quantum(&cfg), 64 * 1024);
    }

    #[test]
    fn active_bbr_bursts_and_keeps_late_credit_until_loss() {
        const MSS: usize = 1200;
        let mut cfg = Config::new(crate::PROTOCOL_VERSION).unwrap();
        cfg.set_cc_algorithm_name("bbr2").unwrap();
        cfg.set_initial_congestion_window_packets(64);
        cfg.set_initial_rtt(Duration::from_millis(5));
        cfg.set_pacing_granularity(Duration::from_millis(1));
        let mut r = GRecovery::new(&RecoveryConfig::from_config(&cfg)).unwrap();
        let start = Instant::now();
        let sent_at = |i| start + Duration::from_micros(i * 80);
        for i in 0..10 {
            r.pacer.on_packet_sent(
                sent_at(i),
                i as usize * MSS,
                i,
                MSS,
                true,
                &r.rtt_stats,
            );
        }
        let now = start + Duration::from_millis(5);
        // Keep one packet outstanding while ACKs establish a bandwidth sample.
        let acked: [Acked; 9] = std::array::from_fn(|i| Acked {
            pkt_num: i as u64,
            time_sent: sent_at(i as u64),
            is_retransmissible: true,
        });
        r.pacer.on_congestion_event(
            true,
            10 * MSS,
            MSS,
            now,
            &acked,
            &[],
            9,
            &r.rtt_stats,
            &mut r.recovery_stats,
        );
        let spacing = r
            .pacer
            .pacing_rate(MSS, &r.rtt_stats)
            .transfer_time(MSS as u64);
        let mut count = 0;
        loop {
            r.pacer.on_packet_sent(
                now,
                (1 + count) * MSS,
                10 + count as u64,
                MSS,
                true,
                &r.rtt_stats,
            );
            count += 1;
            if !r.get_next_release_time().can_burst() {
                break;
            }
            assert!(count < 64);
        }
        assert!(
            count > 2,
            "active BBR stayed at its legacy two-packet burst"
        );
        let deadline = r.get_next_release_time().time(now).unwrap();
        let late = deadline + Duration::from_micros(700);
        r.pacer.on_packet_sent(
            late,
            (1 + count) * MSS,
            10 + count as u64,
            MSS,
            true,
            &r.rtt_stats,
        );
        let release = r.get_next_release_time();
        assert!(release.can_burst());
        assert_eq!(release.time(start), Some(deadline + spacing));
        let loss_time = late + Duration::from_millis(1);
        r.pacer.on_congestion_event(
            false,
            (2 + count) * MSS,
            (1 + count) * MSS,
            loss_time,
            &[],
            &[Lost {
                packet_number: 9,
                bytes_lost: MSS,
                is_retransmissible: true,
            }],
            10,
            &r.rtt_stats,
            &mut r.recovery_stats,
        );
        let after_loss = r.get_next_release_time();
        assert!(!after_loss.can_burst());
        assert_eq!(after_loss.time(start), Some(loss_time));
    }

    #[test]
    fn ack_reopening_a_full_brutal_window_preserves_bounded_credit() {
        let mut cfg = brutal_config();
        cfg.set_brutal_rate_bps(50_000_000);
        cfg.set_initial_rtt(Duration::from_micros(100));
        cfg.set_pacing_granularity(Duration::from_millis(1));
        let mut r = GRecovery::new(&RecoveryConfig::from_config(&cfg)).unwrap();
        let now = Instant::now();
        let cwnd = r.cwnd();
        r.pacer
            .on_packet_sent(now, cwnd - 1200, 1, 1200, true, &r.rtt_stats);
        let deadline = r.get_next_release_time().time(now).unwrap();
        let ack_time = now + Duration::from_micros(100);
        r.pacer.on_congestion_event(
            true,
            cwnd,
            0,
            ack_time,
            &[Acked {
                pkt_num: 1,
                time_sent: now,
                is_retransmissible: true,
            }],
            &[],
            2,
            &r.rtt_stats,
            &mut r.recovery_stats,
        );
        r.pacer.on_packet_sent(
            deadline + Duration::from_micros(700),
            0,
            2,
            1200,
            true,
            &r.rtt_stats,
        );
        assert_eq!(
            r.get_next_release_time().time(now),
            Some(deadline + Duration::from_micros(192))
        );
    }

    #[test]
    fn brutal_preserves_late_wakeup_credit_under_loss() {
        const MSS: usize = 1200;
        let mut cfg = brutal_config();
        cfg.set_brutal_rate_bps(5_000_000);
        cfg.set_initial_rtt(Duration::from_millis(20));
        cfg.set_pacing_granularity(Duration::from_millis(1));
        let mut r = GRecovery::new(&RecoveryConfig::from_config(&cfg)).unwrap();
        let start = Instant::now();
        let mut now = start;
        let mut next_pn = 0u64;
        let mut in_flight = VecDeque::new();

        for i in 0..50u64 {
            let sent = now + Duration::from_micros(i * 100);
            r.pacer.on_packet_sent(
                sent,
                i as usize * MSS,
                next_pn,
                MSS,
                true,
                &r.rtt_stats,
            );
            in_flight.push_back((next_pn, sent));
            next_pn += 1;
        }
        now += Duration::from_millis(20);
        let mut acked = Vec::new();
        let mut lost = Vec::new();
        for (pn, sent) in in_flight.drain(..) {
            if pn % 5 == 0 {
                lost.push(Lost {
                    packet_number: pn,
                    bytes_lost: MSS,
                    is_retransmissible: true,
                });
            } else {
                acked.push(Acked {
                    pkt_num: pn,
                    time_sent: sent,
                    is_retransmissible: true,
                });
            }
        }
        r.pacer.on_congestion_event(
            true,
            50 * MSS,
            0,
            now,
            &acked,
            &lost,
            next_pn,
            &r.rtt_stats,
            &mut r.recovery_stats,
        );
        assert_eq!(r.brutal_rate_bytes_per_sec(), Some(781_250));

        // Let the warmup pacer debt clear before measuring the backlogged
        // second so neither side starts with artificial credit or debt.
        if let Some(at) = r.get_next_release_time().time(now) {
            now = at + Duration::from_millis(10);
        }

        // Verify a single loss event does not wipe late-wakeup credit.
        r.pacer
            .on_packet_sent(now, 0, next_pn, MSS, true, &r.rtt_stats);
        next_pn += 1;
        r.pacer
            .on_packet_sent(now, MSS, next_pn, MSS, true, &r.rtt_stats);
        let probe_pn = next_pn;
        next_pn += 1;
        let deadline = r.get_next_release_time().time(now).unwrap();
        let spacing = r
            .pacer
            .pacing_rate(2 * MSS, &r.rtt_stats)
            .transfer_time(MSS as u64);
        let late = deadline + Duration::from_micros(700);
        r.pacer.on_congestion_event(
            false,
            2 * MSS,
            MSS,
            late,
            &[],
            &[Lost {
                packet_number: probe_pn,
                bytes_lost: MSS,
                is_retransmissible: true,
            }],
            next_pn,
            &r.rtt_stats,
            &mut r.recovery_stats,
        );
        assert_eq!(r.get_next_release_time().time(start), Some(deadline));
        r.pacer
            .on_packet_sent(late, MSS, next_pn, MSS, true, &r.rtt_stats);
        next_pn += 1;
        assert_eq!(
            r.get_next_release_time().time(start),
            Some(deadline + spacing)
        );

        // Start a fresh 1-second backlogged measurement with 1 ms granularity,
        // late wakeups, and continuous 20% packet loss.
        now = r.get_next_release_time().time(late).unwrap_or(late) +
            Duration::from_millis(10);
        let end = now + Duration::from_secs(1);
        let mut sent_during_window = 0u64;
        for _ in 0..2 {
            r.pacer.on_packet_sent(
                now,
                in_flight.len() * MSS,
                next_pn,
                MSS,
                true,
                &r.rtt_stats,
            );
            in_flight.push_back((next_pn, now));
            next_pn += 1;
        }

        loop {
            let release = r.get_next_release_time();
            if let Some(at) = release.time(now).filter(|_| !release.can_burst()) {
                now = at +
                    Duration::from_micros(
                        1100 + (sent_during_window % 3) * 200,
                    );
            }
            if now >= end {
                break;
            }

            acked.clear();
            lost.clear();
            let prior = in_flight.len() * MSS;
            while let Some(&(_, sent)) = in_flight.front() {
                if now.saturating_duration_since(sent) < Duration::from_millis(20)
                {
                    break;
                }
                let (pn, sent) = in_flight.pop_front().unwrap();
                if pn % 5 == 0 {
                    lost.push(Lost {
                        packet_number: pn,
                        bytes_lost: MSS,
                        is_retransmissible: true,
                    });
                } else {
                    acked.push(Acked {
                        pkt_num: pn,
                        time_sent: sent,
                        is_retransmissible: true,
                    });
                }
            }
            if !acked.is_empty() || !lost.is_empty() {
                let bytes_in_flight = in_flight.len() * MSS;
                r.pacer.on_congestion_event(
                    false,
                    prior,
                    bytes_in_flight,
                    now,
                    &acked,
                    &lost,
                    in_flight.front().map_or(next_pn, |&(pn, _)| pn),
                    &r.rtt_stats,
                    &mut r.recovery_stats,
                );
            }

            r.pacer.on_packet_sent(
                now,
                in_flight.len() * MSS,
                next_pn,
                MSS,
                true,
                &r.rtt_stats,
            );
            in_flight.push_back((next_pn, now));
            next_pn += 1;
            sent_during_window += 1;
        }

        assert_eq!(r.brutal_rate_bytes_per_sec(), Some(781_250));
        let bytes_sent = sent_during_window * MSS as u64;
        assert!(
            (740_000..=810_000).contains(&bytes_sent),
            "expected ~781_250 B/s under 20% loss, sent {bytes_sent} B/s"
        );
    }

    #[rstest::rstest]
    #[case(800_000, 1200, 1)]
    #[case(5_000_000, 2400, 2)]
    #[case(50_000_000, 6250, 5)]
    fn userspace_burst_respects_rate_and_window(
        #[case] bps: u64, #[case] quantum: usize, #[case] packets: usize,
    ) {
        let mut cfg = brutal_config();
        cfg.set_brutal_rate_bps(bps);
        cfg.set_initial_rtt(Duration::from_micros(100));
        cfg.set_pacing_granularity(Duration::from_millis(1));
        let mut r = GRecovery::new(&RecoveryConfig::from_config(&cfg)).unwrap();
        assert_eq!(r.send_quantum(), quantum);
        let now = Instant::now();
        for i in 0..packets {
            let release = r.get_next_release_time();
            assert!(release.time(now).is_none() || release.can_burst());
            r.pacer.on_packet_sent(
                now,
                i * 1200,
                i as u64,
                1200,
                true,
                &r.rtt_stats,
            );
        }
        let release = r.get_next_release_time();
        assert!(!release.can_burst());
        let next = release.time(now).unwrap();
        r.pacer.on_packet_sent(
            next,
            r.cwnd() - 1200,
            packets as u64,
            1200,
            true,
            &r.rtt_stats,
        );
        assert!(!r.get_next_release_time().can_burst());
    }

    #[test]
    fn brutal_late_wakes_keep_rate_but_idle_does_not_earn_credit() {
        let mut cfg = brutal_config();
        cfg.set_brutal_rate_bps(5_000_000);
        cfg.set_pacing_granularity(Duration::from_millis(1));
        let mut r = GRecovery::new(&RecoveryConfig::from_config(&cfg)).unwrap();
        let start = Instant::now();
        let mut now = start;
        let mut packets = 0;
        let end = start + Duration::from_secs(1);
        // Charge the startup burst before measuring the backlogged second.
        for i in 0..2 {
            r.pacer.on_packet_sent(
                now,
                i * 1200,
                i as u64,
                1200,
                true,
                &r.rtt_stats,
            );
        }
        loop {
            let release = r.get_next_release_time();
            if let Some(at) = release.time(now).filter(|_| !release.can_burst()) {
                now = at + Duration::from_micros(1100 + (packets % 3) * 200);
            }
            if now >= end {
                break;
            }
            r.pacer.on_packet_sent(
                now,
                1200,
                packets + 2,
                1200,
                true,
                &r.rtt_stats,
            );
            packets += 1;
        }
        assert!(
            (587_500..=625_000).contains(&(packets * 1200)),
            "{packets} packets"
        );
        now += Duration::from_millis(500);
        for i in 0..2 {
            r.pacer.on_packet_sent(
                now,
                i * 1200,
                packets + 2 + i as u64,
                1200,
                true,
                &r.rtt_stats,
            );
        }
        let release = r.get_next_release_time();
        assert!(!release.can_burst());
        assert_eq!(release.time(now), Some(now + Duration::from_micros(3840)));
    }

    #[rstest::rstest]
    #[case::below_lumpy(800_000, 1, 12_000)]
    #[case::lumpy_boundary(1_200_000, 2, 8_000)]
    #[case::five_mbps(5_000_000, 2, 1_920)]
    #[case::ten_mbps(10_000_000, 2, 960)]
    fn brutal_idle_release(
        #[case] bps: u64, #[case] packets: usize, #[case] interval_us: u64,
    ) {
        let mut cfg = brutal_config();
        cfg.set_brutal_rate_bps(bps);
        let mut r = GRecovery::new(&RecoveryConfig::from_config(&cfg)).unwrap();
        let start = Instant::now();
        for now in [start, start + Duration::from_secs(1)] {
            let initial = r.get_next_release_time();
            assert_eq!(initial.time(now), None);
            let mut i = 0;
            loop {
                r.pacer.on_packet_sent(
                    now,
                    i * 1200,
                    i as u64,
                    1200,
                    true,
                    &r.rtt_stats,
                );
                i += 1;
                let next = r.get_next_release_time();
                if !(next.can_burst() || next.time_eq(&initial, now)) {
                    break;
                }
                assert!(i < packets, "GSO would include an extra segment");
            }
            assert_eq!(i, packets);
            assert_eq!(
                r.get_next_release_time().time(now),
                Some(now + Duration::from_micros(i as u64 * interval_us))
            );
        }
    }

    #[test]
    fn bbr_initial_burst_unchanged() {
        let mut cfg = Config::new(crate::PROTOCOL_VERSION).unwrap();
        cfg.set_cc_algorithm_name("bbr2").unwrap();
        cfg.set_initial_congestion_window_packets(32);
        let mut r = GRecovery::new(&RecoveryConfig::from_config(&cfg)).unwrap();
        let now = Instant::now();
        for i in 0..10 {
            assert!(r.get_next_release_time().can_burst());
            r.pacer.on_packet_sent(
                now,
                i * 1200,
                i as u64,
                1200,
                true,
                &r.rtt_stats,
            );
            assert_eq!(r.get_next_release_time().time(now), None);
        }
        assert!(!r.get_next_release_time().can_burst());
        r.pacer
            .on_packet_sent(now, 12_000, 10, 1200, true, &r.rtt_stats);
        assert!(r.get_next_release_time().time(now).is_some());
    }

    #[cfg(feature = "qlog")]
    #[test]
    fn brutal_reports_no_sampled_rates() {
        let mut r =
            GRecovery::new(&RecoveryConfig::from_config(&brutal_config()))
                .unwrap();
        assert_eq!(r.state_str(Instant::now()), "brutal");
        let Some(EventData::QuicMetricsUpdated(metrics)) =
            r.get_updated_qlog_event_data()
        else {
            panic!("expected initial recovery metrics");
        };
        assert_eq!(metrics.ssthresh, None);
        assert!(!metrics.ex_data.contains_key("cf_send_rate"));
        assert!(!metrics.ex_data.contains_key("cf_ack_rate"));
    }

    #[test]
    fn loss_threshold() {
        let config = Config::new(crate::PROTOCOL_VERSION).unwrap();
        let recovery_config = RecoveryConfig::from_config(&config);
        assert!(!recovery_config.enable_relaxed_loss_threshold);

        let mut loss_thresh = LossThreshold::new(&recovery_config);
        assert_eq!(loss_thresh.time_thresh_overhead, None);
        assert_eq!(loss_thresh.pkt_thresh().unwrap(), INITIAL_PACKET_THRESHOLD);
        assert_eq!(loss_thresh.time_thresh(), INITIAL_TIME_THRESHOLD);

        // First spurious loss.
        loss_thresh.on_spurious_loss(INITIAL_PACKET_THRESHOLD);
        assert_eq!(loss_thresh.pkt_thresh().unwrap(), INITIAL_PACKET_THRESHOLD);
        assert_eq!(loss_thresh.time_thresh(), PACKET_REORDER_TIME_THRESHOLD);

        // Packet gaps < INITIAL_PACKET_THRESHOLD will NOT change packet
        // threshold.
        for packet_gap in 0..INITIAL_PACKET_THRESHOLD {
            loss_thresh.on_spurious_loss(packet_gap);

            // Packet threshold only increases once the packet gap increases.
            assert_eq!(
                loss_thresh.pkt_thresh().unwrap(),
                INITIAL_PACKET_THRESHOLD
            );
            assert_eq!(loss_thresh.time_thresh(), PACKET_REORDER_TIME_THRESHOLD);
        }

        // Subsequent spurious loss with packet_gaps > INITIAL_PACKET_THRESHOLD.
        // Test values much larger than MAX_PACKET_THRESHOLD, i.e.
        // `MAX_PACKET_THRESHOLD * 2`
        for packet_gap in INITIAL_PACKET_THRESHOLD + 1..MAX_PACKET_THRESHOLD * 2 {
            loss_thresh.on_spurious_loss(packet_gap);

            // Packet threshold is equal to packet gap beyond
            // INITIAL_PACKET_THRESHOLD, but capped
            // at MAX_PACKET_THRESHOLD.
            let new_packet_threshold = if packet_gap < MAX_PACKET_THRESHOLD {
                packet_gap
            } else {
                MAX_PACKET_THRESHOLD
            };
            assert_eq!(loss_thresh.pkt_thresh().unwrap(), new_packet_threshold);
            assert_eq!(loss_thresh.time_thresh(), PACKET_REORDER_TIME_THRESHOLD);
        }
        // Packet threshold is capped at MAX_PACKET_THRESHOLD
        assert_eq!(loss_thresh.pkt_thresh().unwrap(), MAX_PACKET_THRESHOLD);
        assert_eq!(loss_thresh.time_thresh(), PACKET_REORDER_TIME_THRESHOLD);

        // Packet threshold is monotonically increasing
        loss_thresh.on_spurious_loss(INITIAL_PACKET_THRESHOLD);
        assert_eq!(loss_thresh.pkt_thresh().unwrap(), MAX_PACKET_THRESHOLD);
        assert_eq!(loss_thresh.time_thresh(), PACKET_REORDER_TIME_THRESHOLD);
    }

    #[test]
    fn relaxed_loss_threshold() {
        // The max time threshold when operating in relaxed loss mode.
        const MAX_TIME_THRESHOLD: f64 = 2.0;

        let mut config = Config::new(crate::PROTOCOL_VERSION).unwrap();
        config.set_enable_relaxed_loss_threshold(true);
        let recovery_config = RecoveryConfig::from_config(&config);
        assert!(recovery_config.enable_relaxed_loss_threshold);

        let mut loss_thresh = LossThreshold::new(&recovery_config);
        assert_eq!(
            loss_thresh.time_thresh_overhead,
            Some(INITIAL_TIME_THRESHOLD_OVERHEAD)
        );
        assert_eq!(loss_thresh.pkt_thresh().unwrap(), INITIAL_PACKET_THRESHOLD);
        assert_eq!(loss_thresh.time_thresh(), INITIAL_TIME_THRESHOLD);

        // First spurious loss.
        loss_thresh.on_spurious_loss(INITIAL_PACKET_THRESHOLD);
        assert_eq!(loss_thresh.pkt_thresh(), None);
        assert_eq!(loss_thresh.time_thresh(), INITIAL_TIME_THRESHOLD);

        // Subsequent spurious loss.
        for subsequent_loss_count in 1..100 {
            // Double the overhead until it caps at `2.0`.
            //
            // The initial time-threshold overhead reaches `1.0` after three
            // rounds of doubling.
            let new_time_threshold = if subsequent_loss_count <= 3 {
                1.0 + INITIAL_TIME_THRESHOLD_OVERHEAD *
                    2_f64.powi(subsequent_loss_count as i32)
            } else {
                2.0
            };

            loss_thresh.on_spurious_loss(subsequent_loss_count);
            assert_eq!(loss_thresh.pkt_thresh(), None);
            assert_eq!(loss_thresh.time_thresh(), new_time_threshold);
        }
        // Time threshold is capped at 2.0.
        assert_eq!(loss_thresh.pkt_thresh(), None);
        assert_eq!(loss_thresh.time_thresh(), MAX_TIME_THRESHOLD);
    }

    #[test]
    fn test_high_pto_count_no_panic() {
        let mut config = Config::new(crate::PROTOCOL_VERSION).unwrap();
        config.set_cc_algorithm(CongestionControlAlgorithm::Bbr2Gcongestion);
        let recovery_config = RecoveryConfig::from_config(&config);
        let mut r = GRecovery::new(&recovery_config).unwrap();

        r.pto_count = 99999;

        let handshake_status = HandshakeStatus {
            completed: true,
            has_handshake_keys: true,
            peer_verified_address: true,
        };
        let now = Instant::now();

        let _ = r.pto_time_and_space(handshake_status, now);
    }
}
