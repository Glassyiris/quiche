// Copyright (c) 2013 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Copyright (C) 2023, Cloudflare, Inc.
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
//     * Redistributions of source code must retain the above copyright notice,
//       this list of conditions and the following disclaimer.
//
//     * Redistributions in binary form must reproduce the above copyright
//       notice, this list of conditions and the following disclaimer in the
//       documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
// IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO,
// THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
// PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR
// CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
// EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
// PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
// LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
// NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
// SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

use std::time::Duration;
use std::time::Instant;

use crate::recovery::gcongestion::Bandwidth;
use crate::recovery::gcongestion::CongestionControl;
use crate::recovery::rtt::RttStats;
use crate::recovery::RecoveryConfig;
use crate::recovery::RecoveryStats;
use crate::recovery::ReleaseDecision;
use crate::recovery::ReleaseTime;

use super::Acked;
use super::GccSender;
use super::Lost;

/// Congestion window fraction that the pacing sender allows in bursts during
/// pacing.
const LUMPY_PACING_CWND_FRACTION: f64 = 0.25;

/// Number of packets that the pacing sender allows in bursts during pacing.
/// This is ignored if a flow's estimated bandwidth is lower than 1200 kbps.
const LUMPY_PACING_SIZE: usize = 2;

/// The minimum estimated client bandwidth below which the pacing sender will
/// not allow bursts.
const LUMPY_PACING_MIN_BANDWIDTH_KBPS: Bandwidth =
    Bandwidth::from_kbits_per_second(1_200);

/// Configured maximum size of the burst coming out of quiescence.  The burst is
/// never larger than the current CWND in packets.
const INITIAL_UNPACED_BURST: usize = 10;

impl GccSender {
    /// Returns the uncharged packet allowance before pacing begins.
    pub(super) fn initial_burst_size(&self) -> usize {
        match self {
            Self::Bbr2(_) => INITIAL_UNPACED_BURST,
            Self::Brutal(_) => 0,
        }
    }
}

#[derive(Debug)]
pub struct Pacer {
    /// Should this [`Pacer`] be making any release decisions?
    enabled: bool,
    pub(super) granularity: Duration,
    pub(super) mss: usize,
    /// Underlying sender
    sender: GccSender,
    /// The maximum rate the [`Pacer`] will use.
    max_pacing_rate: Option<Bandwidth>,
    /// Number of unpaced packets to be sent before packets are delayed.
    burst_tokens: usize,
    /// When can the next packet be sent.
    ideal_next_packet_send_time: ReleaseTime,
    initial_burst_size: usize,
    /// Number of unpaced packets to be sent before packets are delayed. This
    /// token is consumed after [`Self::burst_tokens`] ran out.
    lumpy_tokens: usize,
    /// Indicates whether pacing throttles the sending. If true, make up for
    /// lost time.
    pacing_limited: bool,
}

impl Pacer {
    /// Creates a pacer with the sender's idle burst allowance.
    pub(crate) fn new(config: &RecoveryConfig, sender: GccSender) -> Self {
        let initial_burst_size = sender.initial_burst_size();
        Pacer {
            enabled: config.pacing,
            granularity: config.pacing_granularity,
            mss: config.max_send_udp_payload_size,
            sender,
            max_pacing_rate: config
                .max_pacing_rate
                .map(Bandwidth::from_mbits_per_second),
            burst_tokens: initial_burst_size,
            ideal_next_packet_send_time: ReleaseTime::Immediate,
            initial_burst_size,
            lumpy_tokens: 0,
            pacing_limited: false,
        }
    }

    pub(super) fn replace_sender(&mut self, sender: GccSender) {
        self.initial_burst_size = sender.initial_burst_size();
        self.burst_tokens = self.burst_tokens.min(self.initial_burst_size);
        self.lumpy_tokens = 0;
        self.pacing_limited = false;
        self.ideal_next_packet_send_time = ReleaseTime::Immediate;
        self.sender = sender;
    }

    pub(super) fn time_sent_set_to_now(&self) -> bool {
        self.sender.time_sent_set_to_now()
    }

    pub(super) fn brutal_rate_bytes_per_sec(&self) -> Option<u64> {
        match &self.sender {
            GccSender::Brutal(brutal) => {
                let rate = brutal.pacing_rate_bytes_per_sec();
                Some(match self.max_pacing_rate {
                    Some(cap) if self.enabled => {
                        rate.min(cap.to_bytes_per_second())
                    },
                    _ => rate,
                })
            },
            GccSender::Bbr2(_) => None,
        }
    }

    pub fn get_next_release_time(&self) -> ReleaseDecision {
        if !self.enabled {
            return ReleaseDecision {
                time: ReleaseTime::Immediate,
                allow_burst: true,
            };
        }

        let allow_burst = self.burst_tokens > 0 || self.lumpy_tokens > 0;
        ReleaseDecision {
            time: self.ideal_next_packet_send_time,
            allow_burst,
        }
    }

    #[cfg(feature = "qlog")]
    pub fn state_str(&self) -> &'static str {
        self.sender.state_str()
    }

    pub fn get_congestion_window(&self) -> usize {
        self.sender.get_congestion_window()
    }

    pub fn on_packet_sent(
        &mut self, sent_time: Instant, bytes_in_flight: usize,
        packet_number: u64, bytes: usize, is_retransmissible: bool,
        rtt_stats: &RttStats,
    ) {
        self.sender.on_packet_sent(
            sent_time,
            bytes_in_flight,
            packet_number,
            bytes,
            is_retransmissible,
        );

        if !self.enabled || !is_retransmissible {
            return;
        }

        if self.burst_tokens > 0 {
            self.burst_tokens -= 1;
            self.ideal_next_packet_send_time = ReleaseTime::Immediate;
            self.pacing_limited = false;
            return;
        }

        // The next packet should be sent as soon as the current packet has been
        // transferred. PacingRate is based on bytes in flight including this
        // packet.
        let rate = self.pacing_rate(bytes_in_flight + bytes, rtt_stats);
        let delay = rate.transfer_time(bytes as u64);

        if !self.pacing_limited || self.lumpy_tokens == 0 {
            // Reset `lumpy_tokens` if the application or congestion window
            // throttles sending, or if the token runs out.
            let window = self.sender.get_congestion_window_in_packets();
            self.lumpy_tokens = 1.max(
                LUMPY_PACING_SIZE
                    .min((window as f64 * LUMPY_PACING_CWND_FRACTION) as usize),
            );
            if !self.granularity.is_zero() {
                let budget =
                    rate.to_bytes_per_period(self.granularity).min(64 * 1024);
                let packets = budget as usize / self.mss.max(1);
                self.lumpy_tokens =
                    self.lumpy_tokens.max(packets.min(window / 2));
            }

            if self.sender.bandwidth_estimate(rtt_stats) <
                LUMPY_PACING_MIN_BANDWIDTH_KBPS
            {
                // Below 1.2Mbps, send 1 packet at once, because one full-sized
                // packet is about 10ms of queueing.
                self.lumpy_tokens = 1;
            }

            if bytes_in_flight + bytes >= self.sender.get_congestion_window() {
                // Don't add lumpy_tokens if the congestion controller is CWND
                // limited.
                self.lumpy_tokens = 1;
            }
        }

        if !self.granularity.is_zero() {
            let room = self
                .sender
                .get_congestion_window()
                .saturating_sub(bytes_in_flight + bytes);
            self.lumpy_tokens = self.lumpy_tokens.min(1 + room / self.mss.max(1));
        }

        self.lumpy_tokens -= 1;
        let floor = match self.ideal_next_packet_send_time {
            ReleaseTime::At(ideal)
                if !self.granularity.is_zero() && self.pacing_limited =>
            {
                let late = sent_time.saturating_duration_since(ideal);
                let credit = self.granularity.saturating_mul(2);
                // A drained flight after a long idle is not a missed timer
                // tick.
                if bytes_in_flight == 0 && late > credit {
                    sent_time
                } else {
                    sent_time - late.min(credit)
                }
            },
            _ => sent_time,
        };
        self.ideal_next_packet_send_time.set_max(floor);
        self.ideal_next_packet_send_time.inc(delay);
        // Stop making up for lost time if underlying sender prevents sending.
        self.pacing_limited = self.sender.can_send(bytes_in_flight + bytes);
    }

    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub fn on_congestion_event(
        &mut self, rtt_updated: bool, prior_in_flight: usize,
        bytes_in_flight: usize, event_time: Instant, acked_packets: &[Acked],
        lost_packets: &[Lost], least_unacked: u64, rtt_stats: &RttStats,
        recovery_stats: &mut RecoveryStats,
    ) {
        let was_window_limited = !self.granularity.is_zero() &&
            !self.pacing_limited &&
            !acked_packets.is_empty() &&
            !self.sender.can_send(prior_in_flight);
        self.sender.on_congestion_event(
            rtt_updated,
            prior_in_flight,
            bytes_in_flight,
            event_time,
            acked_packets,
            lost_packets,
            least_unacked,
            rtt_stats,
            recovery_stats,
        );

        if !self.enabled {
            return;
        }

        if lost_packets.iter().any(|lost| lost.bytes_lost > 0) {
            // Clear any burst tokens when entering recovery.
            self.burst_tokens = 0;
            if !self.granularity.is_zero() {
                self.ideal_next_packet_send_time.set_max(event_time);
                self.lumpy_tokens = 0;
                self.pacing_limited = false;
            }
        } else if prior_in_flight > 0 &&
            bytes_in_flight == 0 &&
            self.initial_burst_size > 0
        {
            // When entering quiescence, replenish burst tokens up to one bulk
            // write without exceeding the current CWND in packets.
            self.burst_tokens = self
                .initial_burst_size
                .min(self.sender.get_congestion_window_in_packets());
            self.ideal_next_packet_send_time = ReleaseTime::Immediate;
        } else if was_window_limited && self.sender.can_send(bytes_in_flight) {
            // An ACK reopening a full window is not an application idle period.
            self.pacing_limited = true;
        }

        if let Some(max_pacing_rate) = self.max_pacing_rate {
            if rtt_updated {
                let max_rate = max_pacing_rate * 1.25f32;
                let max_cwnd =
                    max_rate.to_bytes_per_period(rtt_stats.smoothed_rtt);
                self.sender.limit_cwnd(max_cwnd as usize);
            }
        }
    }

    pub fn on_packet_neutered(&mut self, packet_number: u64) {
        self.sender.on_packet_neutered(packet_number);
    }

    pub fn on_retransmission_timeout(&mut self, packets_retransmitted: bool) {
        self.sender.on_retransmission_timeout(packets_retransmitted)
    }

    pub fn pacing_rate(
        &self, bytes_in_flight: usize, rtt_stats: &RttStats,
    ) -> Bandwidth {
        let sender_rate = self.sender.pacing_rate(bytes_in_flight, rtt_stats);
        match self.max_pacing_rate {
            Some(rate) if self.enabled => rate.min(sender_rate),
            _ => sender_rate,
        }
    }

    pub fn bandwidth_estimate(&self, rtt_stats: &RttStats) -> Bandwidth {
        self.sender.bandwidth_estimate(rtt_stats)
    }

    pub fn max_bandwidth(&self) -> Bandwidth {
        self.sender.max_bandwidth()
    }

    pub fn rtt_persistent_jump_count(&self) -> u64 {
        self.sender.rtt_persistent_jump_count()
    }

    #[cfg(feature = "qlog")]
    pub fn send_rate(&self) -> Option<Bandwidth> {
        self.sender.send_rate()
    }

    #[cfg(feature = "qlog")]
    pub fn ack_rate(&self) -> Option<Bandwidth> {
        self.sender.ack_rate()
    }

    pub fn on_app_limited(&mut self, bytes_in_flight: usize) {
        self.pacing_limited = false;
        self.sender.on_app_limited(bytes_in_flight);
    }

    pub fn update_mss(&mut self, new_mss: usize) {
        self.mss = new_mss;
        self.sender.update_mss(new_mss)
    }

    #[cfg(feature = "qlog")]
    pub fn ssthresh(&self) -> Option<u64> {
        self.sender.ssthresh()
    }

    #[cfg(any(test, feature = "qlog"))]
    pub fn is_app_limited(&self, bytes_in_flight: usize) -> bool {
        !self.is_cwnd_limited(bytes_in_flight)
    }

    #[cfg(any(test, feature = "qlog"))]
    fn is_cwnd_limited(&self, bytes_in_flight: usize) -> bool {
        !self.pacing_limited && self.sender.is_cwnd_limited(bytes_in_flight)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::recovery::gcongestion::BBRv2;
    use crate::Config;

    #[test]
    fn burst_tokens_refill_when_flight_drains_without_loss() {
        const PACKET_SIZE: usize = 1200;

        let now = Instant::now();
        let initial_rtt = Duration::from_millis(100);
        let rtt_stats = RttStats::new(initial_rtt, Duration::from_millis(25));
        let mut cfg = Config::new(crate::PROTOCOL_VERSION).unwrap();
        cfg.set_max_send_udp_payload_size(PACKET_SIZE);
        let sender = GccSender::Bbr2(BBRv2::new(
            20,
            10000,
            PACKET_SIZE,
            initial_rtt,
            None,
        ));
        let mut pacer = Pacer::new(&RecoveryConfig::from_config(&cfg), sender);

        let burst = INITIAL_UNPACED_BURST as u64;
        for pkt_num in 0..burst {
            pacer.on_packet_sent(
                now,
                pkt_num as usize * PACKET_SIZE,
                pkt_num,
                PACKET_SIZE,
                true,
                &rtt_stats,
            );
        }
        assert_eq!(pacer.burst_tokens, 0);

        let lost: Vec<Lost> = (0..burst)
            .map(|packet_number| Lost {
                packet_number,
                bytes_lost: PACKET_SIZE,
            })
            .collect();
        pacer.on_congestion_event(
            false,
            INITIAL_UNPACED_BURST * PACKET_SIZE,
            0,
            now,
            &[],
            &lost,
            burst,
            &rtt_stats,
            &mut RecoveryStats::default(),
        );

        pacer.on_congestion_event(
            false,
            0,
            0,
            now,
            &[],
            &[],
            burst,
            &rtt_stats,
            &mut RecoveryStats::default(),
        );
        assert_eq!(pacer.burst_tokens, 0);

        pacer.on_packet_sent(now, 0, burst, PACKET_SIZE, true, &rtt_stats);
        assert_eq!(pacer.burst_tokens, 0);

        pacer.on_congestion_event(
            false,
            2 * PACKET_SIZE,
            PACKET_SIZE,
            now,
            &[],
            &[],
            burst,
            &rtt_stats,
            &mut RecoveryStats::default(),
        );
        assert_eq!(pacer.burst_tokens, 0);

        pacer.on_congestion_event(
            true,
            PACKET_SIZE,
            0,
            now + initial_rtt,
            &[Acked {
                pkt_num: burst,
                time_sent: now,
            }],
            &[Lost {
                packet_number: burst + 1,
                bytes_lost: 0,
            }],
            burst + 2,
            &rtt_stats,
            &mut RecoveryStats::default(),
        );
        assert_eq!(pacer.burst_tokens, INITIAL_UNPACED_BURST);

        pacer.on_packet_sent(
            now + initial_rtt,
            0,
            burst + 2,
            PACKET_SIZE,
            true,
            &rtt_stats,
        );
        assert_eq!(pacer.burst_tokens, INITIAL_UNPACED_BURST - 1);
    }
}
