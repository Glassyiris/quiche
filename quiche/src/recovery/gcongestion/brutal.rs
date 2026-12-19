// Copyright (C) 2026, The quiche-honk authors.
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

use super::Acked;
use super::Bandwidth;
use super::CongestionControl;
use super::Lost;
use super::RecoveryStats;
use super::RttStats;

const SAMPLE_SECONDS: usize = 5;
const MIN_SAMPLES: u64 = 50;
const PACKET_WORDS: usize = 512;
const MAX_RATE_BYTES_PER_SEC: u64 = u64::MAX / 8;

#[derive(Clone, Copy, Debug, Default)]
struct PacketWord {
    tag: u64,
    bits: u64,
    expires_at: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct Outcomes {
    acked: u64,
    lost: u64,
}

#[derive(Clone, Debug, Default)]
struct Delivery {
    epoch: Option<Instant>,
    second: u64,
    buckets: [Outcomes; SAMPLE_SECONDS],
    sent: Option<Box<[PacketWord]>>,
}

impl Delivery {
    fn advance(&mut self, now: Instant) -> bool {
        let epoch = *self.epoch.get_or_insert(now);
        let second = now.saturating_duration_since(epoch).as_secs();
        if second <= self.second {
            return false;
        }
        if second - self.second >= SAMPLE_SECONDS as u64 {
            self.buckets.fill(Outcomes::default());
        } else {
            for s in self.second + 1..=second {
                self.buckets[s as usize % SAMPLE_SECONDS] = Outcomes::default();
            }
        }
        self.second = second;
        true
    }

    fn sent(&mut self, pn: u64, rtt: Duration) {
        let words = self.sent.get_or_insert_with(|| {
            vec![PacketWord::default(); PACKET_WORDS].into_boxed_slice()
        });
        let tag = pn / u64::BITS as u64;
        let word = &mut words[tag as usize % PACKET_WORDS];
        if word.tag != tag || word.bits == 0 {
            if word.bits != 0 && self.second < word.expires_at {
                return;
            }
            *word = PacketWord {
                tag,
                bits: 0,
                expires_at: self.second.saturating_add(
                    rtt.as_secs()
                        .saturating_mul(4)
                        .max(SAMPLE_SECONDS as u64)
                        .saturating_add(1),
                ),
            };
        }
        word.bits |= 1 << (pn % u64::BITS as u64);
    }

    fn neuter(&mut self, pn: u64) {
        let Some(words) = &mut self.sent else { return };
        let tag = pn / u64::BITS as u64;
        let word = &mut words[tag as usize % PACKET_WORDS];
        let bit = 1 << (pn % u64::BITS as u64);
        if word.tag == tag {
            word.bits &= !bit;
        }
    }

    fn record(&mut self, now: Instant, pn: u64, acked: bool) {
        let Some(words) = &mut self.sent else { return };
        let tag = pn / u64::BITS as u64;
        let word = &mut words[tag as usize % PACKET_WORDS];
        let bit = 1 << (pn % u64::BITS as u64);
        if word.tag != tag || word.bits & bit == 0 {
            return;
        }
        word.bits &= !bit;
        self.advance(now);
        let counts = &mut self.buckets[self.second as usize % SAMPLE_SECONDS];
        if acked {
            counts.acked += 1;
        } else {
            counts.lost += 1;
        }
    }

    fn pacing_rate(&self, base: u64) -> u64 {
        let (acked, total) =
            self.buckets
                .iter()
                .fold((0u64, 0u64), |(acked, total), slot| {
                    (acked + slot.acked, total + slot.acked + slot.lost)
                });
        if total < MIN_SAMPLES || acked == total {
            return base;
        }
        let base = u128::from(base);
        let total = u128::from(total);
        let acked = u128::from(acked);
        // Scale up by 1 / max(ack_rate, 0.8), capping compensation at +25%
        // and within the Bandwidth u64 bit-rate representation.
        (base * 5 * total / (5 * acked).max(4 * total))
            .min(u128::from(MAX_RATE_BYTES_PER_SEC)) as u64
    }
}

/// Hysteria2 Brutal sender, paced at the configured rate divided by the recent
/// ACK ratio (floored at 0.8, up to +25%), with a two-BDP window floored at 10
/// MSS.
#[derive(Debug)]
pub(crate) struct Brutal {
    base_rate_bytes_per_sec: u64,
    adjusted_rate_bytes_per_sec: Option<u64>,
    srtt: Duration,
    mss: usize,
    delivery: Delivery,
}

impl Brutal {
    pub(super) fn new(bps: u64, srtt: Duration, mss: usize) -> Self {
        Self::from_bytes_per_sec((bps / 8).max(1), srtt, mss)
    }

    pub(super) fn from_bytes_per_sec(
        bytes_per_sec: u64, srtt: Duration, mss: usize,
    ) -> Self {
        Self {
            base_rate_bytes_per_sec: bytes_per_sec
                .clamp(1, MAX_RATE_BYTES_PER_SEC),
            adjusted_rate_bytes_per_sec: None,
            srtt,
            mss: mss.max(1),
            delivery: Delivery::default(),
        }
    }

    pub(super) fn pacing_rate_bytes_per_sec(&self) -> u64 {
        self.adjusted_rate_bytes_per_sec
            .unwrap_or(self.base_rate_bytes_per_sec)
    }

    fn refresh_rate(&mut self) {
        self.adjusted_rate_bytes_per_sec =
            Some(self.delivery.pacing_rate(self.base_rate_bytes_per_sec));
    }
}

impl CongestionControl for Brutal {
    #[cfg(feature = "qlog")]
    fn state_str(&self) -> &'static str {
        "brutal"
    }

    fn get_congestion_window(&self) -> usize {
        let bdp = u128::from(self.pacing_rate_bytes_per_sec())
            .saturating_mul(self.srtt.as_micros())
            .saturating_mul(2)
            / 1_000_000;
        (bdp.min(usize::MAX as u128) as usize)
            .max(10_usize.saturating_mul(self.mss))
    }

    fn get_congestion_window_in_packets(&self) -> usize {
        (self.get_congestion_window() / self.mss).max(10)
    }

    fn can_send(&self, bytes_in_flight: usize) -> bool {
        bytes_in_flight < self.get_congestion_window()
    }

    fn on_packet_sent(
        &mut self, sent_time: Instant, _: usize, packet_number: u64,
        bytes: usize, is_retransmissible: bool,
    ) {
        if self.delivery.advance(sent_time) {
            self.refresh_rate();
        }
        if is_retransmissible && bytes <= self.mss {
            self.delivery.sent(packet_number, self.srtt);
        }
    }

    fn on_packet_neutered(&mut self, packet_number: u64) {
        self.delivery.neuter(packet_number);
    }

    fn on_congestion_event(
        &mut self, _: bool, _: usize, _: usize, event_time: Instant,
        acked_packets: &[Acked], lost_packets: &[Lost], _: u64,
        rtt_stats: &RttStats, _: &mut RecoveryStats,
    ) {
        if !rtt_stats.smoothed_rtt.is_zero() {
            self.srtt = rtt_stats.smoothed_rtt;
        }
        self.delivery.advance(event_time);
        for acked in acked_packets {
            self.delivery.record(event_time, acked.pkt_num, true);
        }
        for lost in lost_packets {
            self.delivery.record(event_time, lost.packet_number, false);
        }
        self.refresh_rate();
    }

    fn on_retransmission_timeout(&mut self, _: bool) {}

    fn on_connection_migration(&mut self) {}

    fn is_in_recovery(&self) -> bool {
        false
    }

    fn is_cwnd_limited(&self, bytes_in_flight: usize) -> bool {
        !self.can_send(bytes_in_flight)
    }

    fn pacing_rate(&self, _: usize, _: &RttStats) -> Bandwidth {
        self.max_bandwidth()
    }

    fn bandwidth_estimate(&self, _: &RttStats) -> Bandwidth {
        self.max_bandwidth()
    }

    fn max_bandwidth(&self) -> Bandwidth {
        Bandwidth::from_bytes_per_second(self.pacing_rate_bytes_per_sec())
    }

    fn update_mss(&mut self, new_mss: usize) {
        self.mss = new_mss.max(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bdp_divides_before_usize_clamp() {
        let brutal = Brutal::from_bytes_per_sec(
            1_000_000_000_000_000,
            Duration::from_secs(1),
            1200,
        );
        assert_eq!(
            brutal.get_congestion_window(),
            usize::try_from(2_000_000_000_000_000u64).unwrap_or(usize::MAX)
        );
    }

    #[test]
    fn delivery_requires_fifty_samples_and_expires_after_five_seconds() {
        let now = Instant::now();
        let mut delivery = Delivery::default();
        delivery.advance(now);
        for pn in 0..49 {
            delivery.sent(pn, Duration::from_millis(20));
            delivery.record(now, pn, pn < 45);
        }
        assert_eq!(delivery.pacing_rate(1000), 1000);
        delivery.sent(49, Duration::from_millis(20));
        delivery.record(now, 49, false);
        assert_eq!(delivery.pacing_rate(1000), 1111);
        delivery.advance(now + Duration::from_secs(5));
        assert_eq!(delivery.pacing_rate(1000), 1000);
    }

    #[test]
    fn pacer_caps_loss_compensation_and_excludes_untracked_packets() {
        let now = Instant::now();
        let rtt_stats = RttStats::new(Duration::from_millis(100), Duration::ZERO);
        let mut stats = RecoveryStats::default();
        let mut cc =
            Brutal::from_bytes_per_sec(1000, Duration::from_millis(100), 1200);
        let acked: Vec<Acked> = (0..50)
            .map(|pn| {
                cc.on_packet_sent(now, 0, pn, 1200, true);
                Acked {
                    pkt_num: pn,
                    time_sent: now,
                }
            })
            .collect();
        cc.on_congestion_event(
            false,
            0,
            0,
            now,
            &acked,
            &[],
            50,
            &rtt_stats,
            &mut stats,
        );
        // Oversized PMTUD probe and non-retransmissible packet are not tracked;
        // neutered packet is removed from tracking.
        cc.on_packet_sent(now, 0, 50, 1252, true);
        cc.on_packet_sent(now, 0, 51, 1200, false);
        cc.on_packet_sent(now, 0, 52, 1200, true);
        cc.on_packet_neutered(52);
        let ignored_lost = [0, 50, 51, 52, 53].map(|pn| Lost {
            packet_number: pn,
            bytes_lost: 1200,
        });
        cc.on_congestion_event(
            false,
            0,
            0,
            now,
            &[],
            &ignored_lost,
            54,
            &rtt_stats,
            &mut stats,
        );
        assert_eq!(cc.pacing_rate_bytes_per_sec(), 1000);

        let lost: Vec<Lost> = (54..79)
            .map(|pn| {
                cc.on_packet_sent(now, 0, pn, 1200, true);
                Lost {
                    packet_number: pn,
                    bytes_lost: 1200,
                }
            })
            .collect();
        cc.on_congestion_event(
            false,
            0,
            0,
            now,
            &[],
            &lost,
            79,
            &rtt_stats,
            &mut stats,
        );
        assert_eq!(cc.pacing_rate_bytes_per_sec(), 1250);
        assert_eq!(cc.max_bandwidth().to_bits_per_second(), 10_000);
    }

    #[test]
    fn bounded_tracking_keeps_outstanding_feedback_across_ring_wrap() {
        let now = Instant::now();
        let rtt = Duration::from_millis(400);
        let mut delivery = Delivery::default();
        delivery.advance(now);
        let capacity = PACKET_WORDS as u64 * u64::BITS as u64;
        for pn in 0..capacity + 50 {
            delivery.sent(pn, rtt);
        }
        for pn in 0..50 {
            delivery.record(now + rtt, pn, pn < 40);
        }
        assert_eq!(delivery.pacing_rate(1000), 1250);
    }

    #[test]
    fn oversized_and_compensated_rates_clamp_consistently() {
        let now = Instant::now();
        let rtt_stats = RttStats::new(Duration::from_millis(100), Duration::ZERO);
        let mut stats = RecoveryStats::default();

        let oversized =
            Brutal::from_bytes_per_sec(u64::MAX, Duration::from_secs(1), 1200);
        assert_eq!(oversized.pacing_rate_bytes_per_sec(), MAX_RATE_BYTES_PER_SEC);
        assert_eq!(
            oversized.max_bandwidth().to_bytes_per_second(),
            MAX_RATE_BYTES_PER_SEC
        );

        let mut near_max = Brutal::from_bytes_per_sec(
            MAX_RATE_BYTES_PER_SEC - 10,
            Duration::from_millis(100),
            1200,
        );
        let lost: Vec<Lost> = (0..50)
            .map(|pn| {
                near_max.on_packet_sent(now, 0, pn, 1200, true);
                Lost {
                    packet_number: pn,
                    bytes_lost: 1200,
                }
            })
            .collect();
        near_max.on_congestion_event(
            false, 0, 0, now, &[], &lost, 50, &rtt_stats, &mut stats,
        );
        assert_eq!(near_max.pacing_rate_bytes_per_sec(), MAX_RATE_BYTES_PER_SEC);
        assert_eq!(
            near_max.max_bandwidth().to_bytes_per_second(),
            MAX_RATE_BYTES_PER_SEC
        );
    }
}
