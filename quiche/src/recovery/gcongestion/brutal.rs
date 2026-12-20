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
const MAX_RATE_BYTES_PER_SEC: u64 = u64::MAX / 8;

#[derive(Clone, Copy, Debug, Default)]
struct Outcomes {
    acked: u64,
    lost: u64,
}

#[derive(Debug, Default)]
struct Delivery {
    epoch: Option<Instant>,
    second: u64,
    buckets: [Outcomes; SAMPLE_SECONDS],
}

impl Delivery {
    fn bucket_index(second: u64) -> usize {
        (second % SAMPLE_SECONDS as u64) as usize
    }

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
                self.buckets[Self::bucket_index(s)] = Outcomes::default();
            }
        }
        self.second = second;
        true
    }

    fn record_event(
        &mut self, now: Instant, min_pn: Option<u64>, acked_packets: &[Acked],
        lost_packets: &[Lost],
    ) -> bool {
        let advanced = self.advance(now);
        let Some(min_pn) = min_pn else {
            return advanced;
        };
        let acked = acked_packets
            .iter()
            .filter(|p| p.is_retransmissible && p.pkt_num >= min_pn)
            .count() as u64;
        let lost = lost_packets
            .iter()
            .filter(|p| p.is_retransmissible && p.packet_number >= min_pn)
            .count() as u64;
        if acked == 0 && lost == 0 {
            return advanced;
        }
        let counts = &mut self.buckets[Self::bucket_index(self.second)];
        counts.acked += acked;
        counts.lost += lost;
        true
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
    pacing_rate_bytes_per_sec: u64,
    srtt: Duration,
    mss: usize,
    cwnd: usize,
    first_pn: Option<u64>,
    delivery: Delivery,
}

impl Brutal {
    pub(super) fn from_bytes_per_sec(
        bytes_per_sec: u64, srtt: Duration, mss: usize,
    ) -> Self {
        let base_rate_bytes_per_sec =
            bytes_per_sec.clamp(1, MAX_RATE_BYTES_PER_SEC);
        let mss = mss.max(1);
        Self {
            base_rate_bytes_per_sec,
            pacing_rate_bytes_per_sec: base_rate_bytes_per_sec,
            srtt,
            mss,
            cwnd: Self::compute_cwnd(base_rate_bytes_per_sec, srtt, mss),
            first_pn: None,
            delivery: Delivery::default(),
        }
    }

    fn compute_cwnd(
        rate_bytes_per_sec: u64, srtt: Duration, mss: usize,
    ) -> usize {
        let bdp = Bandwidth::from_bytes_per_second(rate_bytes_per_sec)
            .to_bytes_per_period(srtt.saturating_mul(2));
        usize::try_from(bdp)
            .unwrap_or(usize::MAX)
            .max(10_usize.saturating_mul(mss))
    }

    fn refresh_rate(&mut self) -> bool {
        let rate = self.delivery.pacing_rate(self.base_rate_bytes_per_sec);
        if rate == self.pacing_rate_bytes_per_sec {
            return false;
        }
        self.pacing_rate_bytes_per_sec = rate;
        true
    }

    fn refresh_cwnd(&mut self) {
        self.cwnd = Self::compute_cwnd(
            self.pacing_rate_bytes_per_sec,
            self.srtt,
            self.mss,
        );
    }
}

impl CongestionControl for Brutal {
    #[cfg(feature = "qlog")]
    fn state_str(&self) -> &'static str {
        "brutal"
    }

    fn get_congestion_window(&self) -> usize {
        self.cwnd
    }

    fn get_congestion_window_in_packets(&self) -> usize {
        (self.cwnd / self.mss).max(10)
    }

    fn can_send(&self, bytes_in_flight: usize) -> bool {
        bytes_in_flight < self.cwnd
    }

    fn on_packet_sent(
        &mut self, sent_time: Instant, _: usize, packet_number: u64, _: usize,
        is_retransmissible: bool,
    ) {
        if self.delivery.advance(sent_time) && self.refresh_rate() {
            self.refresh_cwnd();
        }
        if is_retransmissible {
            self.first_pn.get_or_insert(packet_number);
        }
    }

    fn on_congestion_event(
        &mut self, _: bool, _: usize, _: usize, event_time: Instant,
        acked_packets: &[Acked], lost_packets: &[Lost], _: u64,
        rtt_stats: &RttStats, _: &mut RecoveryStats,
    ) {
        let srtt_changed = !rtt_stats.smoothed_rtt.is_zero() &&
            rtt_stats.smoothed_rtt != self.srtt;
        if srtt_changed {
            self.srtt = rtt_stats.smoothed_rtt;
        }
        let rate_changed = self.delivery.record_event(
            event_time,
            self.first_pn,
            acked_packets,
            lost_packets,
        ) && self.refresh_rate();
        if srtt_changed || rate_changed {
            self.refresh_cwnd();
        }
    }

    fn on_retransmission_timeout(&mut self, _: bool) {}

    fn on_connection_migration(&mut self) {}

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
        Bandwidth::from_bytes_per_second(self.pacing_rate_bytes_per_sec)
    }

    fn update_mss(&mut self, new_mss: usize) {
        let mss = new_mss.max(1);
        if mss != self.mss {
            self.mss = mss;
            self.refresh_cwnd();
        }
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
        let acked: Vec<Acked> = (0..45)
            .map(|pkt_num| Acked {
                pkt_num,
                time_sent: now,
                is_retransmissible: true,
            })
            .collect();
        let lost: Vec<Lost> = (45..49)
            .map(|packet_number| Lost {
                packet_number,
                bytes_lost: 1200,
                is_retransmissible: true,
            })
            .collect();
        delivery.record_event(now, Some(0), &acked, &lost);
        assert_eq!(delivery.pacing_rate(1000), 1000);
        delivery.record_event(now, Some(0), &[], &[Lost {
            packet_number: 49,
            bytes_lost: 1200,
            is_retransmissible: true,
        }]);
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
        let acked: Vec<Acked> = (10..60)
            .map(|pn| {
                cc.on_packet_sent(now, 0, pn, 1200, true);
                Acked {
                    pkt_num: pn,
                    time_sent: now,
                    is_retransmissible: true,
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
            60,
            &rtt_stats,
            &mut stats,
        );
        // Pre-switch packet numbers and non-retransmissible packets are
        // excluded from Brutal's loss window.
        let ignored_lost = [
            Lost {
                packet_number: 5,
                bytes_lost: 1200,
                is_retransmissible: true,
            },
            Lost {
                packet_number: 60,
                bytes_lost: 1252,
                is_retransmissible: false,
            },
            Lost {
                packet_number: 61,
                bytes_lost: 1200,
                is_retransmissible: false,
            },
        ];
        cc.on_congestion_event(
            false,
            0,
            0,
            now,
            &[],
            &ignored_lost,
            62,
            &rtt_stats,
            &mut stats,
        );
        assert_eq!(cc.max_bandwidth().to_bytes_per_second(), 1000);

        let lost: Vec<Lost> = (62..87)
            .map(|pn| {
                cc.on_packet_sent(now, 0, pn, 1200, true);
                Lost {
                    packet_number: pn,
                    bytes_lost: 1200,
                    is_retransmissible: true,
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
            87,
            &rtt_stats,
            &mut stats,
        );
        assert_eq!(cc.max_bandwidth().to_bytes_per_second(), 1250);
        assert_eq!(cc.max_bandwidth().to_bits_per_second(), 10_000);
    }

    #[test]
    fn bounded_tracking_keeps_outstanding_feedback_across_ring_wrap() {
        let now = Instant::now();
        let rtt = Duration::from_millis(400);
        let mut delivery = Delivery::default();
        let acked: Vec<Acked> = (0..40)
            .map(|pkt_num| Acked {
                pkt_num,
                time_sent: now,
                is_retransmissible: true,
            })
            .collect();
        let lost: Vec<Lost> = (40..50)
            .map(|packet_number| Lost {
                packet_number,
                bytes_lost: 1200,
                is_retransmissible: true,
            })
            .collect();
        delivery.record_event(now + rtt, Some(0), &acked, &lost);
        assert_eq!(delivery.pacing_rate(1000), 1250);
    }

    #[test]
    fn oversized_and_compensated_rates_clamp_consistently() {
        let now = Instant::now();
        let rtt_stats = RttStats::new(Duration::from_millis(100), Duration::ZERO);
        let mut stats = RecoveryStats::default();

        let oversized =
            Brutal::from_bytes_per_sec(u64::MAX, Duration::from_secs(1), 1200);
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
                    is_retransmissible: true,
                }
            })
            .collect();
        near_max.on_congestion_event(
            false,
            0,
            0,
            now,
            &[],
            &lost,
            50,
            &rtt_stats,
            &mut stats,
        );
        assert_eq!(
            near_max.max_bandwidth().to_bytes_per_second(),
            MAX_RATE_BYTES_PER_SEC
        );
    }
}
