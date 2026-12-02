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

/// Fixed-rate sender with one bandwidth-delay product of in-flight data.
#[derive(Debug)]
pub(crate) struct Brutal {
    rate_bytes_per_sec: u64,
    srtt: Duration,
    mss: usize,
}

impl Brutal {
    /// Initializes the fixed bit rate and the path's starting RTT and MSS.
    pub(super) fn new(bps: u64, srtt: Duration, mss: usize) -> Self {
        Self {
            rate_bytes_per_sec: (bps / 8).max(1),
            srtt,
            mss: mss.max(1),
        }
    }
}

impl CongestionControl for Brutal {
    #[cfg(feature = "qlog")]
    fn state_str(&self) -> &'static str {
        "brutal"
    }

    fn get_congestion_window(&self) -> usize {
        let bdp = u128::from(self.rate_bytes_per_sec)
            .saturating_mul(self.srtt.as_micros()) /
            1_000_000;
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
        &mut self, _: Instant, _: usize, _: u64, _: usize, _: bool,
    ) {
    }

    fn on_congestion_event(
        &mut self, _: bool, _: usize, _: usize, _: Instant, _: &[Acked],
        _: &[Lost], _: u64, rtt_stats: &RttStats, _: &mut RecoveryStats,
    ) {
        if !rtt_stats.smoothed_rtt.is_zero() {
            self.srtt = rtt_stats.smoothed_rtt;
        }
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
        Bandwidth::from_bytes_per_second(self.rate_bytes_per_sec)
    }

    fn update_mss(&mut self, new_mss: usize) {
        self.mss = new_mss.max(1);
    }
}
