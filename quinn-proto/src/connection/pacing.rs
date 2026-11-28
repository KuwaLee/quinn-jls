//! Pacing of packet transmissions.

use crate::{Duration, Instant};

use tracing::warn;

/// A simple token-bucket pacer
///
/// The pacer's capacity is derived on a fraction of the congestion window
/// which can be sent in regular intervals
/// Once the bucket is empty, further transmission is blocked.
/// The bucket refills at a rate slightly faster
/// than one congestion window per RTT, as recommended in
/// <https://tools.ietf.org/html/draft-ietf-quic-recovery-34#section-7.7>
///
/// When the congestion controller sets a pacing rate
/// ([`Controller::pacing_rate`](crate::congestion::Controller::pacing_rate)), the bucket instead
/// refills at exactly that rate; see [`Pacer::delay_at_rate`].
pub(super) struct Pacer {
    capacity: u64,
    last_window: u64,
    last_mtu: u16,
    /// Rate given to [`Pacer::delay_at_rate`] that `capacity` was derived from, if any
    last_rate: Option<u64>,
    tokens: u64,
    /// Billionths of a byte earned by [`Pacer::delay_at_rate`] but not yet added to `tokens`
    token_fraction: u64,
    max_bytes_per_second: Option<u64>,
    prev: Instant,
}

impl Pacer {
    /// Obtains a new [`Pacer`].
    pub(super) fn new(
        smoothed_rtt: Duration,
        window: u64,
        mtu: u16,
        max_bytes_per_second: Option<u64>,
        now: Instant,
    ) -> Self {
        let window = rate_limited_window(smoothed_rtt, window, max_bytes_per_second);
        let capacity = optimal_capacity(smoothed_rtt, window, mtu);
        Self {
            capacity,
            last_window: window,
            last_mtu: mtu,
            last_rate: None,
            tokens: capacity,
            token_fraction: 0,
            max_bytes_per_second,
            prev: now,
        }
    }

    /// Obtains the `max_bytes_per_second` used when this [`Pacer`] was constructed.
    pub(crate) fn max_bytes_per_second(&self) -> Option<u64> {
        self.max_bytes_per_second
    }

    /// Record that a packet has been transmitted.
    pub(super) fn on_transmit(&mut self, packet_length: u16) {
        self.tokens = self.tokens.saturating_sub(packet_length.into())
    }

    /// Return how long we need to wait before sending `bytes_to_send`
    ///
    /// If we can send a packet right away, this returns `None`. Otherwise, returns `Some(d)`,
    /// where `d` is the time before this function should be called again.
    ///
    /// The 5/4 ratio used here comes from the suggestion that N = 1.25 in the draft IETF RFC for
    /// QUIC.
    pub(super) fn delay(
        &mut self,
        smoothed_rtt: Duration,
        bytes_to_send: u64,
        mtu: u16,
        window: u64,
        now: Instant,
    ) -> Option<Instant> {
        debug_assert_ne!(
            window, 0,
            "zero-sized congestion control window is nonsense"
        );

        let window = rate_limited_window(smoothed_rtt, window, self.max_bytes_per_second);
        if window != self.last_window || mtu != self.last_mtu || self.last_rate.is_some() {
            self.capacity = optimal_capacity(smoothed_rtt, window, mtu);

            // Clamp the tokens
            self.tokens = self.capacity.min(self.tokens);
            self.last_window = window;
            self.last_mtu = mtu;
            self.last_rate = None;
            self.token_fraction = 0;
        }

        // if we can already send a packet, there is no need for delay
        if self.tokens >= bytes_to_send {
            return None;
        }

        // we disable pacing for extremely large windows
        if window > u64::from(u32::MAX) {
            return None;
        }

        let window = window as u32;

        let time_elapsed = now.checked_duration_since(self.prev).unwrap_or_else(|| {
            warn!("received a timestamp early than a previous recorded time, ignoring");
            Default::default()
        });

        if smoothed_rtt.as_nanos() == 0 {
            return None;
        }

        let elapsed_rtts = time_elapsed.as_secs_f64() / smoothed_rtt.as_secs_f64();
        let new_tokens = (window as f64 * 1.25 * elapsed_rtts).round() as u64;
        self.tokens = self.tokens.saturating_add(new_tokens).min(self.capacity);

        // In the unlikely event that we're getting polled faster than tokens are generated, ensure
        // that `elapsed_rtts` can grow until we make progress.
        if new_tokens > 0 {
            self.prev = now;
        }

        // if we can already send a packet, there is no need for delay
        if self.tokens >= bytes_to_send {
            return None;
        }

        let unscaled_delay = smoothed_rtt
            .checked_mul((bytes_to_send.max(self.capacity) - self.tokens) as _)
            .unwrap_or(Duration::MAX)
            / window;

        // divisions come before multiplications to prevent overflow
        // this is the time at which the pacing window becomes empty
        Some(now + (unscaled_delay / 5) * 4)
    }

    /// Return how long we need to wait before sending `bytes_to_send` at `rate` bytes per second
    ///
    /// Used instead of [`Pacer::delay`] when the congestion controller sets the pacing rate. The
    /// bucket refills at exactly `rate` (capped by `max_bytes_per_second`), holds
    /// [`RATE_BURST_INTERVAL`] worth of traffic but at least [`MIN_BURST_SIZE`] datagrams, and
    /// waits at least [`MIN_RATE_PACING_DELAY`] once empty. The bucket holds several times the
    /// minimum wait, so a timer that fires late by a few milliseconds does not lower the rate.
    ///
    /// Like [`Pacer::delay`], returns `None` if a packet can be sent right away, and otherwise the
    /// time at which this function should be called again.
    pub(super) fn delay_at_rate(
        &mut self,
        rate: u64,
        bytes_to_send: u64,
        mtu: u16,
        now: Instant,
    ) -> Option<Instant> {
        let rate = self
            .max_bytes_per_second
            .map_or(rate, |max| rate.min(max))
            .max(1);
        if self.last_rate.is_none() {
            // `prev` and `token_fraction` were left by the window-based pacer.
            self.token_fraction = 0;
        }
        if self.last_rate != Some(rate) || mtu != self.last_mtu {
            self.capacity = rate_capacity(rate, mtu);
            self.tokens = self.capacity.min(self.tokens);
            self.last_rate = Some(rate);
            self.last_mtu = mtu;
        }

        // Refill on every call, so idle time never adds more than `capacity` to a burst. Fractions
        // of a byte carry over to the next refill, so the bucket fills at exactly `rate`.
        match now.checked_duration_since(self.prev) {
            Some(time_elapsed) => {
                self.prev = now;
                let earned = u128::from(rate)
                    .saturating_mul(time_elapsed.as_nanos())
                    .saturating_add(u128::from(self.token_fraction));
                let tokens = u128::from(self.tokens) + earned / NANOS_PER_SECOND;
                if tokens >= u128::from(self.capacity) {
                    self.tokens = self.capacity;
                    self.token_fraction = 0;
                } else {
                    self.tokens = tokens as u64;
                    self.token_fraction = (earned % NANOS_PER_SECOND) as u64;
                }
            }
            // Keep `prev`, so the time until then is not credited twice.
            None => warn!("received a timestamp early than a previous recorded time, ignoring"),
        }

        let bytes_to_send = bytes_to_send.min(self.capacity);
        if self.tokens >= bytes_to_send {
            return None;
        }

        let missing = u128::from(bytes_to_send - self.tokens);
        let wait = (missing * NANOS_PER_SECOND).div_ceil(u128::from(rate));
        let wait = Duration::from_nanos(u64::try_from(wait).unwrap_or(u64::MAX));
        Some(now + wait.max(MIN_RATE_PACING_DELAY))
    }
}

/// Calculates a pacer capacity for a certain window and RTT
///
/// The goal is to emit a burst (of size `capacity`) in timer intervals
/// which compromise between
/// - ideally distributing datagrams over time
/// - constantly waking up the connection to produce additional datagrams
///
/// Too short burst intervals means we will never meet them since the timer
/// accuracy in user-space is not high enough. If we miss the interval by more
/// than 25%, we will lose that part of the congestion window since no additional
/// tokens for the extra-elapsed time can be stored.
///
/// Too long burst intervals make pacing less effective.
fn optimal_capacity(smoothed_rtt: Duration, window: u64, mtu: u16) -> u64 {
    let rtt = smoothed_rtt.as_nanos().max(1);
    let mtu = u64::from(mtu);

    let target_capacity = ((window as u128 * TARGET_BURST_INTERVAL.as_nanos()) / rtt) as u64;
    // Never restrict capacity below one MTU.
    let max_capacity = Ord::max(
        ((window as u128 * MAX_BURST_INTERVAL.as_nanos()) / rtt) as u64,
        mtu,
    );

    // Batch the greater of `TARGET_BURST_INTERVAL` or `MIN_BURST_SIZE` worth of traffic at a
    // time. To avoid inducing excessive latency, limit that result to at most `MAX_BURST_INTERVAL`
    // worth of traffic.
    Ord::min(
        max_capacity,
        target_capacity.clamp(MIN_BURST_SIZE * mtu, MAX_BURST_SIZE * mtu),
    )
}

/// Calculates a pacer capacity for a rate set by the congestion controller
///
/// Holds [`RATE_BURST_INTERVAL`] worth of traffic, but at least [`MIN_BURST_SIZE`] datagrams.
fn rate_capacity(rate: u64, mtu: u16) -> u64 {
    let burst = u128::from(rate) * RATE_BURST_INTERVAL.as_nanos() / NANOS_PER_SECOND;
    let burst = u64::try_from(burst).unwrap_or(u64::MAX);
    Ord::max(burst, MIN_BURST_SIZE * u64::from(mtu))
}

/// Clamps the window to limit the sending rate to `max_bytes_per_second`.
///
/// If `max_bytes_per_second` is `None`, the original window is returned.
fn rate_limited_window(
    smoothed_rtt: Duration,
    window: u64,
    max_bytes_per_second: Option<u64>,
) -> u64 {
    let Some(max_bytes_per_second) = max_bytes_per_second else {
        return window;
    };

    let rate_window = max_bytes_per_second as f64 * smoothed_rtt.as_secs_f64();

    // the pacer refills tokens at x1.25 speed, so we shrink the window to cancel out the speedup
    // (otherwise the actual sending rate could be higher than `max_bytes_per_second`)
    let adjusted_rate_window = (rate_window / 1.25).round();

    Ord::min(window, Ord::max(adjusted_rate_window as u64, 1))
}

/// Period of traffic to batch together on a reasonably fast connection
const TARGET_BURST_INTERVAL: Duration = Duration::from_millis(2);

/// Maximum period of traffic to batch together on a slow connection
///
/// Takes precedence over [`MIN_BURST_SIZE`].
const MAX_BURST_INTERVAL: Duration = Duration::from_millis(10);

/// Minimum number of datagrams to batch together, so long as we won't have to wait for more than
/// [`MAX_BURST_INTERVAL`]
const MIN_BURST_SIZE: u64 = 10;

/// Creating 256 packets took 1ms in a benchmark, so larger bursts don't make sense.
const MAX_BURST_SIZE: u64 = 256;

/// Period of traffic the bucket holds when the congestion controller sets the rate
const RATE_BURST_INTERVAL: Duration = Duration::from_millis(4);

/// Minimum wait once the bucket is empty, when the congestion controller sets the rate
///
/// Batches about this much traffic per wakeup at high rates.
const MIN_RATE_PACING_DELAY: Duration = Duration::from_millis(1);

const NANOS_PER_SECOND: u128 = 1_000_000_000;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn does_not_panic_on_bad_instant() {
        let old_instant = Instant::now();
        let new_instant = old_instant + Duration::from_micros(15);
        let rtt = Duration::from_micros(400);

        assert!(
            Pacer::new(rtt, 30000, 1500, None, new_instant)
                .delay(Duration::from_micros(0), 0, 1500, 1, old_instant)
                .is_none()
        );
        assert!(
            Pacer::new(rtt, 30000, 1500, None, new_instant)
                .delay(Duration::from_micros(0), 1600, 1500, 1, old_instant)
                .is_none()
        );
        assert!(
            Pacer::new(rtt, 30000, 1500, None, new_instant)
                .delay(Duration::from_micros(0), 1500, 1500, 3000, old_instant)
                .is_none()
        );
    }

    #[test]
    fn derives_initial_capacity() {
        let window = 2_000_000;
        let mtu = 1500;
        let rtt = Duration::from_millis(50);
        let now = Instant::now();

        let pacer = Pacer::new(rtt, window, mtu, None, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 * TARGET_BURST_INTERVAL.as_nanos() / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, pacer.capacity);

        let pacer = Pacer::new(Duration::from_millis(0), window, mtu, None, now);
        assert_eq!(pacer.capacity, MAX_BURST_SIZE * mtu as u64);
        assert_eq!(pacer.tokens, pacer.capacity);

        let pacer = Pacer::new(rtt, 1, mtu, None, now);
        assert_eq!(pacer.capacity, mtu as u64);
        assert_eq!(pacer.tokens, pacer.capacity);
    }

    #[test]
    fn adjusts_capacity() {
        let window = 2_000_000;
        let mtu = 1500;
        let rtt = Duration::from_millis(50);
        let now = Instant::now();

        let mut pacer = Pacer::new(rtt, window, mtu, None, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 * TARGET_BURST_INTERVAL.as_nanos() / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, pacer.capacity);
        let initial_tokens = pacer.tokens;

        pacer.delay(rtt, mtu as u64, mtu, window * 2, now);
        assert_eq!(
            pacer.capacity,
            (2 * window as u128 * TARGET_BURST_INTERVAL.as_nanos() / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, initial_tokens);

        pacer.delay(rtt, mtu as u64, mtu, window / 2, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 / 2 * TARGET_BURST_INTERVAL.as_nanos() / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, initial_tokens / 2);

        pacer.delay(rtt, mtu as u64, mtu * 2, window, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 * TARGET_BURST_INTERVAL.as_nanos() / rtt.as_nanos()) as u64
        );

        pacer.delay(rtt, mtu as u64, 20_000, window, now);
        assert_eq!(pacer.capacity, 20_000_u64 * MIN_BURST_SIZE);
    }

    #[test]
    fn computes_pause_correctly() {
        let window = 2_000_000u64;
        let mtu = 1000;
        let rtt = Duration::from_millis(50);
        let old_instant = Instant::now();

        let mut pacer = Pacer::new(rtt, window, mtu, None, old_instant);
        let packet_capacity = pacer.capacity / mtu as u64;

        for _ in 0..packet_capacity {
            assert_eq!(
                pacer.delay(rtt, mtu as u64, mtu, window, old_instant),
                None,
                "When capacity is available packets should be sent immediately"
            );

            pacer.on_transmit(mtu);
        }

        let pace_duration = Duration::from_nanos((TARGET_BURST_INTERVAL.as_nanos() * 4 / 5) as u64);

        let actual_delay = pacer
            .delay(rtt, mtu as u64, mtu, window, old_instant)
            .expect("Send must be delayed")
            .duration_since(old_instant);

        let diff = actual_delay.abs_diff(pace_duration);

        // Allow up to 2ns difference due to rounding
        assert!(
            diff < Duration::from_nanos(2),
            "expected ≈ {pace_duration:?}, got {actual_delay:?} (diff {diff:?})"
        );
        // Refill half of the tokens
        assert_eq!(
            pacer.delay(
                rtt,
                mtu as u64,
                mtu,
                window,
                old_instant + pace_duration / 2
            ),
            None
        );
        assert_eq!(pacer.tokens, pacer.capacity / 2);

        for _ in 0..packet_capacity / 2 {
            assert_eq!(
                pacer.delay(rtt, mtu as u64, mtu, window, old_instant),
                None,
                "When capacity is available packets should be sent immediately"
            );

            pacer.on_transmit(mtu);
        }

        // Refill all capacity by waiting more than the expected duration
        assert_eq!(
            pacer.delay(
                rtt,
                mtu as u64,
                mtu,
                window,
                old_instant + pace_duration * 3 / 2
            ),
            None
        );
        assert_eq!(pacer.tokens, pacer.capacity);
    }

    #[test]
    fn computes_pause_correctly_for_rate_limited() {
        let window = 2_000_000u64;
        let mtu = 1000;
        let rtt = Duration::from_millis(50);
        let old_instant = Instant::now();

        let mut pacer = Pacer::new(rtt, window, mtu, Some(2_000), old_instant);
        assert_eq!(
            pacer.delay(rtt, 1_000, mtu, window, old_instant),
            None,
            "When capacity is available packets should be sent immediately"
        );
        pacer.on_transmit(mtu);

        let actual_delay = pacer
            .delay(rtt, 1_000, mtu, window, old_instant)
            .expect("Send must be delayed")
            .duration_since(old_instant);

        let expected_delay = Duration::from_millis(500);
        let diff = actual_delay.abs_diff(expected_delay);

        // Allow up to 2ns difference due to rounding
        assert!(
            diff < Duration::from_nanos(2),
            "expected ≈ {expected_delay:?}, got {actual_delay:?} (diff {diff:?})"
        );

        // Should be able to send after a while
        let now = old_instant + expected_delay / 2;
        assert_eq!(pacer.delay(rtt, 500, mtu, window, now), None);
    }

    /// Sends `packet`-sized datagrams at `rate` for `duration`, waking up `lateness` after each
    /// requested time, and returns the bytes sent after the initial burst.
    fn send_at_rate(
        pacer: &mut Pacer,
        rate: u64,
        packet: u16,
        start: Instant,
        duration: Duration,
        lateness: Duration,
    ) -> u64 {
        let mut now = start;
        // Drain the initial burst.
        while pacer
            .delay_at_rate(rate, packet.into(), packet, now)
            .is_none()
        {
            pacer.on_transmit(packet);
        }
        let mut sent = 0;
        while now < start + duration {
            match pacer.delay_at_rate(rate, packet.into(), packet, now) {
                None => {
                    pacer.on_transmit(packet);
                    sent += u64::from(packet);
                }
                Some(time) => {
                    assert!(time > now, "pacer asked to wait for the past");
                    now = time + lateness;
                }
            }
        }
        sent
    }

    #[test]
    fn paces_at_controller_rate() {
        let mtu = 1200;
        // 250 Mbit/s
        let rate = 31_250_000;
        let start = Instant::now();
        for lateness in [0, 1, 2] {
            let lateness = Duration::from_millis(lateness);
            let mut pacer = Pacer::new(Duration::from_millis(100), 10_000, mtu, None, start);
            let sent = send_at_rate(
                &mut pacer,
                rate,
                mtu,
                start,
                Duration::from_secs(1),
                lateness,
            );
            // Timers that fire up to 2ms late do not lower the rate.
            assert!(
                sent.abs_diff(rate) <= rate / 100,
                "sent {sent} bytes in 1s at {rate} B/s, timer {lateness:?} late"
            );
        }
    }

    #[test]
    fn paces_slow_controller_rate_without_rounding_loss() {
        let mtu = 1200;
        let rate = 1_000;
        let start = Instant::now();
        let mut pacer = Pacer::new(Duration::from_millis(100), 10_000, mtu, None, start);
        // Waking up 0.7ms late credits 10.7 bytes for every 10-byte packet; the fraction must
        // carry over to the next refill.
        let lateness = Duration::from_micros(700);
        let sent = send_at_rate(
            &mut pacer,
            rate,
            10,
            start,
            Duration::from_secs(10),
            lateness,
        );
        assert!(
            sent.abs_diff(10 * rate) <= 20,
            "sent {sent} bytes in 10s at {rate} B/s"
        );
    }

    #[test]
    fn fast_controller_rate_earns_nothing_without_time() {
        let mtu = 1200;
        // 12 Gbit/s: a byte takes less than a nanosecond.
        let rate = 1_500_000_000;
        let start = Instant::now();
        let mut pacer = Pacer::new(Duration::from_millis(100), 10_000, mtu, None, start);
        while pacer.delay_at_rate(rate, 1, mtu, start).is_none() {
            pacer.on_transmit(1);
        }
        // 3ns earn 4.5 bytes, however often the pacer is asked within them.
        let mut sent = 0;
        for nanos in 1..=3 {
            let now = start + Duration::from_nanos(nanos);
            for _ in 0..100 {
                if pacer.delay_at_rate(rate, 1, mtu, now).is_none() {
                    pacer.on_transmit(1);
                    sent += 1;
                }
            }
        }
        assert_eq!(sent, 4);
    }

    #[test]
    fn controller_rate_ignores_earlier_timestamp() {
        let mtu = 1200;
        // 250 Mbit/s: 31250 bytes per millisecond.
        let rate = 31_250_000;
        let start = Instant::now();
        let mut pacer = Pacer::new(Duration::from_millis(100), 10_000, mtu, None, start);
        let drained = start + Duration::from_millis(10);
        while pacer.delay_at_rate(rate, 1, mtu, drained).is_none() {
            pacer.on_transmit(1);
        }
        // An earlier timestamp earns nothing and leaves the refill time alone.
        assert!(pacer.delay_at_rate(rate, 1, mtu, start).is_some());
        assert_eq!(pacer.tokens, 0);
        assert!(
            pacer
                .delay_at_rate(rate, 1, mtu, drained + Duration::from_millis(1))
                .is_none()
        );
        assert_eq!(pacer.tokens, 31_250);
    }

    #[test]
    fn controller_rate_burst_is_bounded_after_idle() {
        let mtu = 1200;
        let rate = 31_250_000;
        let start = Instant::now();
        let mut pacer = Pacer::new(Duration::from_millis(100), 10_000, mtu, None, start);
        assert_eq!(pacer.delay_at_rate(rate, mtu.into(), mtu, start), None);
        let capacity = rate_capacity(rate, mtu);
        assert_eq!(pacer.capacity, capacity);
        assert_eq!(
            capacity,
            rate * RATE_BURST_INTERVAL.as_millis() as u64 / 1000
        );

        // After a long idle period, at most one bucket goes out at once.
        let now = start + Duration::from_secs(10);
        let mut burst = 0;
        while pacer.delay_at_rate(rate, mtu.into(), mtu, now).is_none() {
            pacer.on_transmit(mtu);
            burst += u64::from(mtu);
        }
        assert!(burst <= capacity, "{burst} > {capacity}");
        assert!(burst + u64::from(mtu) > capacity, "{burst} < {capacity}");

        // An empty bucket waits at least the minimum delay.
        let next = pacer.delay_at_rate(rate, mtu.into(), mtu, now).unwrap();
        assert_eq!(next, now + MIN_RATE_PACING_DELAY);
    }

    #[test]
    fn controller_rate_capacity_holds_min_burst() {
        let mtu = 1200;
        let mut pacer = Pacer::new(
            Duration::from_millis(100),
            10_000,
            mtu,
            None,
            Instant::now(),
        );
        pacer.delay_at_rate(1_000, mtu.into(), mtu, Instant::now());
        assert_eq!(pacer.capacity, MIN_BURST_SIZE * u64::from(mtu));
    }

    #[test]
    fn controller_rate_is_capped_by_max_bytes_per_second() {
        let mtu = 1200;
        let max = 1_000_000;
        let start = Instant::now();
        let mut pacer = Pacer::new(Duration::from_millis(100), 10_000, mtu, Some(max), start);
        let sent = send_at_rate(
            &mut pacer,
            100 * max,
            mtu,
            start,
            Duration::from_secs(1),
            Duration::ZERO,
        );
        assert!(sent.abs_diff(max) <= max / 100, "sent {sent} bytes in 1s");
    }

    #[test]
    fn switches_between_window_and_controller_rate() {
        let window = 2_000_000;
        let mtu = 1500;
        let rtt = Duration::from_millis(50);
        let now = Instant::now();
        let window_capacity =
            (window as u128 * TARGET_BURST_INTERVAL.as_nanos() / rtt.as_nanos()) as u64;

        let mut pacer = Pacer::new(rtt, window, mtu, None, now);
        assert_eq!(pacer.capacity, window_capacity);

        pacer.delay_at_rate(100_000_000, mtu.into(), mtu, now);
        assert_eq!(pacer.capacity, rate_capacity(100_000_000, mtu));

        // Same window and MTU as before, but the capacity still has to follow the window again.
        pacer.delay(rtt, mtu.into(), mtu, window, now);
        assert_eq!(pacer.capacity, window_capacity);
        assert_eq!(pacer.last_rate, None);
    }
}
