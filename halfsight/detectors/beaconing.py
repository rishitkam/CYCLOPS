"""
Spectral C2-beaconing detector.

Malware beacons "phone home" on a hidden clock. Naive interval-threshold
detectors die the moment the operator adds jitter (e.g. Cobalt Strike's
``jitter 37``) or a long sleep. We instead treat each src->dst channel as a
*point process* and look for a hidden period in the frequency domain, which
survives heavy jitter because it integrates evidence across many beacons.

Three orthogonal signals, fused:

  1. Rayleigh periodogram over event times (phase coherence).
     For a candidate period P, fold arrivals into phase and measure the
     resultant vector length R. A true beacon concentrates in phase (R -> 1)
     even when individual intervals are jittered. Significance uses the
     Rayleigh false-alarm probability  FAP ~= exp(-N * R^2).
     This is the direction-agnostic analogue of a Lomb-Scargle periodogram,
     appropriate for unevenly sampled *events* rather than sampled values.

  2. Interval regularity (robust CV via MAD) — cheap corroboration.

  3. Payload-size regularity — beacons tend to send near-constant-size check-ins.

And one that needs no clock at all, for beacons with so much random delay that the
period is gone: it never rests. "Every 5 minutes, plus or minus 70%" still never
leaves a gap of 9 minutes, day or night. People and page loads always do.

Everything is passive and one-directional: we only need the timestamps and
sizes of the direction we can see.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional
import math

import numpy as np

_MAX_CELLS = 2_000_000   # periods x events evaluated at once (memory bound)
_MAX_FINE = 1024         # points per local refinement grid (time bound)


@dataclass
class BeaconResult:
    is_beacon: bool
    period_s: Optional[float]
    score: float               # [0,1]
    confidence: float          # calibrated [0,1]
    jitter_pct: Optional[float]
    n_events: int
    evidence: dict


class SpectralBeaconDetector:
    def __init__(self, min_events: int = 8, pmin: float = 0.5, pmax: float = 3600.0,
                 n_periods: int = 4000, score_threshold: float = 0.62,
                 max_fap: float = 1e-2, min_cycles: float = 4.0,
                 min_kept: float = 0.6, max_cv: float = 0.6,
                 min_restless: int = 30, max_restless_chance: float = 1e-6):
        self.min_events = min_events
        self.pmin = pmin
        self.pmax = pmax
        self.n_periods = n_periods
        self.score_threshold = score_threshold
        self.max_fap = max_fap          # look-elsewhere-corrected FAP ceiling
        self.min_cycles = min_cycles    # must observe several beacon cycles
        self.min_kept = min_kept        # share of expected check-ins that really came
        self.max_cv = max_cv            # spread of the gaps relative to the median gap

        self.min_restless = min_restless        # calls needed before "never rests" means anything
        self.max_restless_chance = max_restless_chance

    # ---- component signals -------------------------------------------------
    @staticmethod
    def _never_rests(gaps: np.ndarray) -> float:
        """Chance that calls made at random would never once leave a longer gap than this.

        A random wait exceeds r medians with probability 2^-r, so all m of them stay under
        with probability (1 - 2^-r)^m. Real visitors take longer breaks than random ones,
        which makes the true chance smaller still. Waits are counted from the shortest gap:
        random waiting has no memory, so that changes nothing for it, and it undoes the
        floor that merging near-simultaneous calls puts under every gap."""
        wait = gaps - gaps.min()
        middle = float(np.median(wait))
        if middle <= 0:
            return 1.0
        return float((1.0 - 2.0 ** -(float(wait.max()) / middle)) ** len(wait))

    @staticmethod
    def _robust_cv(intervals: np.ndarray) -> float:
        med = np.median(intervals)
        if med <= 0:
            return 1.0
        mad = np.median(np.abs(intervals - med)) * 1.4826  # ~sigma for normal
        return float(mad / med)

    @staticmethod
    def _resultant(t: np.ndarray, periods: np.ndarray) -> np.ndarray:
        """Rayleigh resultant length R per period, in chunks to bound memory."""
        out = np.empty(len(periods))
        step = max(1, _MAX_CELLS // len(t))
        for i in range(0, len(periods), step):
            phase = np.outer(2.0 * math.pi / periods[i:i + step], t)
            out[i:i + step] = np.hypot(np.cos(phase).sum(axis=1), np.sin(phase).sum(axis=1))
        return out / len(t)

    @staticmethod
    def _fine_grid(centre: float, rel: float, span: float, pmin: float, pmax: float) -> np.ndarray:
        """Linear grid over centre*(1 +/- rel), step <= P^2/(4*span), clipped to the band."""
        lo, hi = max(pmin, centre * (1 - rel)), min(pmax, centre * (1 + rel))
        if hi <= lo:
            return np.empty(0)
        k = int(math.ceil((hi - lo) * 4.0 * span / (lo * lo))) + 1
        return np.linspace(lo, hi, min(max(k, 9), _MAX_FINE))

    def _extend(self, t, P, R, grids):
        extra = np.concatenate(grids)
        return np.concatenate([P, extra]), np.concatenate([R, self._resultant(t, extra)])

    @staticmethod
    def _pick_fundamental(P: np.ndarray, R: np.ndarray, med: float, span: float):
        """A strict beacon has R~1 at P, P/2, P/3...: among near-ties take the one at
        the median interval, or the longest if no near-tie is close to it."""
        ties = P[R >= 0.97 * R.max()]
        near = float(ties[np.argmin(np.abs(ties - med))])
        chosen = near if abs(near - med) <= 0.25 * med else float(ties.max())
        # settle on the top of that peak rather than its shoulder
        peak = np.flatnonzero(np.abs(P - chosen) <= chosen * chosen / (2.0 * span))
        i = peak[np.argmax(R[peak])]
        return float(P[i]), float(R[i])

    def rayleigh_scan(self, ts: np.ndarray):
        """Return (best_period, best_R, global_fap) over a log-spaced period grid.

        The single-period Rayleigh FAP is exp(-N*R^2), but we scan a whole grid,
        so the max R is inflated by the *look-elsewhere effect*. We correct with
        the number of statistically INDEPENDENT frequencies in the scanned band,
        M_eff ~= (1/pmin - 1/pmax) * span, giving a Bonferroni-style global FAP.
        Without this a handful of aperiodic events fake a beacon ~90% of the time.
        """
        t = ts - ts[0]
        span = t[-1]
        if span <= 0:
            return None, 0.0, 1.0
        pmax = min(self.pmax, span / 2.0)          # need >= 2 cycles
        pmin = max(self.pmin, span / len(t) / 4.0)  # below mean interval is noise
        if pmax <= pmin:
            return None, 0.0, 1.0
        n = len(t)
        P = np.geomspace(pmin, pmax, self.n_periods)
        R = self._resultant(t, P)
        coarse_R = float(R.max())
        # A coherence peak is only ~P^2/span wide, so on long captures the coarse
        # grid steps straight over it. Re-scan finely around the best coarse hits
        # and the median interval (where a real beacon's period should be).
        rel = 1.5 * math.log(pmax / pmin) / max(1, self.n_periods - 1)
        gaps = np.diff(t)
        gaps = gaps[gaps > 0]
        med = float(np.median(gaps))
        local = [self._fine_grid(P[i], rel, span, pmin, pmax) for i in np.argsort(R)[-5:]]
        local.append(self._fine_grid(med, 0.05, span, pmin, pmax))
        P, R = self._extend(t, P, R, local)
        # The best hit may be a harmonic (P/k); make sure its multiples were tried.
        top = float(P[np.argmax(R)])
        P, R = self._extend(t, P, R, [self._fine_grid(top * k, 0.001, span, pmin, pmax)
                                      for k in range(2, 9)])
        best_P, best_R = self._pick_fundamental(P, R, med, span)
        m_eff = max(1.0, (1.0 / pmin - 1.0 / pmax) * span)   # independent frequencies
        # Refining finds the true top of each peak, not a grid sample of it; Davies'
        # bound says that raises the chance maximum by ~sqrt(z), z = N*R^2.
        # A hit the coarse grid already made was not refined, so it keeps the plain
        # correction: otherwise short but perfect beacons (~10 check-ins) get lost.
        refine = max(1.0, math.sqrt(n) * best_R)
        single_fap = min(math.exp(-n * coarse_R * coarse_R),
                         refine * math.exp(-n * best_R * best_R))
        global_fap = min(1.0, m_eff * single_fap)            # look-elsewhere corrected
        return best_P, best_R, global_fap

    def _calls(self, ts: np.ndarray, sizes: Optional[np.ndarray]):
        """Merge connections opened together into one call.

        A browser opens six or twenty sockets at once. Counted one by one they look like
        overwhelming evidence for whatever period fits the page loads: on real campus
        traffic that alone caused 9 out of 10 false beacons."""
        for _ in range(3):
            if len(ts) < self.min_events:
                break
            period = self.rayleigh_scan(ts)[0]
            if not period:
                break
            first = np.r_[True, np.diff(ts) > period / 4]
            if first.all():
                break
            if sizes is not None:
                sizes = np.add.reduceat(sizes, np.flatnonzero(first))
            ts = ts[first]
        return ts, sizes

    # ---- top-level ---------------------------------------------------------
    def analyze(self, arrival_ts: List[float], payload_sizes: Optional[List[int]] = None) -> BeaconResult:
        order = np.argsort(np.asarray(arrival_ts, dtype=float), kind="stable")
        ts = np.asarray(arrival_ts, dtype=float)[order]
        sizes = None
        if payload_sizes is not None and len(payload_sizes) == len(ts):
            sizes = np.asarray(payload_sizes, dtype=float)[order]
        flows = len(ts)
        if flows >= self.min_events:
            ts, sizes = self._calls(ts, sizes)
        n = len(ts)
        if n < self.min_events:
            return BeaconResult(False, None, 0.0, 0.0, None, n,
                                {"reason": f"too few separate calls ({n} < {self.min_events})"})

        intervals = np.diff(ts)
        intervals = intervals[intervals > 0]
        cv = self._robust_cv(intervals) if len(intervals) else 1.0
        regularity = max(0.0, 1.0 - min(1.0, cv))       # 1 == perfectly periodic

        period, R, fap = self.rayleigh_scan(ts)   # fap is look-elsewhere corrected
        coherence = max(0.0, min(1.0, R))
        signif = max(0.0, min(1.0, 1.0 - fap))

        size_reg = 0.5
        if sizes is not None:
            m = sizes.mean()
            if m > 0:
                size_cv = float(sizes.std() / m)
                size_reg = max(0.0, 1.0 - min(1.0, size_cv))

        # Fuse. Coherence + significance are the backbone; regularity and size
        # regularity refine it. Weighted so a jittered-but-coherent beacon still
        # scores high while a bursty scan (high count, no period) does not.
        score = (0.42 * coherence + 0.28 * signif + 0.18 * regularity + 0.12 * size_reg)
        jitter = round(cv * 100.0, 1) if period else None
        cycles = (ts[-1] - ts[0]) / period if period else 0.0

        # A real beacon must clear the corrected FAP AND have been observed over
        # several cycles — otherwise a few aperiodic events fake a period.
        # ...and most ticks of the clock must have a call on them.
        kept = min(1.0, n / (cycles + 1.0))
        is_beacon = (period is not None and fap < self.max_fap
                     and kept >= self.min_kept and cv <= self.max_cv and cycles >= self.min_cycles and score >= self.score_threshold)
        conf = score * min(1.0, cycles / 8.0) if is_beacon else score * 0.4

        restless = self._never_rests(intervals) if len(intervals) >= self.min_restless else 1.0
        by_rest = not is_beacon and restless <= self.max_restless_chance
        if by_rest:
            is_beacon, period, conf = True, float(intervals.mean()), max(conf, 0.6)
            jitter = round(100.0 * float(intervals.max() - intervals.min()) / 2.0 / period, 1)

        return BeaconResult(
            is_beacon=is_beacon,
            period_s=round(period, 3) if period else None,
            score=round(score, 4),
            confidence=round(conf, 4),
            jitter_pct=jitter,
            n_events=n,
            evidence={
                "rayleigh_R": round(R, 4),
                "false_alarm_prob": f"{fap:.2e}",
                "interval_regularity": round(regularity, 4),
                "size_regularity": round(size_reg, 4),
                "cycles_observed": round(cycles, 1),
                "checkins_kept": round(kept, 3),
                "calls": n, "connections": flows,
                "found_by": "never rests" if by_rest else "clock",
                "longest_gap_s": round(float(intervals.max()), 1) if len(intervals) else None,
                "chance_of_no_longer_gap": f"{restless:.0e}",
                "median_interval_s": round(float(np.median(intervals)), 3) if len(intervals) else None,
            },
        )
