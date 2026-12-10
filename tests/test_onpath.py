"""On-path / MITM detection — fusing passive interception signals.

THE POINT OF THIS FILE is that the tool raises the on-path question from the
capture's own facts, and raises it HONESTLY: one signal is a lead, two
corroborate, and a clean capture stays silent. The signals are an IP that
resolved to more than one hardware address (the ARP-poisoning shape) and a
TLS certificate an intercepting proxy would produce — a cert that does not
cover the requested name, or a self-signed cert for a public host. Benign
causes exist for each, and the wording must say so.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.model import Channel, Direction, Entity, Locus, Observation, Series
from out.narrate import _onpath_signals, _verdict


def _tls(host, dest, sni="shop.test", covers_sni=True, self_signed=False):
    channel = Channel(
        domain="net", dims={"proto": "tcp", "dport": "443", "sni": sni},
        initiator=Entity("ip", host), responder=Entity("ip", dest))
    attrs = {
        "encrypted": True, "tls_version": "TLS 1.3",
        "cert_covers_sni": "1" if covers_sni else "0",
        "cert_self_signed": "1" if self_signed else "0",
    }
    obs = [Observation(ts=1_700_000_000.0 + i * 60, channel=channel,
                       direction=Direction.EGRESS, size=300, kind="tcp_burst",
                       attrs=dict(attrs), locus=Locus(source="t", frames=(i,)))
           for i in range(6)]
    return Series(channel, obs)


def _conflict_stats(ip="10.0.0.1", n_macs=2):
    claims = [(f"aa:bb:cc:dd:ee:0{i}", "arp", 1_700_000_000.0, 0.0, 3)
              for i in range(n_macs)]
    return {"neighbors": {"conflicts": [{"ip": ip, "claims": claims}]}}


def _flat(series, stats):
    return " ".join("\n".join(_verdict(series, stats, {})).split())


# --------------------------------------------------------------------------
# the signal collector
# --------------------------------------------------------------------------


def test_signals_reports_arp_conflicts_and_tls_symptoms():
    series = [_tls("10.0.0.5", "8.8.8.8", covers_sni=False)]
    arp, tls = _onpath_signals(series, _conflict_stats())
    assert arp and "10.0.0.1" in arp[0]
    assert tls and "does not cover" in tls[0]


def test_signals_ignores_self_signed_on_a_private_host():
    # self-signed to a LAN host is ordinary; the interception claim is about
    # public hosts, where a self-signed cert is the anomaly.
    series = [_tls("10.0.0.5", "10.0.0.9", self_signed=True)]
    _arp, tls = _onpath_signals(series, {})
    assert tls == []


def test_signals_flags_self_signed_on_a_public_host():
    series = [_tls("10.0.0.5", "8.8.8.8", self_signed=True)]
    _arp, tls = _onpath_signals(series, {})
    assert tls and "self-signed" in tls[0] and "8.8.8.8" in tls[0]


# --------------------------------------------------------------------------
# the verdict line
# --------------------------------------------------------------------------


def test_verdict_corroborates_arp_and_tls_together():
    series = [_tls("10.0.0.5", "8.8.8.8", covers_sni=False)]
    text = _flat(series, _conflict_stats())
    assert "Two independent on-path signals" in text
    assert "machine-in-the-middle" in text


def test_verdict_arp_alone_is_a_lead_not_a_verdict():
    series = [_tls("10.0.0.5", "8.8.8.8")]          # clean certs
    text = _flat(series, _conflict_stats())
    assert "ARP cache poisoning" in text
    assert "not a verdict" in text
    assert "Two independent" not in text


def test_verdict_tls_alone_names_the_interception_symptom():
    series = [_tls("10.0.0.5", "8.8.8.8", covers_sni=False)]
    text = _flat(series, {})
    assert "interception symptom" in text
    assert "Two independent" not in text


def test_verdict_is_silent_on_a_clean_capture():
    series = [_tls("10.0.0.5", "8.8.8.8")]
    text = _flat(series, {})
    assert "on-path" not in text.lower()
    assert "ARP cache poisoning" not in text


def _run_all():
    import traceback

    tests = sorted((n, f) for n, f in globals().items()
                   if n.startswith("test_") and callable(f))
    failed = 0
    for name_, fn in tests:
        try:
            fn()
            print(f"  ok    {name_}")
        except Exception:
            failed += 1
            print(f"  FAIL  {name_}")
            traceback.print_exc()
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    return failed


if __name__ == "__main__":
    sys.exit(1 if _run_all() else 0)
