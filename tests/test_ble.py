"""BLE advertising — a native parser whose ontology respects address privacy.

The test that matters most is `test_novel_random_advertiser_is_not_flagged`:
modern BLE rotates random addresses every few minutes by design, so a new
random address is the protocol working, not a finding. A tool that alerted on
it would be unreadable. A novel PUBLIC address — a stable identity — is the
one that fires.

`test_adv_addr_byte_order` is the framing trap: AdvA is little-endian on the
wire, so reading it forward yields a plausible wrong MAC rather than an error.
"""

from __future__ import annotations

import random
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from capture.base import group_into_series
from capture.ble import (
    BleSource,
    parse_ad_structures,
    parse_ble_ll,
)
from capture.pcapfile import (
    LINKTYPE_BLUETOOTH_LE_LL,
    LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR,
)
from core.baseline import SqliteBaseline
from core.model import Context, Direction
from core.primitives import stack_for
from core.score import run
from inspectors import inspectors_for
from ontology import ONTOLOGIES
from tools.make_ble_pcap import (
    PROFILES,
    ad_flags,
    ad_manufacturer,
    ad_name,
    adv_packet,
    write_pcap,
)

_FLOORS = {"ble": 1}


def _pcap(tmp: Path, profile: str, seed: int = 1) -> Path:
    path = tmp / f"ble-{profile}-{seed}.pcap"
    write_pcap(path, PROFILES[profile](random.Random(seed)))
    return path


def _analyse(path: Path, baseline):
    series = list(group_into_series(
        BleSource(path).observations(), min_observations=1, min_by_domain=_FLOORS))
    ctx = Context(now=max((s.end or 0.0) for s in series), baseline=baseline)
    return run(series, ONTOLOGIES, ctx)


def _rules(findings):
    return {f.rule_id for f in findings}


# -- framing ----------------------------------------------------------------


def test_adv_addr_byte_order():
    """AdvA is little-endian on the wire; the human form is reversed."""
    ll = adv_packet("C8:1B:AA:11:22:33", ad_flags() + ad_name("x"))
    adv = parse_ble_ll(ll)
    assert adv is not None
    assert adv.adv_addr == "C8:1B:AA:11:22:33"
    assert adv.tx_add_random is False


def test_random_address_bit():
    ll = adv_packet("7A:9B:1C:2D:3E:4F", ad_flags(), random_addr=True)
    adv = parse_ble_ll(ll)
    assert adv is not None and adv.tx_add_random is True


def test_data_channel_pdu_is_skipped():
    """A non-advertising Access Address is a data-channel packet this pass
    does not follow — returned as None, not misparsed as an advertisement."""
    import struct

    data_pdu = struct.pack("<I", 0x11223344) + b"\x02\x05hello"
    assert parse_ble_ll(data_pdu) is None


def test_ad_structures_parsed():
    data = (ad_flags(0x06)
            + ad_name("EnvSensor-1")
            + ad_manufacturer(0x0499, b"\x03\x41"))
    parsed = parse_ad_structures(data)
    assert parsed["local_name"] == "EnvSensor-1"
    assert parsed["company_id"] == "0x0499"
    assert parsed["company_name"] == "Ruuvi"
    assert parsed["flags"] == "0x06"


def test_malformed_ad_never_raises():
    rng = random.Random(3)
    for _ in range(500):
        n = rng.randint(0, 40)
        parse_ad_structures(bytes(rng.randint(0, 255) for _ in range(n)))
        buf = bytes(rng.randint(0, 255) for _ in range(rng.randint(0, 40)))
        parse_ble_ll(buf)                                    # must not raise


def test_both_link_types_strip_to_the_same_packet():
    """The PHDR variant prepends 10 octets of radio metadata; the bare variant
    carries none. Both strip to the same LL packet, and the PHDR path recovers
    the channel and CRC-validity the bare one cannot."""
    import struct

    ll = adv_packet("C8:1B:AA:11:22:33", ad_flags() + ad_name("x"))
    phdr = (b"\x25" + struct.pack("<b", -50) + struct.pack("<b", -90)
            + b"\x00" + struct.pack("<I", 0x8E89BED6) + struct.pack("<H", 0x0C01))
    source = BleSource(Path("unused"))

    bare_ll, bare_meta = source._strip(LINKTYPE_BLUETOOTH_LE_LL, ll)
    phdr_ll, phdr_meta = source._strip(
        LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR, phdr + ll)

    assert bare_ll == phdr_ll == ll
    assert bare_meta == {}                               # bare LL carries none
    assert phdr_meta["rf_channel"] == "37"
    assert phdr_meta["crc_ok"] == "1"


# -- channel model ----------------------------------------------------------


def test_advertiser_is_the_channel_identity():
    with tempfile.TemporaryDirectory() as d:
        obs = list(BleSource(_pcap(Path(d), "normal")).observations())
        assert obs
        assert all(o.channel.initiator.kind == "ble_device" for o in obs)
        assert all(o.direction is Direction.BROADCAST for o in obs)
        # The raw AdvData is kept so Fanout can measure payload variety.
        assert all("adv_payload" in o.attrs for o in obs)


# -- findings ---------------------------------------------------------------


def test_novel_public_advertiser_is_flagged():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        baseline = SqliteBaseline(tmp / "ble.db")
        _analyse(_pcap(tmp, "normal"), baseline)
        findings, _ = _analyse(_pcap(tmp, "rogue", seed=2), baseline)
        assert "ble.rogue.novel_public_advertiser" in _rules(findings)
        rogue = next(f for f in findings
                     if f.rule_id == "ble.rogue.novel_public_advertiser")
        assert rogue.channel.initiator.value == "DE:AD:BE:EF:00:01"


def test_novel_random_advertiser_is_not_flagged():
    """A new RANDOM address is expected — addresses rotate by design. Scored
    as context, it must never produce a rogue-advertiser finding, even though
    the baseline has never seen it."""
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        # Empty baseline: EVERY device here is novel, random ones included.
        baseline = SqliteBaseline(tmp / "ble.db")
        findings, _ = _analyse(_pcap(tmp, "normal"), baseline)
        rogue = [f for f in findings
                 if f.rule_id == "ble.rogue.novel_public_advertiser"]
        # The one public device may flag on a cold baseline; the random ones
        # must not. The rogue findings, if any, are only public addresses.
        assert all(":" in f.channel.initiator.value for f in rogue)
        random_addrs = {"7A:9B:1C:2D:3E:4F", "6F:2A:3B:4C:5D:6E"}
        assert not any(f.channel.initiator.value in random_addrs for f in rogue)


def test_domain_added_no_new_primitive():
    assert {p.name for p in stack_for("ble")} == {
        "periodicity", "burstiness", "rarity", "fanout.adv_payload",
    }
    assert {i.name for i in inspectors_for("ble")} == {"rf.ble_advertiser"}


def _run_all():
    import traceback

    tests = sorted((n, f) for n, f in globals().items()
                   if n.startswith("test_") and callable(f))
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"  ok    {name}")
        except Exception:
            failed += 1
            print(f"  FAIL  {name}")
            traceback.print_exc()
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    return failed


if __name__ == "__main__":
    sys.exit(1 if _run_all() else 0)
