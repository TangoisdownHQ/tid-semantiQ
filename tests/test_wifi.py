"""802.11 / radiotap link-layer decoding — reading Wi-Fi captures.

Monitor-mode captures arrive as radiotap-wrapped 802.11 frames, which the
decoder dropped whole before this existed. The parser has to walk a
variable-length 802.11 header (4-address, QoS, HT-control variants all move
the payload) to the LLC/SNAP shim and then the IP — and it must refuse what
it cannot read honestly: management/control frames carry no IP, and a
Protected (WPA) data frame's payload is ciphertext with no LLC, so both yield
nothing rather than a mis-parse. These build the frames by hand and drive
them through the real decode path.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from capture.decode import decode_ip, decode_udp
from capture.pcapfile import (
    LINKTYPE_IEEE802_11,
    LINKTYPE_IEEE802_11_RADIOTAP,
)

_LLC_IP = b"\xaa\xaa\x03\x00\x00\x00\x08\x00"      # SNAP, ethertype IPv4


def _ipv4_udp(src="10.0.0.5", dst="10.0.0.9", sport=5000, dport=53,
              payload=b"hello") -> bytes:
    udp = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    total = 20 + len(udp)
    return struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, 17, 0,
                       bytes(int(o) for o in src.split(".")),
                       bytes(int(o) for o in dst.split("."))) + udp


def _dot11_data(ip: bytes, fc1=0x00, qos=False, four_addr=False,
                ht=False, protected=False) -> bytes:
    """A minimal 802.11 data frame carrying `ip` under an LLC/SNAP shim."""
    fc0 = 0x08                       # type=2 (data), subtype=0
    if qos:
        fc0 = 0x88                   # subtype 8 = QoS data
    if protected:
        fc1 |= 0x40
    if four_addr:
        fc1 |= 0x03                  # ToDS + FromDS
    if ht:
        fc1 |= 0x80                  # Order -> HT control (only with QoS)
    frame = bytes([fc0, fc1])
    frame += b"\x00\x00"             # duration
    frame += b"\x11" * 6 * 3         # addr1, addr2, addr3
    frame += b"\x00\x00"             # sequence control
    if four_addr:
        frame += b"\x22" * 6         # addr4
    if qos:
        frame += b"\x00\x00"         # QoS control
        if ht:
            frame += b"\x00\x00\x00\x00"   # HT control
    body = _LLC_IP + ip if not protected else b"\xde\xad" * 20
    return frame + body


def _radiotap(dot11: bytes, rt_len=8) -> bytes:
    header = struct.pack("<BBH", 0, 0, rt_len) + b"\x00" * (rt_len - 4)
    return header + dot11


# --------------------------------------------------------------------------
# the happy paths
# --------------------------------------------------------------------------


def test_radiotap_wrapped_data_frame_decodes_to_ip():
    frame = _radiotap(_dot11_data(_ipv4_udp(dport=53)))
    pkt = decode_ip(LINKTYPE_IEEE802_11_RADIOTAP, frame)
    assert pkt is not None and pkt.src == "10.0.0.5" and pkt.dst == "10.0.0.9"
    seg = decode_udp(pkt.payload)
    assert seg is not None and seg.dport == 53


def test_bare_802_11_without_radiotap():
    frame = _dot11_data(_ipv4_udp())
    pkt = decode_ip(LINKTYPE_IEEE802_11, frame)
    assert pkt is not None and pkt.src == "10.0.0.5"


def test_qos_four_address_and_ht_header_lengths():
    """Each variant moves the payload; all must still reach the IP."""
    for kw in ({"qos": True},
               {"four_addr": True},
               {"qos": True, "four_addr": True},
               {"qos": True, "ht": True}):
        frame = _radiotap(_dot11_data(_ipv4_udp(dport=443), **kw))
        pkt = decode_ip(LINKTYPE_IEEE802_11_RADIOTAP, frame)
        assert pkt is not None and pkt.dst == "10.0.0.9", kw


# --------------------------------------------------------------------------
# the honest refusals
# --------------------------------------------------------------------------


def test_protected_frame_yields_no_ip():
    """A WPA data frame is ciphertext with no LLC — like an encrypted TLS
    record, it must produce nothing, not a mis-parse."""
    frame = _radiotap(_dot11_data(_ipv4_udp(), protected=True))
    assert decode_ip(LINKTYPE_IEEE802_11_RADIOTAP, frame) is None


def test_management_and_control_frames_carry_no_ip():
    # a beacon (management, type 0, subtype 8) wrapped in radiotap
    beacon = bytes([0x80, 0x00]) + b"\x00" * 30
    assert decode_ip(LINKTYPE_IEEE802_11_RADIOTAP, _radiotap(beacon)) is None
    # an ACK (control, type 1)
    ack = bytes([0xD4, 0x00]) + b"\x00" * 10
    assert decode_ip(LINKTYPE_IEEE802_11, ack) is None


def test_truncated_radiotap_and_frames_do_not_crash():
    assert decode_ip(LINKTYPE_IEEE802_11_RADIOTAP, b"\x00\x00") is None
    # radiotap claims a length longer than the frame
    bad = struct.pack("<BBH", 0, 0, 200) + b"\x00" * 10
    assert decode_ip(LINKTYPE_IEEE802_11_RADIOTAP, bad) is None
    assert decode_ip(LINKTYPE_IEEE802_11, b"\x08") is None


def test_non_llc_payload_is_not_mistaken_for_ip():
    # a data frame whose body is not an LLC/SNAP IP shim
    frame = _dot11_data(_ipv4_udp())
    frame = frame[: -len(_LLC_IP + _ipv4_udp())] + b"\x00" * 20
    assert decode_ip(LINKTYPE_IEEE802_11, frame) is None


# --------------------------------------------------------------------------
# end to end through the pcap reader
# --------------------------------------------------------------------------


def test_monitor_mode_capture_reads_through_pcapsource():
    import tempfile
    from capture.base import group_into_series
    from capture.pcap import PcapSource

    frames = [_radiotap(_dot11_data(_ipv4_udp(dport=53, payload=b"q" + bytes(i))))
              for i in range(3)]
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "wifi.pcap"
        with open(path, "wb") as handle:
            # pcap global header with the radiotap linktype
            handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0,
                                     65535, LINKTYPE_IEEE802_11_RADIOTAP))
            for i, frame in enumerate(frames):
                handle.write(struct.pack("<IIII", 1_700_000_000 + i, 0,
                                         len(frame), len(frame)))
                handle.write(frame)
        source = PcapSource(path)
        obs = list(source.observations())
    assert source.stats["decoded"] == 3, source.stats
    assert source.stats["udp"] == 3


def test_glossary_covers_wifi():
    from out.glossary import terms_in
    found = {t.term for _, t in terms_in(
        "a monitor mode capture with a radiotap header, 802.11 beacons")}
    assert "802.11 / monitor mode / radiotap" in found


# --------------------------------------------------------------------------
# management-frame intelligence (beacons, probes, deauth)
# --------------------------------------------------------------------------


def _ssid_tag(ssid: str) -> bytes:
    raw = ssid.encode()
    return bytes([0, len(raw)]) + raw


def _mgmt(subtype: int, sa: str, da: str, bssid: str, body: bytes) -> bytes:
    fc0 = (subtype << 4) | (0 << 2)          # type 0 = management
    frame = bytes([fc0, 0x00]) + b"\x00\x00"  # FC + duration
    for mac in (da, sa, bssid):
        frame += bytes.fromhex(mac.replace(":", ""))
    frame += b"\x00\x00"                      # sequence control
    return frame + body


def _beacon(bssid: str, ssid: str) -> bytes:
    body = b"\x00" * 8 + b"\x64\x00" + b"\x01\x04"   # timestamp, interval, cap
    body += _ssid_tag(ssid)
    return _mgmt(0x8, bssid, "ff:ff:ff:ff:ff:ff", bssid, body)


def _probe_req(client: str, ssid: str) -> bytes:
    return _mgmt(0x4, client, "ff:ff:ff:ff:ff:ff", "ff:ff:ff:ff:ff:ff",
                 _ssid_tag(ssid))


def _deauth(src: str, dst: str) -> bytes:
    return _mgmt(0xC, src, dst, src, b"\x07\x00")     # reason 7


def test_wifi_monitor_reads_beacons_probes_deauths():
    from capture.wifi import WifiMonitor
    mon = WifiMonitor()
    for _ in range(5):
        mon.observe(_beacon("aa:bb:cc:00:00:01", "CorpWiFi"))
    mon.observe(_beacon("aa:bb:cc:00:00:02", ""))          # hidden SSID
    mon.observe(_probe_req("de:ad:be:ef:00:01", "HomeNet"))
    mon.observe(_probe_req("de:ad:be:ef:00:01", ""))       # broadcast probe
    for _ in range(9):
        mon.observe(_deauth("aa:bb:cc:00:00:01", "de:ad:be:ef:00:01"))
    rep = mon.report()
    assert rep["aps"]["aa:bb:cc:00:00:01"]["ssid"] == "CorpWiFi"
    assert rep["aps"]["aa:bb:cc:00:00:01"]["beacons"] == 5
    assert rep["aps"]["aa:bb:cc:00:00:02"]["ssid"] == "<hidden>"
    probes = rep["probes"]["de:ad:be:ef:00:01"]
    assert probes["HomeNet"] == 1 and probes["<broadcast>"] == 1
    assert rep["deauths"]["total"] == 9


def test_data_and_control_frames_are_ignored_by_the_monitor():
    from capture.wifi import WifiMonitor
    mon = WifiMonitor()
    mon.observe(_dot11_data(_ipv4_udp()))      # a data frame
    mon.observe(bytes([0xD4, 0x00]) + b"\x00" * 10)   # an ACK (control)
    assert mon.report() == {}


def test_wireless_section_reaches_the_report():
    import tempfile
    from capture.base import group_into_series
    from capture.pcap import PcapSource
    from out.narrate import narrate

    frames = [
        _radiotap(_beacon("aa:bb:cc:00:00:01", "CorpWiFi")),
        _radiotap(_beacon("aa:bb:cc:00:00:01", "CorpWiFi")),
        _radiotap(_probe_req("de:ad:be:ef:00:01", "HomeNet")),
    ] + [_radiotap(_deauth("aa:bb:cc:00:00:01", "de:ad:be:ef:00:01"))
         for _ in range(20)]
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "wifi.pcap"
        with open(path, "wb") as h:
            h.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535,
                                LINKTYPE_IEEE802_11_RADIOTAP))
            for i, fr in enumerate(frames):
                h.write(struct.pack("<IIII", 1_700_000_000 + i, 0,
                                    len(fr), len(fr)))
                h.write(fr)
        src = PcapSource(path)
        series = list(src.observations())   # no IP series; that's fine
        text = narrate(series, [], stats=src.stats, source_name="wifi.pcap")
    flat = " ".join(text.split())
    assert "WIRELESS (802.11 management)" in flat
    assert "CorpWiFi" in flat
    assert "HomeNet" in flat
    assert "deauth / disassoc 20 frame(s)" in flat   # flattened single space
    assert "denial-of-service" in flat          # the honest caveat


def _eapol_key(info_bits: int, pmkid: bool = False) -> bytes:
    """An EAPOL-Key body with the given Key Information bits."""
    key = bytearray()
    key += bytes([2])                               # descriptor type
    key += bytes([(info_bits >> 8) & 0xFF, info_bits & 0xFF])  # key info
    key += b"\x00\x10"                              # key length
    key += b"\x00" * 8                              # replay counter
    key += b"\x11" * 32                             # nonce
    key += b"\x00" * 16                             # key IV
    key += b"\x00" * 8                              # key RSC
    key += b"\x00" * 8                              # reserved
    key += b"\x22" * 16                             # MIC
    if pmkid:
        kde = b"\x00\x0f\xac\x04" + b"\xAB" * 16    # RSN PMKID KDE
        data = bytes([0xDD, len(kde)]) + kde
    else:
        data = b""
    key += bytes([(len(data) >> 8) & 0xFF, len(data) & 0xFF]) + data
    eapol = bytes([2, 3]) + bytes([(len(key) >> 8) & 0xFF, len(key) & 0xFF])
    return eapol + bytes(key)


def _eapol_frame(bssid, client, from_ds, info_bits, pmkid=False):
    fc0 = 0x08                                      # data frame, subtype 0
    fc1 = 0x02 if from_ds else 0x01                 # FromDS (AP->STA) / ToDS
    frame = bytes([fc0, fc1]) + b"\x00\x00"
    if from_ds:                                     # addr1=STA, addr2=BSSID
        frame += bytes.fromhex(client.replace(":", ""))
        frame += bytes.fromhex(bssid.replace(":", ""))
    else:                                           # addr1=BSSID, addr2=STA
        frame += bytes.fromhex(bssid.replace(":", ""))
        frame += bytes.fromhex(client.replace(":", ""))
    frame += bytes.fromhex(bssid.replace(":", ""))  # addr3 = BSSID
    frame += b"\x00\x00"                            # sequence control
    frame += b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"    # LLC/SNAP, EAPOL ethertype
    return frame + _eapol_key(info_bits, pmkid)


# Key Information bit values (see wifi._parse_eapol_key).
_M1 = 0x0088    # ACK, pairwise
_M2 = 0x0108    # MIC, pairwise
_M3 = 0x01c8    # MIC+ACK+Install+Secure
_M4 = 0x0308    # MIC+Secure


def test_four_way_handshake_messages_are_classified():
    from capture.wifi import WifiMonitor
    mon = WifiMonitor()
    ap, sta = "aa:bb:cc:00:00:01", "de:ad:be:ef:00:09"
    mon.observe(_eapol_frame(ap, sta, True, _M1))
    mon.observe(_eapol_frame(ap, sta, False, _M2))
    rep = mon.report()["handshakes"]
    assert len(rep) == 1
    h = rep[0]
    assert h["bssid"] == ap and h["client"] == sta
    assert h["messages"] == [1, 2]
    assert h["crackable"] is True          # nonce (M1) + MIC (M2)


def test_lone_m1_is_not_crackable_without_pmkid():
    from capture.wifi import WifiMonitor
    mon = WifiMonitor()
    mon.observe(_eapol_frame("aa:bb:cc:00:00:01", "de:ad:be:ef:00:09",
                             True, _M1))
    h = mon.report()["handshakes"][0]
    assert h["messages"] == [1]
    assert h["crackable"] is False and h["pmkid"] is False


def test_pmkid_in_m1_is_crackable_with_no_client():
    from capture.wifi import WifiMonitor
    mon = WifiMonitor()
    mon.observe(_eapol_frame("aa:bb:cc:00:00:01", "de:ad:be:ef:00:09",
                             True, _M1, pmkid=True))
    h = mon.report()["handshakes"][0]
    assert h["pmkid"] is True


def test_handshake_reaches_the_report_with_the_capture_not_compromise_caveat():
    import tempfile
    from capture.base import group_into_series
    from capture.pcap import PcapSource
    from out.narrate import narrate
    ap, sta = "aa:bb:cc:00:00:01", "de:ad:be:ef:00:09"
    frames = [
        _radiotap(_eapol_frame(ap, sta, True, _M1, pmkid=True)),
        _radiotap(_eapol_frame(ap, sta, False, _M2)),
    ]
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "hs.pcap"
        with open(path, "wb") as h:
            h.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535,
                                LINKTYPE_IEEE802_11_RADIOTAP))
            for i, fr in enumerate(frames):
                h.write(struct.pack("<IIII", 1_700_000_000 + i, 0,
                                    len(fr), len(fr)))
                h.write(fr)
        src = PcapSource(path)
        series = list(src.observations())
        text = " ".join(narrate(series, [], stats=src.stats,
                                source_name="hs.pcap").split())
    assert "WPA handshakes" in text
    assert "PMKID" in text and "crackable" in text
    assert "Capture is not compromise" in text
    assert f"{ap} ↔ {sta}" in text


def _write_pcap(path: Path, frames) -> None:
    """A radiotap-linktype pcap carrying `frames`, as a monitor capture is."""
    with open(path, "wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535,
                                 LINKTYPE_IEEE802_11_RADIOTAP))
        for i, frame in enumerate(frames):
            handle.write(struct.pack("<IIII", 1_700_000_000 + i, 0,
                                     len(frame), len(frame)))
            handle.write(frame)


def _run_read(path: Path):
    """Drive the real CLI entry point; return (exit_code, stdout, stderr)."""
    import io
    from contextlib import redirect_stdout, redirect_stderr
    import semantiq
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        # --max-memory-mb 0 so the test does not set an RLIMIT on the runner.
        code = semantiq.main(["read", "--max-memory-mb", "0", str(path)])
    return code, out.getvalue(), err.getvalue()


def test_cli_read_narrates_a_wifi_only_capture_not_nothing_decoded():
    """A monitor-mode capture with no IP must still produce a report.

    Regression: the read path bailed with "nothing in the capture could be
    decoded" and exit 1 whenever grouping produced no scored (IP) channel —
    discarding the whole WIRELESS section the narrator already builds. All
    beacons, probes and deauths is the ordinary shape of a Wi-Fi monitor
    capture, and the one place a protected network leaks its meaning, so it
    must be narrated. Driven through the CLI because the bug lived in cmd_read
    ABOVE narrate(), which the narrate-level tests never reached.
    """
    import tempfile
    frames = [
        _radiotap(_beacon("aa:bb:cc:00:00:01", "CorpWiFi")),
        _radiotap(_beacon("aa:bb:cc:00:00:02", "")),            # hidden SSID
        _radiotap(_probe_req("de:ad:be:ef:00:01", "HomeNet")),
    ] + [_radiotap(_deauth("aa:bb:cc:00:00:01", "de:ad:be:ef:00:01"))
         for _ in range(3)]
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "wifi_only.pcap"
        _write_pcap(path, frames)
        code, stdout, stderr = _run_read(path)
    flat = " ".join(stdout.split())
    assert code == 0, (code, stderr)
    assert "nothing in the capture could be decoded" not in stderr
    assert "WIRELESS (802.11 management)" in flat
    assert "CorpWiFi" in flat
    assert "HomeNet" in flat
    assert "A Wi-Fi monitor-mode capture" in flat        # the verdict line
    # The undecoded-frame explanation must match the capture it is in: these
    # frames carry no IP, they are not "an unhandled ethertype".
    assert "carry no IP" in flat
    assert "unhandled ethertype" not in flat


def test_cli_read_still_reports_nothing_for_a_truly_undecodable_capture():
    """The honest negative is preserved. Control-only 802.11 (ACKs) carries no
    IP and no management meaning, so there is genuinely nothing to narrate —
    the tool still exits 1, now naming the frame count so an operator can tell
    a read-but-empty capture from a file that was skipped.
    """
    import tempfile
    ack = bytes([0xD4, 0x00]) + b"\x00" * 10             # 802.11 ACK (control)
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "control_only.pcap"
        _write_pcap(path, [_radiotap(ack) for _ in range(5)])
        code, stdout, stderr = _run_read(path)
    assert code == 1
    assert "5 frame(s)" in stderr
    assert "none carried anything this tool decodes" in stderr


def test_glossary_covers_wifi_management_vocab():
    from out.glossary import terms_in
    found = {t.term for _, t in terms_in(
        "beacons name access points; a deauth flood; probe request SSIDs")}
    assert "802.11 / monitor mode / radiotap" in found


def _radiotap_sig(dot11: bytes, dbm: int, freq: int) -> bytes:
    """A radiotap header carrying a channel (bit 3) and a dBm signal (bit 5)."""
    present = 0x28                                   # bits 3 and 5
    fields = struct.pack("<HH", freq, 0) + struct.pack("<b", dbm)
    rt_len = 8 + len(fields)
    return struct.pack("<BBHI", 0, 0, rt_len, present) + fields + dot11


def _beacon_cap(bssid: str, ssid: str, privacy: bool) -> bytes:
    """A beacon whose capability Privacy bit is set (protected) or clear (open)."""
    cap = 0x0010 if privacy else 0x0000
    body = b"\x00" * 8 + b"\x64\x00" + struct.pack("<H", cap)
    body += _ssid_tag(ssid)
    return _mgmt(0x8, bssid, "ff:ff:ff:ff:ff:ff", bssid, body)


def test_radiotap_info_reads_signal_and_channel():
    from capture.decode import radiotap_info
    info = radiotap_info(_radiotap_sig(b"", -42, 2437)[:13])
    assert info == {"channel_mhz": 2437, "signal_dbm": -42}
    # Truncated and empty headers yield {}, never an exception.
    assert radiotap_info(b"") == {}
    assert radiotap_info(b"\x00\x00\x40\x00") == {}        # rt_len past the end


def test_signal_and_channel_reach_the_ap_record():
    from capture.wifi import WifiMonitor
    mon = WifiMonitor()
    b = _beacon("aa:bb:cc:00:00:01", "CorpWiFi")
    for dbm in (-60, -40, -50):                 # strongest (-40) must win
        mon.observe(b, radiotap=_radiotap_sig(b"", dbm, 5180)[:13])
    ap = mon.report()["aps"]["aa:bb:cc:00:00:01"]
    assert ap["signal_dbm"] == -40              # closest to zero
    assert ap["signal_mean"] == -50             # (-60-40-50)/3
    assert ap["channel"] == 36 and ap["band"] == "5 GHz"


def test_implausible_signal_samples_are_dropped():
    from capture.wifi import WifiMonitor
    mon = WifiMonitor()
    b = _beacon("aa:bb:cc:00:00:01", "CorpWiFi")
    mon.observe(b, radiotap=_radiotap_sig(b"", -40, 2412)[:13])
    mon.observe(b, radiotap=_radiotap_sig(b"", 10, 2412)[:13])    # bogus +10 dBm
    mon.observe(b, radiotap=_radiotap_sig(b"", -50, 2412)[:13])
    ap = mon.report()["aps"]["aa:bb:cc:00:00:01"]
    assert ap["signal_dbm"] == -40        # the +10 outlier is not the strongest
    assert ap["signal_mean"] == -45       # and it is not in the mean either


def test_probe_request_carries_client_signal():
    from capture.wifi import WifiMonitor
    mon = WifiMonitor()
    mon.observe(_probe_req("de:ad:be:ef:00:01", "HomeNet"),
                radiotap=_radiotap_sig(b"", -33, 2412)[:13])
    cs = mon.report()["client_signal"]["de:ad:be:ef:00:01"]
    assert cs["signal_dbm"] == -33


def test_open_network_detected_from_privacy_bit():
    from capture.wifi import WifiMonitor
    mon = WifiMonitor()
    mon.observe(_beacon_cap("aa:bb:cc:00:00:01", "GuestWiFi", privacy=False))
    mon.observe(_beacon_cap("aa:bb:cc:00:00:02", "CorpWiFi", privacy=True))
    rep = mon.report()
    assert rep["aps"]["aa:bb:cc:00:00:01"]["open"] is True
    assert rep["aps"]["aa:bb:cc:00:00:02"]["open"] is False
    assert rep["open_networks"] == ["aa:bb:cc:00:00:01"]


def test_deauth_flood_flagged_by_rate_not_just_counted():
    from capture.wifi import WifiMonitor
    mon = WifiMonitor()
    # 300 deauths to one client inside 5 s — 60/s, far past any roam.
    for i in range(300):
        mon.observe(_deauth("aa:bb:cc:00:00:01", "de:ad:be:ef:00:01"),
                    ts=1000.0 + i * (5.0 / 300))
    # a lone, sparse disconnect pair must NOT be flagged.
    mon.observe(_deauth("aa:bb:cc:00:00:09", "de:ad:be:ef:00:02"), ts=2000.0)
    dz = mon.report()["deauths"]
    assert dz["flood"] is True
    flooded = [p for p in dz["pairs"] if p["flood"]]
    assert len(flooded) == 1
    assert flooded[0]["dst"] == "de:ad:be:ef:00:01"
    assert flooded[0]["rate_per_s"] > 2.0
    calm = [p for p in dz["pairs"] if p["dst"] == "de:ad:be:ef:00:02"]
    assert calm and calm[0]["flood"] is False


def test_deauth_from_a_group_source_is_ignored():
    from capture.wifi import WifiMonitor
    mon = WifiMonitor()
    # A real unicast attacker, and noise with group-address "sources" (an
    # mDNS multicast and broadcast) that must not become attacking stations.
    for _ in range(30):
        mon.observe(_deauth("aa:bb:cc:00:00:01", "de:ad:be:ef:00:01"), ts=1.0)
    mon.observe(_deauth("01:00:5e:00:00:fb", "de:ad:be:ef:00:02"), ts=1.0)
    mon.observe(_deauth("ff:ff:ff:ff:ff:ff", "de:ad:be:ef:00:03"), ts=1.0)
    dz = mon.report()["deauths"]
    srcs = {s["src"] for s in dz["sources"]}
    assert srcs == {"aa:bb:cc:00:00:01"}       # only the real station
    assert dz["total"] == 30                    # group-sourced frames dropped


def test_deauth_to_a_broadcast_target_is_still_counted():
    from capture.wifi import WifiMonitor
    mon = WifiMonitor()
    # A unicast AP deauthing the broadcast address IS a real "kick everyone".
    for _ in range(5):
        mon.observe(_deauth("aa:bb:cc:00:00:01", "ff:ff:ff:ff:ff:ff"))
    dz = mon.report()["deauths"]
    assert dz["total"] == 5
    assert dz["sources"][0]["src"] == "aa:bb:cc:00:00:01"


def test_deauth_without_timestamps_still_counts_but_cannot_flood_on_rate():
    from capture.wifi import WifiMonitor
    mon = WifiMonitor()
    for _ in range(30):                         # no ts: rate unknown
        mon.observe(_deauth("aa:bb:cc:00:00:01", "de:ad:be:ef:00:01"))
    dz = mon.report()["deauths"]
    assert dz["total"] == 30
    assert dz["pairs"][0]["rate_per_s"] is None
    assert dz["flood"] is False                 # 30 < absolute-count threshold


def test_deauth_sources_aggregate_one_attacker_across_targets():
    from capture.wifi import WifiMonitor
    mon = WifiMonitor()
    attacker = "ac:8f:a9:41:d9:b8"
    for tgt in ("e2:22:a2:53:9c:85", "36:68:e7:c7:d3:9e", "ec:6c:9a:a1:b4:29"):
        for _ in range(250):                    # past the absolute flood count
            mon.observe(_deauth(attacker, tgt), ts=1000.0)
    dz = mon.report()["deauths"]
    assert dz["flood"] is True
    top = dz["sources"][0]
    assert top["src"] == attacker
    assert top["targets"] == 3
    assert top["count"] == 750
    assert top["flood"] is True


def test_summary_rolls_up_bands_open_hidden_and_randomized():
    from capture.wifi import WifiMonitor
    mon = WifiMonitor()
    mon.observe(_beacon_cap("aa:bb:cc:00:00:01", "CorpWiFi", privacy=True),
                radiotap=_radiotap_sig(b"", -40, 2412)[:13])   # 2.4 GHz
    mon.observe(_beacon_cap("aa:bb:cc:00:00:02", "GuestWiFi", privacy=False),
                radiotap=_radiotap_sig(b"", -50, 5180)[:13])   # 5 GHz, open
    mon.observe(_beacon_cap("aa:bb:cc:00:00:03", "", privacy=True),
                radiotap=_radiotap_sig(b"", -60, 5180)[:13])   # hidden, 5 GHz
    mon.observe(_probe_req("02:11:22:33:44:55", "HomeNet"))    # randomised MAC
    mon.observe(_probe_req("cc:6a:10:3e:38:d3", "HomeNet"))    # real MAC
    s = mon.report()["summary"]
    assert s["aps"] == 3
    assert s["bands"] == {"2.4 GHz": 1, "5 GHz": 2}
    assert s["open"] == 1 and s["hidden"] == 1
    assert s["clients"] == 2 and s["randomized"] == 1


def test_most_probed_counts_distinct_clients_per_name():
    from capture.wifi import WifiMonitor
    mon = WifiMonitor()
    mon.observe(_probe_req("de:ad:be:ef:00:01", "HomeNet"))
    mon.observe(_probe_req("de:ad:be:ef:00:01", "HomeNet"))   # same client again
    mon.observe(_probe_req("de:ad:be:ef:00:02", "HomeNet"))   # second client
    mon.observe(_probe_req("de:ad:be:ef:00:03", ""))          # broadcast only
    most = dict(mon.report()["most_probed"])
    assert most["HomeNet"] == 2                 # two distinct clients, not three probes
    assert "<broadcast>" not in most


def test_multi_bssid_flags_a_shared_ssid():
    from capture.wifi import WifiMonitor
    mon = WifiMonitor()
    mon.observe(_beacon("aa:bb:cc:00:00:01", "SharedNet"))
    mon.observe(_beacon("aa:bb:cc:00:00:02", "SharedNet"))
    mon.observe(_beacon("aa:bb:cc:00:00:03", "SoloNet"))
    multi = mon.report()["multi_bssid"]
    assert len(multi) == 1
    assert multi[0]["ssid"] == "SharedNet" and multi[0]["bssids"] == 2


def _rsn_ie(akm_types, mfpr=False, mfpc=False) -> bytes:
    """An RSN information element (tag 48) with the given AKM suite types."""
    body = b"\x01\x00"                                  # version 1
    body += b"\x00\x0f\xac\x04"                         # group cipher: CCMP
    body += b"\x01\x00" + b"\x00\x0f\xac\x04"           # 1 pairwise: CCMP
    body += struct.pack("<H", len(akm_types))
    for t in akm_types:
        body += b"\x00\x0f\xac" + bytes([t])
    caps = (0x0040 if mfpr else 0) | (0x0080 if mfpc else 0)
    body += struct.pack("<H", caps)
    return bytes([48, len(body)]) + body


def _beacon_ies(bssid, ssid, privacy, extra=b"") -> bytes:
    cap = 0x0010 if privacy else 0x0000
    body = b"\x00" * 8 + b"\x64\x00" + struct.pack("<H", cap)
    body += _ssid_tag(ssid) + extra
    return _mgmt(0x8, bssid, "ff:ff:ff:ff:ff:ff", bssid, body)


def _data_frame(to_ds, from_ds, bssid, sta, protected=True, payload=b"\x00" * 20):
    fc0 = 0x08                                          # data, subtype 0
    fc1 = ((0x01 if to_ds else 0) | (0x02 if from_ds else 0)
           | (0x40 if protected else 0))
    frame = bytes([fc0, fc1]) + b"\x00\x00"
    b = bytes.fromhex(bssid.replace(":", ""))
    s = bytes.fromhex(sta.replace(":", ""))
    if to_ds and not from_ds:                           # addr1=BSSID addr2=STA
        frame += b + s + b"\xff" * 6
    else:                                               # addr1=STA addr2=BSSID
        frame += s + b + b"\xcc" * 6
    return frame + b"\x00\x00" + payload


def test_security_pmf_wps_generation_from_beacon_ies():
    from capture.wifi import WifiMonitor
    mon = WifiMonitor()
    wps = bytes([221, 4]) + b"\x00\x50\xf2\x04"         # WPS vendor IE
    ht = bytes([45, 4]) + b"\x00\x00\x00\x00"           # HT capabilities
    mon.observe(_beacon_ies("aa:bb:cc:00:00:01", "SecureNet", privacy=True,
                            extra=_rsn_ie([8], mfpr=True) + wps + ht))
    ap = mon.report()["aps"]["aa:bb:cc:00:00:01"]
    assert ap["security"] == "WPA3-SAE"
    assert ap["pmf"] == "required"
    assert ap["wps"] is True
    assert ap["generation"] == "Wi-Fi 4" and ap["open"] is False


def test_security_falls_back_to_wep_and_open():
    from capture.wifi import WifiMonitor
    mon = WifiMonitor()
    mon.observe(_beacon_ies("aa:bb:cc:00:00:02", "OldNet", privacy=True))
    mon.observe(_beacon_ies("aa:bb:cc:00:00:03", "FreeNet", privacy=False))
    aps = mon.report()["aps"]
    assert aps["aa:bb:cc:00:00:02"]["security"] == "WEP"      # privacy, no RSN
    assert aps["aa:bb:cc:00:00:03"]["security"] == "open"
    assert aps["aa:bb:cc:00:00:03"]["open"] is True


def test_association_map_from_data_frame_addressing():
    from capture.wifi import WifiMonitor
    mon = WifiMonitor()
    ap_mac = "aa:bb:cc:00:00:01"
    # Two stations, both on this AP, frames encrypted (protected) — addressing
    # is still read. One ToDS (uplink), one FromDS (downlink).
    mon.observe(_data_frame(True, False, ap_mac, "de:ad:be:ef:00:01"))
    mon.observe(_data_frame(False, True, ap_mac, "de:ad:be:ef:00:02"))
    mon.observe(_data_frame(True, False, ap_mac, "de:ad:be:ef:00:01"))
    # A FromDS frame to a broadcast address is the AP to everyone, not a client.
    mon.observe(_data_frame(False, True, ap_mac, "ff:ff:ff:ff:ff:ff"))
    rep = mon.report()
    top = rep["associations"]["top_aps"]
    assert top and top[0]["bssid"] == ap_mac
    assert top[0]["clients"] == 2                        # broadcast not counted
    assert rep["associations"]["stations"] == 2
    assert rep["summary"]["associated_stations"] == 2


def test_summary_security_mix_channels_and_no_pmf():
    from capture.wifi import WifiMonitor
    mon = WifiMonitor()
    # WPA2-PSK, PMF off (deauth-vulnerable), on 5 GHz ch 36.
    mon.observe(_beacon_ies("aa:bb:cc:00:00:01", "A", True, _rsn_ie([2])),
                radiotap=_radiotap_sig(b"", -40, 5180)[:13])
    # WPA3-SAE, PMF required, on 2.4 GHz ch 1.
    mon.observe(_beacon_ies("aa:bb:cc:00:00:02", "B", True,
                            _rsn_ie([8], mfpr=True)),
                radiotap=_radiotap_sig(b"", -50, 2412)[:13])
    rep = mon.report()
    s = rep["summary"]
    assert s["security"].get("WPA2-PSK") == 1
    assert s["security"].get("WPA3-SAE") == 1
    assert s["no_pmf"] == 1                               # only the WPA2 one
    chans = {(c["band"], c["channel"]) for c in rep["channels"]}
    assert ("5 GHz", 36) in chans and ("2.4 GHz", 1) in chans


def test_evil_twin_flagged_on_security_mismatch():
    from capture.wifi import WifiMonitor
    mon = WifiMonitor()
    # Same SSID, one protected and one OPEN — the classic twin shape.
    mon.observe(_beacon_ies("aa:bb:cc:00:00:01", "CorpWiFi", True, _rsn_ie([2])))
    mon.observe(_beacon_ies("de:ad:be:ef:00:09", "CorpWiFi", False))
    # Same SSID, both WPA2 — ordinary mesh, not suspicious.
    mon.observe(_beacon_ies("aa:bb:cc:00:00:03", "MeshNet", True, _rsn_ie([2])))
    mon.observe(_beacon_ies("aa:bb:cc:00:00:04", "MeshNet", True, _rsn_ie([2])))
    multi = {m["ssid"]: m for m in mon.report()["multi_bssid"]}
    assert multi["CorpWiFi"]["suspicious"] is True
    assert multi["MeshNet"]["suspicious"] is False


def test_focus_wireless_narrows_to_ssid_but_keeps_summary():
    from capture.wifi import WifiMonitor
    from out.inventory import focus_wireless
    mon = WifiMonitor()
    mon.observe(_beacon("aa:bb:cc:00:00:01", "Target"))
    mon.observe(_beacon("aa:bb:cc:00:00:02", "Other"))
    full = mon.report()
    focused = focus_wireless(full, ssid="target")       # case-insensitive
    assert set(focused["aps"]) == {"aa:bb:cc:00:00:01"}
    assert focused["summary"]["aps"] == 2               # summary stays whole
    assert focused["_focus"]["matched"] == 1
    # No filter returns the object unchanged.
    assert focus_wireless(full) is full


def test_wifi_csv_export_has_a_row_per_ap():
    import csv
    import tempfile
    from out.sinks import write_wifi_csv
    from capture.wifi import WifiMonitor
    mon = WifiMonitor()
    mon.observe(_beacon_ies("aa:bb:cc:00:00:01", "Net", True, _rsn_ie([8])))
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "aps.csv"
        rows = write_wifi_csv(path, mon.report())
        assert rows == 1
        with open(path) as handle:
            data = list(csv.DictReader(handle))
    assert data[0]["bssid"] == "aa:bb:cc:00:00:01"
    assert data[0]["security"] == "WPA3-SAE"
    assert data[0]["ssid"] == "Net"


def _run_all():
    import traceback

    tests = sorted(
        (n, f) for n, f in globals().items()
        if n.startswith("test_") and callable(f)
    )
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
