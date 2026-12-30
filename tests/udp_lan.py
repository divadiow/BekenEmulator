"""Check the CLI and exchange UDP traffic between two bundled Beken guests."""
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
SIM = ROOT / ("bekensim.exe" if os.name == "nt" else "bekensim")
IMAGE = ROOT / "firmwares/OpenBK7231T_QIO_1.18.300_obkConfig_staOpen_BekenSim_netTraffic.bin"
CMD = [SIM, IMAGE, "-key", "TUYA", "--only-uart"]
AP = ["--wifi-peer", "ap", "--wifi-ssid", "BekenSim"]


def received(path, sender, receiver):
    # Read complete Ethernet records only. The emulator is still writing.
    if not path.exists():
        return False
    with path.open("rb") as f:
        f.read(24)
        while len(header := f.read(16)) == 16:
            size = struct.unpack_from("<I", header, 8)[0]
            frame = f.read(size)
            if len(frame) != size:
                break
            ip = frame[14:]
            if frame[12:14] != b"\x08\x00" or len(ip) < 28 or ip[9] != 17:
                continue
            udp = ip[(ip[0] & 15) * 4:]
            if ip[12:20] == sender + receiver and len(udp) >= 56 and udp[2:4] == struct.pack("!H", 123):
                return True
    return False


class UdpLan(unittest.TestCase):
    def test_invalid_options(self):
        lan = ["--udp-lan", "24000:2:1"]
        cases = [(lan, "requires a Beken chip"),
                 (AP + lan + ["--net-out"], "without --net-out"),
                 (AP + ["--udp-lan-faults", "1:0:0"], "needs --udp-lan"),
                 (AP + lan + ["--udp-lan-faults", "60001:0:0"], "MS 0-60000")]
        for spec in ("x:2:1", "65535:2:1", "24000:33:1", "24000:2:0"):
            cases.append((AP + ["--udp-lan", spec], "bad --udp-lan"))
        with tempfile.TemporaryDirectory() as tmp:
            for args, message in cases:
                with self.subTest(args=args):
                    p = subprocess.run(CMD + args, cwd=tmp, capture_output=True, timeout=10)
                    self.assertEqual(p.returncode, 1)
                    self.assertIn(message.encode(), p.stdout + p.stderr)

    def test_two_guests(self):
        # Use each guest's NTP client to generate requests. Neither needs to serve NTP.
        with tempfile.TemporaryDirectory() as tmp:
            guests = []
            try:
                for node in (1, 2):
                    work = Path(tmp) / str(node)
                    work.mkdir()
                    peer = 102 - node
                    args = ["--udp-lan", f"24000:2:{node}", "--pcap-ip", "ip.pcap",
                            "--net-http-get", f"/cm?cmnd=ntp_setServer%20192.168.1.{peer}"]
                    guests.append(subprocess.Popen(CMD + AP + args, cwd=work, stdout=subprocess.DEVNULL))
                a, b = socket.inet_aton("192.168.1.100"), socket.inet_aton("192.168.1.101")
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    for proc in guests:
                        self.assertIsNone(proc.poll(), "guest exited early, check UDP ports 24000-24001")
                    if (received(Path(tmp) / "1/ip.pcap", b, a) and
                            received(Path(tmp) / "2/ip.pcap", a, b)):
                        return
                    time.sleep(0.2)
                self.fail("missing peer UDP request in one or both captures")
            finally:
                for proc in guests:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    unittest.main(verbosity=2)
