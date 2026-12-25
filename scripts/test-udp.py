"""Run the Windows client against a local Rust peer in the same network namespace."""
import argparse
from pathlib import Path
import re
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("roundtrip", type=Path, help="native Rust roundtrip test executable")
    parser.add_argument("client", type=Path, help="gtc_udp_test.exe")
    parser.add_argument("--wine", default="wine")
    args = parser.parse_args()
    with subprocess.Popen(
        [args.roundtrip.resolve(), "windows_udp_fixture", "--ignored", "--nocapture"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ) as peer:
        try:
            for line in peer.stdout:
                match = re.fullmatch(r"GTC_FIXTURE (\d+)", line.strip())
                if match:
                    subprocess.run([args.wine, args.client.resolve(), match[1]], check=True, timeout=25)
                    break
            else:
                raise RuntimeError("The WireGuard fixture did not start")
        finally:
            peer.stdin.close()
            print(peer.stdout.read(), end="")
            if peer.wait() != 0:
                raise RuntimeError("The WireGuard fixture failed")


if __name__ == "__main__":
    main()
