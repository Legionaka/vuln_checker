"""Change only LIVE_DEMO in the root .env without printing any values."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
ENV_PATH = ROOT / ".env"
EXAMPLE_PATH = ROOT / ".env.example"


def set_live_demo(enabled: bool) -> None:
    """Preserve every other environment line and update the demo flag."""
    if not ENV_PATH.exists():
        ENV_PATH.write_bytes(EXAMPLE_PATH.read_bytes())
    lines = ENV_PATH.read_text(encoding="utf-8").splitlines()
    output: list[str] = []
    found = False
    for line in lines:
        if line.startswith("LIVE_DEMO="):
            output.append(f"LIVE_DEMO={'true' if enabled else 'false'}")
            found = True
        else:
            output.append(line)
    if not found:
        output.append(f"LIVE_DEMO={'true' if enabled else 'false'}")
    ENV_PATH.write_text("\n".join(output) + "\n", encoding="utf-8")
    print(f"LIVE_DEMO {'enabled' if enabled else 'disabled'}; .env values were not displayed.")


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1].lower() not in {"true", "false"}:
        raise SystemExit("usage: python scripts/toggle_live_demo.py true|false")
    set_live_demo(sys.argv[1].lower() == "true")
