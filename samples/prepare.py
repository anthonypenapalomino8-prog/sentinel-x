"""Generates the fake-secret demo file at runtime so no token-shaped string is ever committed
(GitHub push protection would block it). The value is random-looking, fake, and not a credential."""
from pathlib import Path

HERE = Path(__file__).parent


def ensure_demo_secret() -> Path:
    path = HERE / "vulnerable-python" / "settings_demo.py"
    token = "ghp_" + "x7Kq2LmN9v" + "B4tR8wZc3Y" + "dF6hJ1sP5a" + "E0uGoV"  # assembled to avoid literal scanning
    path.write_text('"""Generated demo file with a FAKE token-shaped string. Not a real credential."""\n'
                    f'GITHUB_TOKEN = "{token}"  # fake demo value\n')
    return path


if __name__ == "__main__":
    print(ensure_demo_secret())
