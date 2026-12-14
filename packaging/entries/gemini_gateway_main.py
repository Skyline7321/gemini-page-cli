"""PyInstaller console entrypoint for gemini-gateway.exe."""
import multiprocessing
import sys


def main() -> None:
    multiprocessing.freeze_support()
    from gateway.cli import cli

    cli(prog_name="gemini-gateway")


if __name__ == "__main__":
    main()
