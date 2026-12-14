"""PyInstaller console entrypoint for page-cli.exe."""
import multiprocessing
import sys


def main() -> None:
    multiprocessing.freeze_support()
    from page_cli.cli import cli

    cli(prog_name="page-cli")


if __name__ == "__main__":
    main()
