"""PyInstaller console entrypoint for gemini-page-cli.exe."""
import multiprocessing
import sys


def main() -> None:
    multiprocessing.freeze_support()
    from page_cli.exe_entry import main as exe_main

    sys.exit(exe_main())


if __name__ == "__main__":
    main()
