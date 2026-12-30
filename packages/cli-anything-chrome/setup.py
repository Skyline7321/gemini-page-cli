from pathlib import Path
from setuptools import setup, find_namespace_packages

README = Path(__file__).with_name("README.md")

setup(
    name="cli-anything-chrome",
    version="0.3.1",
    description="Drive a real Chromium/Chrome through CDP from the command line (Windows-ported agent harness).",
    long_description=README.read_text(encoding="utf-8") if README.is_file() else "",
    long_description_content_type="text/markdown",
    license="MIT",
    packages=find_namespace_packages(include=["cli_anything*"]),
    package_data={"cli_anything.chrome": ["tests/*.md"]},
    install_requires=["click>=8.1.0,<9.0.0", "websocket-client>=1.6,<2.0"],
    entry_points={
        "console_scripts": [
            "cli-anything-chrome=cli_anything.chrome.chrome_cli:main",
        ]
    },
    python_requires=">=3.10",
)
