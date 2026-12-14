from pathlib import Path
from setuptools import setup, find_packages

README = Path(__file__).with_name("README.md")

setup(
    name="gemini-page-cli",
    version="0.1.0",
    description="CLI remote controller for a dedicated signed-in Gemini Web page over Chrome CDP.",
    long_description=README.read_text(encoding="utf-8") if README.is_file() else "",
    long_description_content_type="text/markdown",
    license="MIT",
    python_requires=">=3.11",
    packages=find_packages(),
    install_requires=["click>=8.1.0,<9.0.0", "websocket-client>=1.6,<2.0", "cli-anything-chrome>=0.2.0"],
    entry_points={"console_scripts": ["page-cli=page_cli.cli:cli"]},
)
