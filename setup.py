from setuptools import setup, find_packages

setup(
    name="reconbot",
    version="1.0.0",
    packages=find_packages(),
    python_requires=">=3.11",
    install_requires=[
        "typer[all]>=0.12",
        "rich>=13.7",
        "aiohttp>=3.9",
        "dnspython>=2.6",
        "python-whois>=0.9",
        "pydantic>=2.7",
        "pydantic-settings>=2.3",
        "jinja2>=3.1",
        "aiosqlite>=0.20",
        "tenacity>=8.3",
        "python-dotenv>=1.0",
        "shodan>=1.31",
        "requests>=2.31",
        "networkx>=3.3",
        "plotly>=5.22",
        "pandas>=2.2",
    ],
    entry_points={
        "console_scripts": [
            "reconbot=reconbot.cli:main",
        ],
    },
)
