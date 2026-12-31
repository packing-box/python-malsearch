# Installation

MalSearch requires Python 3.10 or later. It is available on [PyPI](https://pypi.org/project/malsearch/):

```sh
pip install malsearch
```

This installs the `malsearch` command and the `malsearch` Python package.

To only use the command, you can install it in its own environment with [`pipx`](https://pipx.pypa.io):

```sh
pipx install malsearch
```

To use the Python package, a virtual environment keeps its dependencies apart from those of your system:

```sh
python3 -m venv venv
source venv/bin/activate
pip install malsearch
```

Check the installation by displaying the help message, which also gives the installed version:

```sh
malsearch --help
```

## Upgrading

The services change their APIs from time to time, so keep MalSearch up to date:

```sh
pip install --upgrade malsearch
```

## Optional dependencies

| Package | Used for |
|:--|:--|
| [`tqdm`](https://pypi.org/project/tqdm/) | a progress bar when downloading several samples |
| [`codext`](https://pypi.org/project/codext/) | decoding the content served by [Malware-Feed](clients/malwarefeed.md) (Python's `codecs` is used otherwise) |

```sh
pip install malsearch tqdm
pip install malsearch[codext]
```

## From source

```sh
git clone https://github.com/packing-box/python-malsearch
cd python-malsearch
pip install .
```

Next, [configure](configuration.md) your API keys.
