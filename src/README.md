# Python source

[dualgate](dualgate/README.md) is the installable package. [pyproject.toml](../pyproject.toml) takes the distribution version from `dualgate.__version__` and includes the JSON schemas as package data.

Keep the runtime compatible with the Python 3.10 standard library. Check packaging with `python -B scripts/check_wheel.py` from the checkout root. Keep generated build outputs outside this tree.
