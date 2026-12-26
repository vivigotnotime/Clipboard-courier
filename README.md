# Ephemera

[![tests](https://github.com/vivigotnotime/Clipboard-courier/actions/workflows/tests.yml/badge.svg)](https://github.com/vivigotnotime/Clipboard-courier/actions/workflows/tests.yml)

End-to-end encrypted, forward-secret clipboard sharing between devices enrolled in an organizational PKI.
Coursework for ST6051CEM Practical Cryptography.

Ephemera shares clipboard text and screenshots between approved devices using one-time keys that vanish after every transfer.
Signed, end-to-end encrypted and built on its own certificate authority, it keeps each item private even if devices are compromised later.

> Work in progress. Full setup and usage instructions will be added before submission.
> The code's internal package name is `courier`.

## Running the tests

```sh
python -m venv .venv
source .venv/bin/activate        # fish: source .venv/bin/activate.fish
pip install -r requirements.txt
pytest
```

## Design

See [`docs/design-notes.md`](docs/design-notes.md) for the cryptographic design and threat model,
and [`docs/roadmap.md`](docs/roadmap.md) for progress.
