# hl-order-wire-check

Offline checker for unsigned exchange order wire envelopes, price and size grids, flags, and nonce windows.

[![Checks](https://github.com/bde-labs/hl-order-wire-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/hl-order-wire-check/actions/workflows/checks.yml) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.10+, zero dependencies):

```sh
# Run without installing on a request file with an asset metadata file
uvx --from git+https://github.com/bde-labs/hl-order-wire-check hl-order-wire-check --meta meta.json requests.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/hl-order-wire-check
hl-order-wire-check --json --meta meta.json requests.json

# Or clone the repository and run on the bundled synthetic samples
git clone https://github.com/bde-labs/hl-order-wire-check.git && cd hl-order-wire-check
python3 -B -m hl_order_wire_check --meta samples/meta.json samples/valid.json
python3 -B -m hl_order_wire_check --json --meta samples/meta.json samples/bad.json
```

Example output from `samples/valid.json` (exits 0):

```text
samples/valid.json:req-order verdict: ok
samples/valid.json:req-cancel verdict: ok
samples/valid.json:req-cancel-cloid verdict: ok
samples/valid.json:req-modify verdict: ok
samples/valid.json:req-schedule verdict: ok
```

Example output from `samples/bad.json` (exits 1):

```text
samples/bad.json:bad-grid grid error: action.orders[0].p: expected positive canonical decimal string
samples/bad.json:bad-grid grid error: action.orders[0].s: too many size decimal places
samples/bad.json:bad-grid verdict: fail
samples/bad.json:bad-shape shape error: action.orders[0].t.limit.tif: expected Alo, Ioc, or Gtc
samples/bad.json:bad-shape verdict: fail
samples/bad.json:bad-flags flags error: action.f: expected true or omitted
samples/bad.json:bad-flags verdict: fail
samples/bad.json:bad-nonce nonce error: nonce: expected nonce inside open time window
samples/bad.json:bad-nonce nonce error: expiresAfter: expiry is before now
samples/bad.json:bad-nonce nonce error: action.time: expected at least five seconds after now
samples/bad.json:bad-nonce verdict: fail
```

## Overview

An offline engineering demo for checking made-up unsigned exchange requests against a supplied synthetic asset list. Python 3.10 or newer is required; there are no third-party dependencies or network calls. Run `bash check` to run the offline unit tests and sample checks.

## Input and checks

The metadata file (`--meta`) contains `perps` and `spot` arrays with `name` and `szDecimals`. Each request file contains `now_ms`, a `signers` object mapping labels to stored nonce lists, and a `requests` array. The checker reports shape, grid, flag, and nonce findings in order. JSON output (`--json`) also includes totals.

Exit `0` means no errors, `1` means at least one validation error, and `2` means invalid arguments or input files. All files are validated before output is produced.

## Rule notes and scope

This is not trading or investment advice, and makes no claim about any asset or price. It is not a signing library; signature correctness is out of scope. Passing does not mean the exchange will accept a request. The tool does not know live order books or real asset lists.

For spot price `0.0001234`, documentation prose refers to size decimals "greater than 2", while the `8 - szDecimals` formula rejects it at `szDecimals = 2` as well. This checker applies the formula. The SDK's `float_to_wire(-0.0)` can produce `-0`; this checker rejects that representation under its positive canonical decimal text rule.

## Contributing

Bug reports, edge-case fixtures, and feedback are welcome via [Issues](https://github.com/bde-labs/hl-order-wire-check/issues) and [Discussions](https://github.com/bde-labs/hl-order-wire-check/discussions). Run `bash check` locally before opening a pull request.
