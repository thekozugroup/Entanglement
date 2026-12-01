# Replay the public signing challenges

Run the following from the recorded checkout with OpenSSL installed.

```sh
python3 docs/testing/production-review/evidence/candidate-e618d002/independent-transition/check-public-challenges.py
```

The verifier checks all eight input digests in each of the two signing receipts. OpenSSL verifies signatures over each original challenge using the previously stored identity and a newly generated identity. A one-byte change to each challenge yields a verification failure with both public keys.

The earlier evidence commit recorded the generated public key's digest, but Git's general rule for PEM files excluded the public file from that commit. The copy named `previous-new-public.pub` supplies those exact bytes for replay. The current assessment includes its generated public key under the original name. Both are public Ed25519 verification keys. [Earlier receipt](../../candidate-58e8db17/independent-transition/receipt.json) · [Current receipt](receipt.json) · [Replay results](public-challenge-replay.json)
