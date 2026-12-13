# AliasSeal

A build job can publish a new Lambda version. Should it also be able to send traffic there?

I wrote a [release gate](service/gate.py) for a small [event scrubber](workload/release.py). Each signed approval names the package hash, the move between versions and the current revision of the `live` alias. Rolling back restores the old version but changes that revision, so replaying the first approval fails even while its signature is valid.

## Run the tests

Use Python 3.12 in a virtual environment. The tests run without AWS credentials.

```sh
python -m pip install --require-hashes -r requirements.lock
python -m unittest discover -s tests -v
```
