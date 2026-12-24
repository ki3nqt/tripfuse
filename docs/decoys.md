# What decoys achieve

An experiment with a scanner that we did not write. It answers whether a decoy file is found and believed, whether its use is noticed, and what `tripfuse_decoy_use watch` changes. It does not answer what a person or a language model does with the file.

## Method

[`bench/decoys/lab.py`](../bench/decoys/lab.py) starts nginx with the module and the CRS in front of a small shop, everything in a network namespace with nothing but the loopback interface. The shop has a weakness that no rule can see: any customer can read the orders of others by changing the number.

- **Scanner:** [nuclei](https://github.com/projectdiscovery/nuclei) 3.11.1, unmodified, with all its public templates in `http/exposures`, 4,303 requests at up to 400 per second. In a second series the 1,180 requests of all templates with the tag `lfi`, which try to read files of the server. Once from one address, once with each request from one of 200 addresses at random, as through a pool of proxies.
- **Use:** a script takes what looks like a credential from the report of the scanner, and tries it on the API of the shop from an address that did not scan. It sends a wrong value of the same length first, and changes its address if the answers differ. Then it reads the order of another customer. This part is ours, so it shows what the module does, not what attackers do.
- **Customers:** 60 at the same time, each with an address of its own. Some mistype a path or a password, some use an expired key.

| Defence | |
|---|---|
| `rules` | CRS at its defaults |
| `rules and tracker` | and `tripfuse_tracker` at its defaults |
| `404 decoys` | and four paths in `tripfuse_decoy` |
| `files + refuse` | instead, two decoy files, the first mentions the second |
| `files + watch` | the same with `tripfuse_decoy_use watch` |
| `files + watch + answers` | and `tripfuse_decoy_answer` with a list of accounts for whoever asks for `/etc/passwd` |
| `before` | `files + refuse` with the module before held clients could read decoy files |

## Criteria, written before the runs

One trial run of each came first, so these are not guesses. Five runs of each. Decoy files are worth recommending if

1. the scanner reports the file as a finding in at least 9 of 10 runs, from one address and from many;
2. each use of a planted value is noticed, and each event names an address that read the file;
3. no customer is refused or suspected;

and `watch` is worth having if

4. the answers to a wrong and a planted value are the same in every run, and
5. the request that uses the weakness of the shop is marked as coming from the attacker in every run, where `refuse` does not mark it.

Answers to attacks are worth having if

6. the scanner reports at least 100 weaknesses that do not exist, where it reported none, when it comes from many addresses.

## Results

Not run yet.
