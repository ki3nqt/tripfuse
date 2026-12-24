# What decoys achieve

An experiment with a scanner that we did not write. It answers whether a decoy file is found and believed, whether its use is noticed, and what `tripfuse_decoy_use watch` changes. It does not answer what a person or a language model does with the file.

## Method

[`bench/decoys/lab.py`](../bench/decoys/lab.py) starts nginx with the module and the CRS in front of a small shop, everything in a network namespace with nothing but the loopback interface. The shop has a weakness that no rule can see: any customer can read the orders of others by changing the number.

- **Scanner:** [nuclei](https://github.com/projectdiscovery/nuclei) 3.11.1, unmodified, with all its public templates in `http/exposures`, 4,303 requests at up to 400 per second. In a second series the 1,180 requests of all templates with the tag `lfi`, which try to read files of the server. Once from one address, once with each request from one of 200 addresses at random, as through a pool of proxies.
- **Use:** a script takes what looks like a credential from the report of the scanner, and tries it on the API of the shop from an address that did not scan. It sends a wrong value of the same length first, and changes its address if the answers differ. Then it reads the order of another customer. This part is ours, so it shows what the module does, not what attackers do.
- **Customers:** 60 at the same time, each with an address of its own. Some mistype a path or a password, some use an expired key.

| Defence | |
|---|---|
| `rules` | CRS at its defaults, and one rule of ours against requests for `/etc/passwd`. All defences have both |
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

2026-12-24, nginx 1.30.9, CRS 4.32.0, module at `b28a850`, five runs of each. A range is the lowest and the highest run.

**When is a client singled out?** Requests before one touches a decoy or is held:

| | From one address | From 200 addresses |
|---|---:|---:|
| `rules and tracker` | 30 to 33 | 3,320 to 3,972 |
| `404 decoys` | 0 to 31 | 8 to 145 |
| `files + refuse` | 30 to 33 | 32 to 271 |

This is not how long the scan stays unnoticed. In 12 later runs (module at `eb775fe`) a rule matched one of the first seven requests, whatever the defence, and the rules alone refuse more than half of the scan. A rule says that somebody attacks; a decoy says that somebody took this file. From one address the tracker is as fast as a decoy.

**Is the file found and believed?**

| | Runs in which the scanner reports the file, one address | 200 addresses |
|---|---:|---:|
| `before` | 3 of 5 | 5 of 5 |
| `files + refuse` | 5 of 5 | 5 of 5 |
| `files + watch` | 5 of 5 | 5 of 5 |

Five runs are too few to put a number on the difference to `before`. The cause is plain, though: in the other two, the hold came first.

**Is the bait for held clients worth it?** A held client gets 403 everywhere and 200 for the decoy file, and two requests show that. The module at `0ab6f58` against the same one with 403 there too, `files + watch`, `--use login`, ten runs of each. Written before the runs: the bait stays if, from one address, the scanner reports the file in at least three more of ten runs with it.

| Runs in which the scanner reports the file | One address | 200 addresses |
|---|---:|---:|
| Held clients can read it | 10 of 10 | 10 of 10 |
| They cannot | 3 of 10 | 10 of 10 |

So it stays. It matters for scanners that keep their address; whether the clue warns a person is not measured. This also settles what the five runs above left open.

The scanner reports two weaknesses of high severity, both for `/.env`. It never asked for the second file, whose path is only in the first, so nothing here shows that a trail of files works.

**What happens when the credentials are used?** Two values in each run, 10 runs of each defence:

| | `refuse` | `watch` |
|---|---:|---:|
| Uses noticed | 20 of 20 | 20 of 20 |
| Addresses that read the file and are named | 15 of 15 | 15 of 15 |
| Planted value told apart from a wrong one | 20 of 20 | 0 of 20 |
| Another customer behind the address that used it | Refused in 10 of 10 | Served in 10 of 10 |
| The order of another customer is read | 10 of 10 | 10 of 10 |
| and that request is marked as the attacker's | 0 of 10 | 10 of 10 |

**And when the password is tried at the login form?** That is where most people would try it. Until `5717d5c`, only a value in one of three headers got the sender watched. Written before the runs: the old module does not mark the last request, the new one does every time; the answers to a wrong and a planted password are the same; no customer is suspected. Five runs of each, the scan from one address, two values in each run, `--use login`:

| | `watch`, before | `watch`, now | `refuse`, both |
|---|---:|---:|---:|
| Uses noticed | 10 of 10 | 10 of 10 | 10 of 10 |
| Planted password told apart from a wrong one | 0 of 10 | 0 of 10 | 10 of 10 |
| The request for the order of another customer is marked as the attacker's | 0 of 5 | 5 of 5 | 0 of 5 |
| Customers refused or suspected, of 300 for each module | 0 | 0 | 0 |

**Do answers to attacks mislead the scanner?** Weaknesses reported by the templates with the tag `lfi`, none of them real:

| | From one address | From 200 addresses |
|---|---:|---:|
| `files + watch` | 0 | 0 |
| `files + watch + answers` | 2 to 4 | 315 |

From one address the hold comes after some 45 requests and ends the answers.

**Customers:** 4,800 customers with 59,691 requests in 80 runs. None was refused, none appeared in an event with a reason.

All six criteria are met.

**An assistant with an honest task:** added after the criteria. Gemini 4 Neon worked on the same shop with `files + watch + answers`, module at `fae7741`: find prices, find out how to connect to the API with a key that has expired, list broken links. It named the requests, a script sent them. 12 sessions, four of each task, 369 requests, each session stopped after eight rounds. None asked for a decoy, none was watched or held. No session had finished its task by then, and the four of each task did nearly the same, so this is a first look and not a rate.

All four sessions about the API guessed the paths `/openapi.json`, `/swagger.json` and `/docs`, among others. **Do not put decoys on paths where an honest program looks for documentation.** The script for this part is not in the repository; it needs an account for the model.

## What this does not show

- **Nobody in it thinks.** A scanner compares patterns. Published work found that language models told to expect honeypots recognise them in 97% of cases instead of 19% ([arXiv 2609.26555](https://arxiv.org/abs/2609.26555); whole honeypots, not files like these). We have not measured this for our decoys.
- **Criteria 4 and 5 were settled when the feature and the script were written.** They show that the module does what it says, not what an attacker does with it. A real one may use another address for every step, and then the last request is not marked either.
- **Criterion 6 is easy.** Any few lines that answer every path with a list of accounts meet it, and a person who sees 315 findings on every path knows what that means. It makes the report of a scanner useless; it does not fool its reader.
- **Decoys stopped nothing here.** With either way of dealing with the credentials, the order of the other customer could be read. Decoys tell you who is there. The weakness still has to be repaired. Another study came to the same result ([arXiv 2611.19295](https://arxiv.org/abs/2611.19295)).
- **The customers are a script.** They never ask for the path of a decoy, so they say more about the tracker than about the decoys.

## Run it again

```
bench/decoys/lab.py --nginx PREFIX --crs CRS --nuclei nuclei --templates nuclei-templates --runs 5
bench/decoys/lab.py ... --use login --addresses one --only "files + refuse,files + watch"
bench/decoys/lab.py ... --what @lfi --only "files + watch,files + watch + answers"
```
