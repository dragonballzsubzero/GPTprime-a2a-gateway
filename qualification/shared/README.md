# Shared compute 1.12

[Open the shared lab](https://spahooni-rowpool-v112.hf.space/) · [Measurements and logs](observations.json) · [Previous projection test](../projection/) · [Whole-model CPU tests](../oss/)

## Run on the devices you have

Choose **Invite a device**, open the expiring link on a second device you control and choose **Join run** there. Start from the first device. Each device can contribute one to four browser workers. Eight client workers can join, subject to available room capacity. Select **Direct calculation** for normal operation. Choose **Withhold one lane** to exercise recovery on demand. To isolate browser work, turn off the service CPU. Download the result before the room expires in ten minutes. A restart clears open rooms.

The web lab distributes a fixed public calculation. It never accepts personal files, executable jobs or LLM queries. A participant sees the invitation and public test scores. Keep the invitation private. When a browser cannot use WebGPU it can use the CPU. The measurements here establish CPU Web Workers and hosted Apple Metal. There is no measured browser GPU speedup.

## How machines cooperate

The first 256 rows of the pinned GPT-OSS-20B language head form eight groups of 32 rows. Within one group, four 8-row blocks are the ordinary work. A fifth block sums the first four. Applying the same four input vectors to any four blocks yields enough information to recover the group. For example, subtracting three returned products from the sum recovers one missing product. Each block supplies 32 scores.

In the interactive service, idle workers pull more work. A faster processor naturally claims more pieces. Workers hold one ticket at a time. A valid submission consumes its ticket. In direct mode an idle worker can take a spare when all ordinary work is assigned. The delay is three times the recent median turnaround, bounded to 0.5–2 seconds. Once enough valid work arrives, the service retires redundant tickets. Claims also expire after eight seconds. The coordinator checks every score against an independent full reference prepared from the fixed weights. It releases the final result only if every value is within 0.00002. The hosted projection is a model component. Its numbers do not measure text generation or aggregate device memory.

| Test | Observed outcome |
| --- | --- |
| [Five platform jobs](https://github.com/dragonballzsubzero/GPTprime-a2a-gateway/actions/runs/49461414628) | Linux and Windows on x64 and ARM64, plus Apple Metal on macOS ARM64. The Apple device was paravirtualized. Across the five omissions the worst absolute error was 0.000000632. Removing two packets needed eight replacement pieces. A changed score was rejected. Peak worker timing windows overlapped by two. |
| [Three hosts before early replacement](https://github.com/dragonballzsubzero/GPTprime-a2a-gateway/actions/runs/49460856306) | Three active leases. Windows left holding piece 5. x64 Linux returned 15 pieces and ARM64 Linux 17. Recovery took 9.349 s from start to verification. |
| [Three hosts after early replacement](https://github.com/dragonballzsubzero/GPTprime-a2a-gateway/actions/runs/49461414576) | Windows left holding piece 10. x64 Linux returned 12 pieces and ARM64 Linux 20. One spare, one retired ticket, zero expirations, 3.680 s total. Both Linux machines independently verified all 1,024 scores. |
| Two Chrome tabs in the same browser | Four client workers plus the service CPU completed 32 pieces in 1.33 s. Seven primary pieces were reconstructed. The two tabs shared a physical device. |
| Six browser trials in the same warm session | Median 3.09 s with one CPU worker and 0.87 s with four. Timings include overlapping requests, arithmetic and verification. Service CPU participation was off. |
| [Offline worker tests](https://github.com/dragonballzsubzero/GPTprime-a2a-gateway/actions/runs/49494922160) | On three OS/architecture combinations, seven tests per environment and CLI round trips covered process exit, input drift, missing work, replay, bad values and preservation of prior output. |

Both live host tests used the same output SHA-256, `fbe9c72e68f8e1dd30d0a884530d701130a03024488b3198f23fcf9e83a10b9c`. The 60.6% time reduction is one before/after observation. Location, scheduling and network latency can vary between runs. Hosted jobs exit after integration tests. No hosted runner remains available for production.

## Compute a private integer matrix product offline

[portable_pool.py](portable_pool.py) uses the Python 3.10+ standard library. There is no network client or dynamic job code. Use a new working directory for each product. Run the following inside this directory of the checkout.

```sh
python3 portable_pool.py inventory
python3 -c 'import json, pathlib; pathlib.Path("input.json").write_text(json.dumps({"a":[[1,2],[3,4]],"b":[[5,6],[7,8]]}))'
python3 portable_pool.py run input.json local-job result.json --workers 2 --exact
python3 -c 'import json; print(json.load(open("result.json"))["c"])'
```

Expected output is `[[19, 22], [43, 50]]`. Use a larger product to benefit from extra workers. With one available CPU use one worker. All entries must be integers in −32767…32767. Each dimension is bounded at 2048. Input and output sizes and arithmetic can still be substantial. For integer embedding comparisons, put data vectors in the rows of A and query vectors in the columns of B.

### Multiple owned machines

Use a trusted folder already shared between the devices with atomic directory creation and same-directory rename. Only the owner needs the original file. Each participating device needs its own trusted copy of the script. Mount paths can differ. A cloud sync folder with conflicting writes is unsuitable. The shared data is plaintext and includes all matrix entries.

1. The owner prepares work with `python3 portable_pool.py create input.json /mnt/private-share/job01`.
2. Start `python3 portable_pool.py work /mnt/private-share/job01` on each available computer at approximately the same time. A slower client can add `--limit 4` to cap its contribution. Each process claims additional pieces until it runs out of work. Run a worker again after a disconnect. Completed results stay in the folder.
3. The owner runs `python3 portable_pool.py finish input.json /mnt/private-share/job01 output.json --exact`. If missing work exceeds one piece per group, let the remaining workers finish. When no more results are expected, add `--repair` to compute the minimum remaining coverage on the owner. Retain the original until verification finishes.

Each job has a random run ID and input digest. The owner validates numeric bounds, the ticket index and two private random right-vector products modulo 2^61 − 1. These are probabilistic checks. Use `--exact` for a full comparison. The trust boundary is the shared filesystem. Digests do not authenticate participating computers. The offline mechanism was exercised with separate processes on local filesystems, plus separate hosted OS tests. A cross-device shared mount was not measured. The live HTTP room provides the multi-machine evidence.

On the local 512 × 384 by 384 × 256 test, median command times were 7.36 s for one worker and 6.74 s for four, with substantial variability. All six outputs had the same hash. The portable mode prioritizes recovery and auditability. A tuned local numerical library can be faster on smaller jobs.

```sh
python3 -m unittest -v test_shared test_portable
```

## References

- [Pinned OpenAI weights](https://huggingface.co/openai/gpt-oss-20b/tree/6cee5e81ee83917806bbde320786a8fb61efebee) and [range and shape checks](fabric.py).
- [Lee et al. on coded computation](https://arxiv.org/abs/1512.02673) and [matrix product verification](https://www.cs.bu.edu/faculty/homer/530/rand-alg1.pdf).
- [GitHub standard runner eligibility](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) and [Hugging Face CPU Basic](https://huggingface.co/docs/hub/spaces-overview). CPU Basic has zero hourly hardware cost under the existing account and can sleep. Ordinary power, network and subscription costs are outside the measurements.
