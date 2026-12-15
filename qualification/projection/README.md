# Two Metal workers, one verified output projection

The [public integration run](https://github.com/dragonballzsubzero/GPTprime-a2a-gateway/actions/runs/49446034288) completed on December 14, 2026 US Eastern time. [Job evidence](receipts.json) retains only relevant log lines and their UTC timestamps.

A real [GPT-OSS-20B tensor](https://huggingface.co/openai/gpt-oss-20b/blob/6cee5e81ee83917806bbde320786a8fb61efebee/model.safetensors.index.json) is combined with a deterministic test vector. The fixed vector is independent of any prompt. Each of two standard macOS runners processes 1,440 of 2,880 input columns in the first 256 rows of the output projection. Both dispatched actual Metal command buffers and identified Apple paravirtual devices. The GPU jobs ran about five minutes apart. Neither simultaneous GPU capacity nor the number of physical hosts can be inferred.

A Linux runner checks each partial vector against independent double-precision sums of the BF16 weights, merges corresponding entries, then compares all 256 values with the unsplit computation. It recomputes each omitted half on CPU as a recovery test and rejects a truncated receipt. These omission tests ran after both original jobs succeeded. The workflow requires both original jobs so a broken GPU integration cannot be hidden by the reference path.

| Comparison | Maximum absolute error |
| --- | ---: |
| Metal, first half | 2.98023224e-8 |
| Metal, second half | 4.47034836e-8 |
| Two combined Metal results | 3.25962901e-8 |
| First half omitted and recomputed on CPU | 4.47034836e-8 |
| Second half omitted and recomputed on CPU | 2.98023224e-8 |

Both relative and absolute comparison tolerances are 2e-5 using Python `math.isclose`. The 1,474,560-byte BF16 slice had SHA-256 `ef338360eb37525a2f73aa5e0b8d2ea83f8ed6c5f372974d39a976306c37a7d0` for all three participants. The test validates matching byte ranges from a fixed revision. It does not download or validate the entire checkpoint. No user text is accepted. Runners end after the test and have no serving function.

Reproduce with the [workflow](../../.github/workflows/oss-projection.yml) on the qualification branch. Python reads only the header prefix and exact weight range over HTTPS. Swift requires a Metal device. Each job outputs only a checksum plus 256 binary32 scores as base64. The [CPU integration](../oss/README.md) separately validates full-text generation.
