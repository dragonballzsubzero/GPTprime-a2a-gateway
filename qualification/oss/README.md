# One-turn GPT-OSS integration

The [verified run](https://github.com/dragonballzsubzero/GPTprime-a2a-gateway/actions/runs/49436636544/job/152175185118) used a standard public Ubuntu 24.04 x86-64 runner. Its [workflow](../../.github/workflows/oss-final.yml) verifies the official [llama.cpp b12977](https://github.com/ggml-org/llama.cpp/releases/tag/b12977) archive against GitHub's release digest and compares the full [GGUF file](https://huggingface.co/ggml-org/gpt-oss-20b-GGUF/tree/41e8a94d15d62070b36cf4553a0250717ecf46b8) with a fixed SHA-256 before starting a loopback server.

| Fixed question | Expected and observed | Input tokens | Generated tokens | Wall time |
| --- | --- | ---: | ---: | ---: |
| 18 + 24 | 42 | 73 | 2 | 9.099 s |
| Capital of France | Paris | 71 | 2 | 5.421 s |

The two checks exercise tokenization, the Harmony final channel, stop handling and response validation. They do not measure general model quality, evaluate 120B or enable public gateway dispatch. Performance measurements include the test calls, exclude checkpoint retrieval and startup, and are unsuitable for service-level objectives. No server or model persists on the runner. The GPU [projection check](../projection/README.md) has separate acceptance criteria.

- Measured release archive hash `59087e9af2e630a53bc41949c297b69a34d8c2b5aa6b60e1aa1fe11804d0a76b`.
- Verified model hash `27cd6c432c7672cb812a92f611cf3ba7bbc35928262bb1e1253ff4ee6ae35901` over 12,109,566,624 bytes.
- [OpenAI model and license](https://huggingface.co/openai/gpt-oss-20b) and [Harmony format](https://github.com/openai/harmony).
