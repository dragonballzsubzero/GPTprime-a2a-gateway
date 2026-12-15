# Gateway fragment recovery conformance

This test exercises a fixed-size request and receipt format. It has no live endpoint, authority or model dispatch. Only the public fixture is allowed. The workflow runs on standard GitHub-hosted runners in the public repository. It exchanges job outputs without uploading artifacts, installing a persistent worker or contacting an inference service.

## Reproduction

The fixture job installs the pinned scikit-learn wheel only to read its checked digits data. Every fifth example goes to the test partition. The 1,437 remaining examples define ten fixed-point centroids. The reference computes negative squared distances for all 360 held-out samples and removes the common term. The test checks all 3,600 scores including bias, even when the winning class agrees.

The 64 input columns and weights are split into halves. At point t, the worker evaluates (X0 + t X1) times (W1 + t W0). The coefficient of t is the desired sum X0 W0 + X1 W1. The receiver interpolates it from three distinct points, restores per-class bias and checks the complete result against the independent reference. Integer limits keep every native accumulator inside int32 and interpolation inside JavaScript's exact integer range. The five positive points avoid opposite pairs. CI exercises all ten three-worker choices and rejects invalid, duplicate, stale or incomplete input.

The workers use C on x64 Linux, Python on ARM Linux, a Swift-hosted Metal compute kernel on macOS, and separate x64 and ARM64 Node runtimes on Windows. Only the Metal worker requests a GPU. All five must finish for the full conformance matrix. Withholding two results per test verifies mathematical erasure recovery. This does not measure host failover latency, a shared GPU address space or live capacity. These linear encodings provide no confidentiality. A digest checks consistency within this trusted workflow. It does not authenticate a remote machine.

## Sources

- E. Alpaydin and C. Kaynak, [Optical Recognition of Handwritten Digits](https://doi.org/10.24432/C50P49), UCI Machine Learning Repository, 1998, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). This test uses the [scikit-learn digits subset](https://scikit-learn.org/stable/modules/generated/sklearn.datasets.load_digits.html) with a custom split, fixed-point centroids and encoded products.
- Dutta et al., [On the Optimal Recovery Threshold of Coded Matrix Multiplication](https://arxiv.org/abs/1801.10292).
- GitHub [standard runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) and [billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions).
