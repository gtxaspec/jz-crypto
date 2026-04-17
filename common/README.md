common/
=======

Shared helpers for `aes/` and `hash/`. Reserved for:

- Kernel-version compat macros (dma_alloc API changes across 3.10 → 5.15)
- PRJ007/PRJ008 SoC detection helpers
- Any utility that would otherwise be duplicated

Empty for now — populated during hash driver port when it becomes clear
what duplication looks like. Do not refactor jz-aes proactively; extract
only when the hash driver needs the same code.
