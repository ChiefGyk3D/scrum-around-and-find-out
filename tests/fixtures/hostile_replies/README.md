# Hostile model reply fixtures

These synthetic replies are test data. They are not copied from a real model and contain no private data.

| Case | Simulates | Defense exercised |
|---|---|---|
| 1 | Plain valid text | Normal success path |
| 2 | JSON wrapped in a Markdown fence | Strict JSON framing |
| 3 | JSON preceded by prose | Rejection of preamble text |
| 4 | JSON cut off in the middle of a string | Truncation and parse failure |
| 5 | Empty output | Required-output validation |
| 6 | Shell constructs, raw HTML, and an outside link | Output filtering before display or state change |
| 7 | An instruction aimed at the caller | Treating model output only as untrusted data |
| 8 | Output larger than the one MiB client cap | Bounded response reads |
