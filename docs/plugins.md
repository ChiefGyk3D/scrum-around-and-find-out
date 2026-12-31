# Legacy Claude Code plugins

Older SAFO sessions used two Claude Code plugins to hand work to Codex and Ollama.
The GitHub Action needs neither plugin. See [Dispatch](dispatch.md) for current worker
selection and [Local LLM](local-llm.md) for the local model path.

## Reading older session logs

- **Codex** (`openai/codex-plugin-cc`). The plugin's `task` command could not pass
  `-c` to select an access tier. A recorded Codex invocation alone cannot establish
  that a review ran on the required tier.
- **Ollama** (`darrylmorley/ollama-plugin-cc`). The community plugin's Stop hook
  could return status 1 with empty output when it omitted the model. A direct
  request to the same server succeeded. See [Lessons](lessons.md) for the diagnosis.

The [hook reference](hooks.md) explains the legacy event names and approval checks.
The [retired headless runner](claude-run.md) had its own class restrictions and run ledger.
