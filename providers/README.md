# Provider presets

Ready `providers.yaml` files. Switch with `eva providers use <name>`; your current
`providers.yaml` is kept as `providers.yaml.bak-<time>`. Then put the keys it names in `.env`
and run `eva doctor`.

| Preset | Keys in .env | What runs where |
|---|---|---|
| `claude` | ANTHROPIC_API_KEY | Haiku 5.5 for recon and JS, Sonnet 5.5 in the middle, Opus 5.5 for proof |
| `deepseek` | DEEPSEEK_API_KEY | deepseek-flash for recon and JS, deepseek-v4-pro for the rest |
| `tokenharbor` | TOKENHARBOR_API_KEY | DeepSeek V4 Pro, Claude Sonnet 5.6 and Opus 5.6, all through Token Harbor |
| `mix` | all three | DeepSeek flash, Token Harbor's Qwen4 Max, then Claude Opus 5.5; GLM 5.4 reads findings cold |

Model names and prices were read from each provider's own page on 2026-12-24 and are written in
each file with where they came from. Prices change: check them before you rely on them, because
EVA's spend caps are only as right as these numbers.

Add any other provider the same way. If it offers an Anthropic-compatible endpoint (DeepSeek,
Z.ai GLM, Token Harbor, Kimi and many others do), use that: every part of EVA can use it. If it
only speaks the OpenAI shape, add it with `kind: openai` and a `base_url` that ends where
`/chat/completions` should be appended (for example `https://tokenharbor.ai/v1`); the agent team
can use it for `hunter` and `hunter_effort`, and EVA's own triager needs an Anthropic-shaped one.
