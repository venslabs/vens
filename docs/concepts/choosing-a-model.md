# Choosing an LLM

**Who this is for:** anyone about to run vens and wondering which model to put behind it.

vens makes one LLM call per question and batch, so the model sets both the cost and the quality. [vens-benchmark](https://github.com/venslabs/vens-benchmark) compared 12 models on reading a CVE and on using your context: see the [paper](../assets/vens-benchmark.pdf) ([`10.5281/zenodo.21775841`](https://doi.org/10.5281/zenodo.21775841)).

**The benchmark covers vens up to v0.6**, where the model returned four numbers per CVE. It has not been rerun on the closed questions of v0.7.0, so the table below speaks about the models, not the current rating. On v0.7.0, [vens-kpi campaign 3](https://github.com/venslabs/vens-kpi/tree/main/campaigns/v0.7.0-c3) measured `claude-sonnet-4-6` and `gpt-5.4-mini`: with `gpt-5.4-mini`, ratings were less spread than v0.6.0's in two of three contexts.

---

## Recommendation

| Your case | Model | Why |
|---|---|---|
| Signed / audited VEX | `claude-sonnet-4-6` | best accuracy, the most reproducible of the accurate models |
| Best value | `gpt-5.4-mini` | top-tier accuracy for less, but jittery: repeat runs, take the median |
| Throwaway triage | `gemini-2.5-flash-lite` | cheapest; over-rates, weak on context |
| Skip | `gpt-5.5`, `gpt-5.4-nano` | `gpt-5.5` costs more than sonnet for no more accuracy; nano is jittery and adds nothing over a rule engine |

Set the model with the provider's `*_MODEL` variable (`OPENAI_MODEL`, `ANTHROPIC_MODEL`, `GOOGLE_MODEL`, `OLLAMA_MODEL`): see [`vens generate`](../reference/generate.md).

---

## Why two things get measured, not one

Reading a CVE is cheap: a $0.48 model tied a $4.12 one. Using your context is where models differ: two cheap models added nothing over a non-LLM rule engine ([writeup](../blog/posts/which-llm-should-score-your-cves.md)).

---

## Native structured output is required

vens makes the provider hold the reply to a JSON Schema. The provider refuses a model that cannot on the first batch, before anything is written, and vens names it:

```
openai: "gpt-4-turbo": model does not support native structured output, see docs/concepts/choosing-a-model.md (Invalid parameter: 'response_format' of type 'json_schema' is not supported with this model.)
```

Every model in the table qualifies; GPT-3.5, GPT-4 Turbo, Claude 3.x and Gemini before 2.5 do not. Ollama constrains decoding itself, so any model it serves takes the schema, which says nothing about the quality of its answers.

---

## Local models

In the benchmark, up to v0.6, every local model tested through Ollama (`llama3.2`, `qwen2.5:7b`, `gemma2:9b`, `deepseek-r1:8b`) was statistically indistinguishable from a constant-guess baseline, and small ones often returned malformed JSON or flat scores. Local models have not been measured on v0.7.0: read a local model's answers on your own scans (`--debug-dir`) before you rely on its ratings.

---

## See also

- **[Limitations](limitations.md)**
- **[Vens vs. alternatives](alternatives.md)**
