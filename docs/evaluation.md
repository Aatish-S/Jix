# Evaluation harness: how good are the names?

Prompt and model changes feel like improvements. This harness makes them numbers. It takes a program whose functions have real
names, strips the names, lets the annotator name them again in **dry-run** mode, and scores each proposal against the truth.

```
unstripped build ──► answer key (address → name)
stripped build  ──► Jix annotator (dry run) ──► proposals ──► score ──► report (JSON + Markdown)
                                              └─ no-model baseline ──► score ─┘ (what imports and strings alone give)
```

## Quick start (the checked-in sample)

`eval_corpus/` holds a small PE built from `printmon.c` (a port-monitor-like program with 23 honestly named functions):
`printmon.exe` is stripped, `printmon.symbols.exe` keeps its symbols, `printmon.truth.json` is the answer key.

```
python -m bridge.evaluation run --workspace eval_corpus --program printmon.exe --truth eval_corpus/printmon.truth.json ^
       --llm-model qwen2.5-coder-14b -o eval-out
```

(`--attach 127.0.0.1:9876` instead of `--workspace/--program` uses the program open in a running Jix window.) It writes
`eval-out/eval.md` (read this) and `eval-out/eval.json` (diff this).

Rebuild or extend the corpus with your own sources: `python tools/make_eval_corpus.py my.c -o eval_corpus` (needs a MinGW
compiler; `--cc` picks one). `tests/test_eval_corpus.py` checks that the key really describes the stripped file.

## Real targets

Any program with names works: a debug build, an open-source driver, a binary with a PDB or map file.

| answer key from | command |
|---|---|
| unstripped ELF | `truth --file a.out -o truth.json` |
| `nm` output (also PE built with MinGW) | `truth --file nm.txt` |
| MSVC `.map` file | `truth --file driver.map` |
| JSON `{"0x401000": "name"}` | used as is |
| a live unstripped program | `truth --attach host:port` |

`--truth-offset 0x400000` shifts the key when image bases differ; if almost nothing lines up the harness finds the shift itself
and says so. `--exclude REGEX` drops names you do not want scored (CRT helpers). Names that carry no information (`FUN_...`,
`func1`, `helper`) are never part of the key.

Your printer driver has no symbols, so the real measure is a **proxy**: an open-source or in-house component built the same way
(compiler, optimisation level, libraries) as the DLLs you care about.

## Reading the report

- **accuracy**: share of functions given an *exact* or *equivalent* name. Equivalent means the same words once case, abbreviations,
  endings and near-synonyms are ignored (`ParseHeader` = `header_parse`; `free_buffer` = `release_buffer`). Not answering counts as a miss.
- **of the names given**: accuracy among the functions it dared to name: precision.
- **lenient accuracy**, **mean credit** (exact/equivalent 1, partial 0.5, related 0.2, wrong 0) with a bootstrap 95% interval, **token F1**.
- **by call depth** and **by size**: leaves are easy; if accuracy falls off with depth, callee summaries are not helping.
- **confidence calibration** and **ECE**: when the model says 0.9, is it right 90% of the time? "Using only confident names" shows
  what a higher `min_confidence` would buy you.
- **confident mistakes**: the cases to read first.
- **vs baseline**: the no-model floor. If the model does not clearly beat it, something is wrong.

## Comparing runs

```
python -m bridge.evaluation compare eval-out/eval.json eval-out2/eval.json
python -m bridge.evaluation compare base.json new.json --fail-on-regression    # exit 1 if significantly worse: for CI
```

The comparison is paired over the functions both runs scored, reports regressions and improvements by name, and gives a
verdict from a bootstrap interval, so a swap of two coin flips on six functions does not read as a result. Use `--sample N --seed S`
for quick, reproducible runs on large programs: the sample is spread evenly across call depths, and the callees of the sampled
functions (to `--context-depth`) are annotated too so they get the callee summaries they would get in a real run.

## Fairness

Callee names and summaries in the prompts are the *model's own earlier proposals*, never the truth. Functions that already carry a
real name are not scored (reported as "contaminated"). The harness never edits the program.

## Scoring predictions made elsewhere

`python -m bridge.evaluation score --predictions preds.json --truth truth.json` scores `{address: name | {name, confidence}}` from
any tool, so another naming approach can be measured on the same scale.
