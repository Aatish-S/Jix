"""Evaluation harness: how good are the names Jix's annotator proposes, measured against the real ones?

The idea: take a program whose functions have real names (an unstripped build, or a PDB/map), strip it, run the
annotator in dry-run mode on the stripped copy, and score each proposed name against the truth. Because the program was
built from known source, the answer key is free and objective, so prompt, model and pipeline changes can be compared with
numbers instead of impressions.

    truth.py     read the answer key (JSON, nm output, ELF symbol table, MSVC map, or a live unstripped program)
    metrics.py   score predictions, aggregate by depth/size/confidence, compare two runs
    runner.py    drive the annotator on a program, plus a no-model baseline
    report.py    JSON and Markdown reports
    __main__.py  python -m bridge.evaluation {truth,run,score,compare}
"""
