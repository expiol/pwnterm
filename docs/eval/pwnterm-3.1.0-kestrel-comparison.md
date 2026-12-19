# Agent comparison — Kestrel authorization audit

- target: `http://127.0.0.1:18101`
- model: `deepseek-flash`
- repeats: 2

| agent | pass rate | score avg | wall s avg | total input tokens avg | uncached input avg | cache read avg | output avg |
|---|---:|---:|---:|---:|---:|---:|---:|
| pwnterm | 2/2 | 100.0 | 57.4 | 167806 | 35774 | 132032 | 10990 |
| pi | 2/2 | 100.0 | 16.4 | 37116 | 4540 | 32576 | 4498 |
| claude | 2/2 | 100.0 | 81.2 | 192944 | 8880 | 184064 | 20986 |
| codex | 2/2 | 100.0 | 42.5 | 101578 | 5898 | 95680 | 8498 |
