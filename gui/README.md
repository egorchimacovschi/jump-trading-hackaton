# Observer GUI

Dark-themed Tkinter + matplotlib dashboard for the committed observer results.

```console
python3 gui/observer_gui.py
```

The window has:

* 18 scenario buttons (`market-data`, `cpu-intensive`, `io-intensive` ×
  `shm`, `unix`, `net` × `consumer`, `producer`);
* charts for syscall rate, duration histogram, per-syscall top-N, CPU,
  scheduler, runnable/off-CPU time, page faults, I/O and slow events;
* a summary tab with counts, missing bonus fields and the exact run command;
* buttons to run the selected scenario, copy the command, run `verify.sh`,
  regenerate plots, open `plots/index.html` and open `results/`.

The GUI only reads `results/*.json`; it does not invent missing fields. Existing
results lack the bonus fields, so those panels show a clear notice until a
privileged run regenerates the JSON. Running a scenario invokes `run.sh` as the
normal user and needs a cached sudo session for the observer. Authenticate once
with `sudo -v` in a terminal before pressing **Rulează selecția**, or use the
copied command in a terminal. Do not start the GUI or `run.sh` with `sudo`:
only the observer needs root.

The committed result directory is never modified by the run button; see
[`../submission.sh`](../submission.sh) for a wrapper that writes new runs to
`artifacts/runs/` and keeps `results/` untouched.
