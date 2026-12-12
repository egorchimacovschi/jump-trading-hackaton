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
privileged run regenerates the JSON. Running a scenario uses `run.sh` and needs
root (or a cached `sudo -n` session); if that is unavailable the GUI copies the
exact command to the clipboard instead of trying to ask for a password.
