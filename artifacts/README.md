# Submission artefacts

`results/` contains the committed JSON artefacts used by the report and by the
GUI. They are the canonical submission data and should not be overwritten while
demonstrating the project.

`submission.sh` keeps the two roles separate:

* `artifacts/committed-results/` is a snapshot of `results/`, created before a
  demonstration run;
* `artifacts/runs/<timestamp>/` receives the JSON and observer log produced by
  that run.

The generated snapshot and run directories are ignored by Git, so a local run
does not dirty the repository. To compile and run one scenario:

```console
sudo -v
./submission.sh io-intensive net producer
```

The raw runner still supports the normal workflow:

```console
./run.sh market-data shm consumer
```

which writes to `results/` by default. Set `RESULTS_DIR=/path` to redirect it.
