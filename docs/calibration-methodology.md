# Detector calibration methodology

The lab fits two interpretable parameters from labeled observations. The current archive dry run verifies the calibration pipeline. Genuine Ubuntu collection is pending.

## Beacon timing cutoff

One sample is one independently collected run in one listener CSV or PCAP with timings for a single source. Use one format per run. Exporting the same capture as CSV and PCAP, or splitting one trace into several files, does not create independent samples. Use captures of the lab's HTTP check-in endpoint, or compatible listener timing logs. The PCAP reader recognizes the lab request and port described in the [Ubuntu setup guide](ubuntu-setup.md).

Collect distinct benign runs from the intended comparison population. Include routine polling, health checks, and irregular bursts. Record which applications, schedules, and collection conditions were represented. Collect known-beacon runs independently. Each run needs at least 10 inter-arrival intervals and a positive mean gap. Report how many runs fail these criteria, since the timing model applies only to eligible streams.

The feature is population standard deviation of the gaps divided by their mean. The fitter evaluates cutoffs at midpoints between observed development values and at the boundary candidates zero and the largest development value. It selects the highest **balanced accuracy**, the average of beacon recall and benign specificity. A tie chooses the lowest candidate. The detector flags a value at or below the cutoff.

With at least five independent runs in each class, the script uses a seeded, stratified split by file. It reserves 20% of each class, rounded up, for a single held-out evaluation. The JSON lists the files allocated to both partitions. The holdout is applied after the cutoff is selected. Keep these data fixed and reserve a new independent set if the cutoff or evaluation design changes. With fewer runs, the script returns only development metrics and marks the fit provisional.

TP, FP, TN, and FN count runs. Precision is TP divided by all flagged runs, recall is TP divided by known-beacon runs, and false positive rate is FP divided by benign runs. Undefined precision is recorded as null. A two-sided 95% Wilson interval is reported only with at least 20 held-out benign runs. Even then it can be wide, and its interpretation assumes independent runs sampled from the stated benign population. It does not quantify uncertainty from shifting workloads, experiment design, or repeatedly reusing the held-out set. [NIST Wilson interval reference](https://www.itl.nist.gov/div898/handbook/prc/section2/prc241.htm)

Run from the repository root after collecting separate labeled files. Replace the example input names with your own.

```sh
python module2-c2-beacon/calibrate_threshold.py \
  --benign runs/ubuntu-data/benign-* \
  --beacon runs/ubuntu-data/beacon-* \
  --provenance "Ubuntu loopback, approved benign workloads and known beacon runs"
python -m detection.beacon_detector runs/ubuntu-data/beacon-01.pcap
```

Restrict each glob to eligible CSV or PCAP inputs. Use `--provisional` for a pipeline check. Use `--output runs/example/calibration.json` to keep a fit outside the active config, and pass `--calibration runs/example/calibration.json` to replay a particular fit.

## Module visibility grace

Use the lifecycle monitor's `--measure-module` option with an approved benign module. Collect repeated load/free cycles under the expected lab conditions. Leave enough time for both inventories to settle before the next transition. Record the VM kernel, sample cadence, module and background activity. Use a fresh journal per trial. The [lifecycle experiment guide](lifecycle-cross-view.md) covers monitor setup.

For load, the delay runs from the monotonic `module_load` timestamp to the **second consecutive sample** in which the module is present in both `/proc/modules` and `/sys/module`. For unload, measure from `module_free` to the second sample in which it is absent from both. The measured settling time includes the sample cadence. Journals with lost telemetry, incomplete cycles, mixed cadence, or duplicate cycle identities are rejected. Repeat incomplete trials and record the exclusions, which can otherwise hide slow observations.

For each complete cycle, take the larger of its two delays. Fit the grace as the nearest-rank empirical p99 of those cycle maxima, rounding up to whole milliseconds. Taking the maximum preserves the two directions as one observation per cycle and represents the slower direction. Using p99 gives a high-end allowance based on observed cycles. The JSON also reports mean, median, p99 and maximum for each direction and for the cycle maxima. With fewer than 100 cycles, nearest-rank p99 is the observed maximum and the fit is labeled provisional. A larger sample still needs to represent normal activity, and p99 does not guarantee a 1% alert rate.

```sh
python module1-rootkit/calibrate_grace_period.py runs/ubuntu-module-01.jsonl runs/ubuntu-module-02.jsonl \
  --provenance "Ubuntu VM, approved benign module cycles at 250 ms cadence"
```

Both tools update their own section in `detection/calibration.json`, which is local and Git-ignored. Without a calibrated section the detector warns and uses 40%, or the monitor warns and uses 2,000 ms. The monitor requires the fitted sample cadence unless you explicitly override the grace with `--module-grace-ms`. Validate the chosen module grace on additional benign runs; the percentile and the alert's two-snapshot rule are evaluated separately.

## Provisional archive dry run

The test used two real Windows loopback beacon runs and one separate irregular local HTTP control. It used one representation per run. The fitted cutoff was **67.06%**. The development counts were **TP 2, FP 0, TN 1, FN 0**. There was no held-out test and no Wilson interval. With one benign run, the apparent development FPR of 0% says little about other traffic. These counts verify the fitting pipeline on its three inputs and are unsuitable for reporting detection performance. [98-check-in archive](evidence/beacon_checkins.csv) · [19-check-in capture](evidence/beacon_pcap_run.pcap) · [Benign control](evidence/benign_http_checkins.csv)

The module fitter rejected the archived auditd log because it contains no paired, stable procfs and sysfs observations. No module grace was fitted. The dry-run configuration kept only its provisional beacon section. Both calibrations await genuine benign Ubuntu data.
