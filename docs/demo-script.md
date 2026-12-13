# Live panel demo

Set up the virtual environment, capture prerequisites, and dependencies first. Run the presentation from the repository root in an interactive terminal. Use a new output directory for each run. [Ubuntu setup](ubuntu-setup.md)

1. Rehearse with saved evidence. This command needs no capture privileges.

   ```sh
   .venv/bin/python run_pipeline.py runs/panel-rehearsal --demo --replay
   ```

2. Present on the isolated Ubuntu VM. Module 1 uses the saved lab evidence. Module 2 records fresh traffic on the VM's loopback interface.

   ```sh
   sudo "$PWD/.venv/bin/python" run_pipeline.py runs/panel-live --demo --duration 180
   ```

   The repeated check-ins take about three minutes, followed by a short irregular comparison. To present using saved traffic, use the rehearsal command with a fresh directory. The final table identifies the source used for each verdict.

## What to say at each pause

1. **Move to the traffic samples.** “Those results came from a saved experiment. Next we’ll compare two sets of requests to see whether their timing gives them away.”
2. **Review what will go into the reports.** “The timing rule looked at the gaps between requests. It can raise a clue, and we can see how it treated both samples.”
3. **Generate the reports.** “The table will put all three verdicts side by side. The Word reports keep the evidence and details so someone can check each result later.”

The panel sees the main verdicts in the terminal. The output directory also contains the detector logs and the four files in `reports/`.
