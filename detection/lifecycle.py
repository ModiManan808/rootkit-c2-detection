"""Reconcile observed lifecycles with sampled inventories."""


class ModuleLedger:
    def __init__(self, grace_ns: int):
        self.grace_ns = grace_ns
        self.latest: dict[str, tuple[int, str]] = {}
        self.visible: set[tuple[str, int]] = set()
        self.missing: set[tuple[str, int]] = set()
        self.alerted: set[tuple[str, int]] = set()

    def observe(self, name: str, event: str, ts_ns: int) -> None:
        previous_ts, _ = self.latest.get(name, (-1, ""))
        if ts_ns > previous_ts:
            self.latest[name] = (ts_ns, event)

    def reconcile(self, proc_modules: set[str], sys_modules: set[str], now_ns: int) -> list[dict]:
        observations = []
        missing = set()
        live = {(name, ts) for name, (ts, event) in self.latest.items() if event == "module_load"}
        for name, loaded_ns in sorted(live):
            identity = (name, loaded_ns)
            if loaded_ns > now_ns:
                continue
            missing_from = [view for view, modules in (
                ("/proc/modules", proc_modules), ("/sys/module", sys_modules),
            ) if name not in modules]
            details = {"module": name, "ts_ns": now_ns, "load_ns": loaded_ns, "elapsed_ns": now_ns - loaded_ns}
            if not missing_from and identity not in self.visible:
                self.visible.add(identity)
                observations.append({"event": "module_first_visible", **details})
            elif missing_from and now_ns - loaded_ns >= self.grace_ns:
                missing.add(identity)
                if identity in self.missing and identity not in self.alerted:
                    self.alerted.add(identity)
                    observations.append({"event": "hidden_module_candidate", "missing_from": missing_from, **details})
        self.visible.intersection_update(live)
        self.alerted.intersection_update(live)
        self.missing = missing
        return observations


class ModuleVisibilityTiming:
    """Measure one benign module without changing the alert state."""

    def __init__(self, name: str):
        self.name = name
        self.previous: tuple[tuple[int, str], int] | None = None
        self.settled: tuple[int, str] | None = None

    def sample(self, transition: tuple[int, str] | None, proc: set[str], sysfs: set[str], now_ns: int) -> dict | None:
        if transition is None or transition == self.settled:
            return None
        ts_ns, phase = transition
        in_proc, in_sysfs = self.name in proc, self.name in sysfs
        expected = phase == "module_load"
        if now_ns < ts_ns or in_proc != expected or in_sysfs != expected:
            self.previous = None
            return None
        if self.previous is None or self.previous[0] != transition:
            self.previous = (transition, now_ns)
            return None
        _, first_ns = self.previous
        self.settled = transition
        return {
            "event": "module_visibility_settled", "module": self.name, "phase": phase,
            "transition_ns": ts_ns, "first_sample_ns": first_ns, "ts_ns": now_ns,
            "elapsed_ns": now_ns - ts_ns,
        }


class ProcessLedger:
    def __init__(self):
        self.forks: dict[tuple[int, int], int] = {}
        self.retired: set[tuple[int, int]] = set()
        self.missing: dict[tuple[int, int], int] = {}
        self.alerted: set[tuple[int, int]] = set()

    def observe(self, pid: int, start_ns: int, event: str, ts_ns: int) -> None:
        identity = (pid, start_ns)
        if event == "process_fork" and identity not in self.retired:
            self.forks.setdefault(identity, ts_ns)
        elif event == "process_exit":
            self.retired.add(identity)
            self.forks.pop(identity, None)
            self.missing.pop(identity, None)
            self.alerted.discard(identity)

    def reconcile(self, task_view: set[tuple[int, int]], visible_pids: set[int], now_ns: int) -> list[dict]:
        observations = []
        missing = {
            (pid, start_ns) for pid, start_ns in task_view
            if (pid, start_ns) in self.forks and self.forks[(pid, start_ns)] <= now_ns and pid not in visible_pids
        }
        for pid, start_ns in sorted((missing & self.missing.keys()) - self.alerted):
            self.alerted.add((pid, start_ns))
            fork_ns = self.forks[(pid, start_ns)]
            observations.append({
                "event": "hidden_process_candidate", "pid": pid, "start_ns": start_ns, "ts_ns": now_ns,
                "previous_missing_ns": self.missing[(pid, start_ns)],
                "fork_ns": fork_ns, "elapsed_ns": now_ns - fork_ns,
            })
        self.missing = dict.fromkeys(missing, now_ns)
        return observations
