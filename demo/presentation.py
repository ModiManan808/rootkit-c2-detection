"""Plain-language output shared by the presentation entry points."""

import json
import os
import sys
import warnings


def observer(directory):
    """Publish one small, atomically replaced JSON journal for a presentation."""
    events = []
    path = directory / "observer.json"
    pending = path.with_suffix(".tmp")

    def emit(kind, data):
        events.append({"kind": kind, "data": data})
        try:
            with pending.open("w", encoding="utf-8") as stream:
                json.dump(events, stream, allow_nan=False)
            pending.replace(path)
        except (OSError, ValueError) as exc:
            print(f"Observer update unavailable: {exc}", file=sys.stderr)

    return emit


def phase(title, why, step=None):
    prefix = f"STEP {step} of 4 — " if step else ""
    print(f"\n{prefix}{title}\n{why}", flush=True)


def verdict(status):
    status = status.upper()
    color = {"DETECTED": 32, "PARTIAL": 33, "MISSED": 31, "INCONCLUSIVE": 33}.get(status)
    term = os.environ.get("TERM", "")
    supports_color = sys.stdout.isatty() and term != "dumb" and (
        os.name != "nt" or term or os.environ.get("WT_SESSION") or os.environ.get("ANSICON")
    )
    if color and supports_color and "NO_COLOR" not in os.environ:
        return f"\033[{color}m{status}\033[0m"
    return status


def result(message, status=None):
    label = f" [{verdict(status)}]" if status else ""
    print(f"RESULT:{label} {message}", flush=True)


def pause(next_step):
    managed = os.environ.get("LAB_MANAGED_STAGE") == "1"
    if managed:
        print("LAB_PAUSE " + next_step, flush=True)
    try:
        input(f"\nPress Enter to {next_step}. ")
    except EOFError:
        print("\nContinuing because no terminal input is available.", flush=True)
    else:
        print(flush=True)
    finally:
        if managed:
            print("LAB_RESUME", flush=True)


def load_setting(loader, *args):
    with warnings.catch_warnings(record=True) as captured:
        warnings.simplefilter("always")
        value = loader(*args)
    context = "configured value"
    for warning in captured:
        message = str(warning.message)
        if "using default" in message:
            context = "built-in fallback"
        elif "using provisional" in message:
            context = "provisional fit"
        else:
            warnings.showwarning(warning.message, warning.category, warning.filename, warning.lineno)
    return value, context


def timing_results(results, cutoff, sample):
    if not results:
        result(f"{sample}: no check-ins were available to assess.", "MISSED")
        return
    for index, detection in enumerate(results, 1):
        stats = detection.raw_output
        label = f"{sample}, source {index}" if len(results) > 1 else sample
        variation = stats["relative_stdev"]
        if detection.notes.startswith("at least"):
            detail = f"Only {stats['intervals']} gaps were available. The rule needs more to assess the timing."
        elif variation is None:
            detail = "No time elapsed between the recorded requests."
        else:
            decision = "The rule flagged it." if detection.status.value == "detected" else "The rule did not flag it."
            detail = f"Timing varied by {variation:.2%} against a {cutoff:.2%} cutoff. {decision}"
        result(f"{label}: {stats['check_ins']} check-ins. {detail}", detection.status.value)
