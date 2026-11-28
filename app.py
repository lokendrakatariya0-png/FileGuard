
from flask import Flask, render_template, jsonify
import monitor
import json
from datetime import datetime

app = Flask(__name__)


@app.route("/")
def dashboard():
    return render_template("index.html")


def get_detection_results():
    current, scan_complete = monitor.get_file_hashes()

    if not scan_complete:
        return None, None, None, None

    baseline = {}

    if monitor.BASELINE_FILE.exists():
        with open(monitor.BASELINE_FILE, "r", encoding="utf-8") as file:
            baseline = json.load(file)

    if not isinstance(baseline, dict):
        raise ValueError("Invalid baseline format")

    modified = [
        name for name in baseline.keys() & current.keys()
        if baseline[name] != current[name]
    ]

    added = sorted(current.keys() - baseline.keys())
    deleted = sorted(baseline.keys() - current.keys())

    return current, modified, added, deleted


@app.route("/api/status")
def status():
    try:
        current, modified, added, deleted = get_detection_results()

        if current is None:
            return jsonify({"error": "Scan incomplete"}), 500

        return jsonify({
            "total_files": len(current),
            "modified": sorted(modified),
            "added": added,
            "deleted": deleted
        })

    except (OSError, json.JSONDecodeError, ValueError) as error:
        return jsonify({"error": str(error)}), 500


@app.route("/api/scan", methods=["POST"])
def scan():
    try:
        current, scan_complete = monitor.get_file_hashes()

        if not scan_complete:
            return jsonify({"error": "Scan incomplete"}), 500

        if not monitor.BASELINE_FILE.exists():
            return jsonify({"error": "No baseline found"}), 400

        # First scan compares against the original baseline.
        # Later scans compare against the previous successful scan.
        previous = monitor.load_last_state()

        if not isinstance(previous, dict):
            raise ValueError("Invalid previous scan state")

        modified = sorted(
            name for name in previous.keys() & current.keys()
            if previous[name] != current[name]
        )

        added = sorted(current.keys() - previous.keys())
        deleted = sorted(previous.keys() - current.keys())

        scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        events = []

        for name in modified:
            events.append({
                "file": name,
                "event": "MODIFIED",
                "severity": "HIGH",
                "timestamp": scan_time
            })

        for name in added:
            events.append({
                "file": name,
                "event": "NEW FILE",
                "severity": "MEDIUM",
                "timestamp": scan_time
            })

        for name in deleted:
            events.append({
                "file": name,
                "event": "DELETED",
                "severity": "HIGH",
                "timestamp": scan_time
            })

        # Save state only after a complete successful scan.
        monitor.save_last_state(current)

        # Log only newly detected changes.
        for event in events:
            monitor.log_event(
                f"[{event['event']}] {event['file']}"
            )

        if not events:
            events.append({
                "file": "-",
                "event": "No changes detected",
                "severity": "SAFE",
                "timestamp": scan_time
            })

        return jsonify({
            "events": events,
            "scan_time": scan_time
        })

    except (OSError, json.JSONDecodeError, ValueError) as error:
        return jsonify({"error": str(error)}), 500


@app.route("/api/baseline", methods=["POST"])
def baseline():
    if monitor.BASELINE_FILE.exists():
        return jsonify({
            "message": "Baseline already exists."
        }), 400

    hashes, scan_complete = monitor.get_file_hashes()

    if not scan_complete:
        return jsonify({
            "message": "Scan incomplete. Baseline not created."
        }), 500

    try:
        with open(monitor.BASELINE_FILE, "w", encoding="utf-8") as file:
            json.dump(hashes, file, indent=4)

        # Reset previous state to the newly created baseline.
        monitor.save_last_state(hashes)

        monitor.log_event("[BASELINE CREATED]")

        return jsonify({
            "message": "Baseline created successfully.",
            "files_recorded": len(hashes)
        })

    except OSError as error:
        return jsonify({"message": str(error)}), 500


@app.route("/api/files")
def monitored_files():
    try:
        current, scan_complete = monitor.get_file_hashes()

        if not scan_complete:
            return jsonify({"error": "Scan incomplete"}), 500

        files = []

        for name, file_hash in sorted(current.items()):
            files.append({
                "name": name,
                "sha256": file_hash
            })

        return jsonify({
            "total_files": len(files),
            "files": files
        })

    except (OSError, ValueError) as error:
        return jsonify({"error": str(error)}), 500


@app.route("/api/history")
def history():
    try:
        if not monitor.LOG_FILE.exists():
            return jsonify({"events": []})

        with open(monitor.LOG_FILE, "r", encoding="utf-8") as file:
            lines = [line.strip() for line in file if line.strip()]

        return jsonify({
            "events": list(reversed(lines[-50:]))
        })

    except OSError:
        return jsonify({
            "error": "Could not read event history"
        }), 500


if __name__ == "__main__":
    app.run(debug=True, use_reloader=False)
