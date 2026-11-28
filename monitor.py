
import hashlib
import json
from pathlib import Path
from datetime import datetime


# Project paths
PROJECT_FOLDER = Path(__file__).resolve().parent
TARGET_FOLDER = PROJECT_FOLDER / "monitored_files"
BASELINE_FILE = PROJECT_FOLDER / "baseline.json"
LOG_FILE = PROJECT_FOLDER / "security.log"
LAST_STATE_FILE = PROJECT_FOLDER / "last_state.json"


def calculate_hash(file_path):
    """Calculate the SHA-256 hash of a file."""
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def log_event(message):
    """Save an event with its timestamp."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    try:
        with open(LOG_FILE, "a", encoding="utf-8") as file:
            file.write(f"[{timestamp}] {message}\n")
    except OSError as error:
        print(f"Warning: Could not write to security.log: {error}")


def get_file_hashes():
    """Calculate file hashes and report scan completeness."""
    hashes = {}
    scan_complete = True

    try:
        for file_path in TARGET_FOLDER.rglob("*"):
            try:
                if not file_path.is_file():
                    continue

                relative_path = file_path.relative_to(
                    TARGET_FOLDER
                ).as_posix()

                hashes[relative_path] = calculate_hash(file_path)

            except OSError as error:
                print(f"Warning: Could not read {file_path}: {error}")
                scan_complete = False

    except OSError as error:
        print(f"Warning: Could not scan target folder: {error}")
        scan_complete = False

    return hashes, scan_complete


def load_last_state():
    """Load the previous scan state, or use baseline for the first scan."""

    if LAST_STATE_FILE.exists():
        with open(LAST_STATE_FILE, "r", encoding="utf-8") as file:
            state = json.load(file)
    else:
        with open(BASELINE_FILE, "r", encoding="utf-8") as file:
            state = json.load(file)

    if not isinstance(state, dict):
        raise ValueError("Invalid last scan state.")

    return state


def save_last_state(hashes):
    """Save the latest successfully scanned file state."""

    temporary_file = LAST_STATE_FILE.with_suffix(".tmp")

    with open(temporary_file, "w", encoding="utf-8") as file:
        json.dump(hashes, file, indent=4)

    temporary_file.replace(LAST_STATE_FILE)


def create_baseline():
    """Create a baseline without overwriting an existing one."""

    if BASELINE_FILE.exists():
        print("Baseline already exists. It will not be overwritten.")
        print("Delete baseline.json manually only to create a fresh baseline.")
        return

    hashes, scan_complete = get_file_hashes()

    if not scan_complete:
        print("Baseline not created because the scan was incomplete.")
        return

    try:
        with open(BASELINE_FILE, "w", encoding="utf-8") as file:
            json.dump(hashes, file, indent=4)

        print("Baseline created successfully.")
        print(f"Files recorded: {len(hashes)}")

    except OSError as error:
        print(f"Error creating baseline: {error}")


def scan_files():
    """Detect modified, new, and deleted files against the baseline."""

    if not BASELINE_FILE.exists():
        print("No baseline found. Create one first.")
        return

    try:
        with open(BASELINE_FILE, "r", encoding="utf-8") as file:
            baseline = json.load(file)

        if not isinstance(baseline, dict):
            print("Error: baseline.json must contain a JSON object.")
            return

        if not all(
            isinstance(name, str)
            and isinstance(value, str)
            and len(value) == 64
            and all(char in "0123456789abcdef" for char in value)
            for name, value in baseline.items()
        ):
            print("Error: baseline.json contains invalid entries.")
            return

    except json.JSONDecodeError:
        print("Error: baseline.json is invalid or corrupted.")
        return

    except OSError as error:
        print(f"Error reading baseline: {error}")
        return

    current, scan_complete = get_file_hashes()

    if not scan_complete:
        print("Scan incomplete. No change alerts generated.")
        return

    modified = [
        name for name in baseline.keys() & current.keys()
        if baseline[name] != current[name]
    ]

    added = current.keys() - baseline.keys()
    deleted = baseline.keys() - current.keys()

    if not modified and not added and not deleted:
        print("No changes detected. Files are unchanged.")
        return

    for name in sorted(modified):
        message = f"[MODIFIED] {name}"
        print(message)
        log_event(message)

    for name in sorted(added):
        message = f"[NEW FILE] {name}"
        print(message)
        log_event(message)

    for name in sorted(deleted):
        message = f"[DELETED] {name}"
        print(message)
        log_event(message)


def main():
    try:
        TARGET_FOLDER.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        print(f"Error creating monitored_files folder: {error}")
        return

    print("\nFile Integrity Monitoring System")
    print("1. Create baseline")
    print("2. Scan for changes")

    choice = input("Choose an option (1 or 2): ").strip()

    if choice == "1":
        create_baseline()
    elif choice == "2":
        scan_files()
    else:
        print("Invalid choice. Please select 1 or 2.")


if __name__ == "__main__":
    main()
