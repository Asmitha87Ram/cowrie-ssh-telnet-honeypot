
import json
import pandas as pd
from collections import Counter

LOG_FILE = "var/log/cowrie/cowrie.json"


def load_events():
    """Read Cowrie JSONL logs safely."""
    events = []

    with open(LOG_FILE, "r") as file:
        for line in file:
            if not line.strip():
                continue

            try:
                event = json.loads(line)
                events.append(event)
            except json.JSONDecodeError:
                print("Warning: Skipping an invalid JSON line.")

    return events


def create_dataframes(events):
    """Extract useful security information without passwords."""

    sessions = []
    commands = []
    logins = []

    for event in events:
        event_id = event.get("eventid")

        if event_id == "cowrie.session.connect":
            sessions.append({
                "timestamp": event.get("timestamp"),
                "session": event.get("session"),
                "source_ip": event.get("src_ip"),
                "protocol": event.get("protocol"),
                "destination_port": event.get("dst_port")
            })

        elif event_id == "cowrie.command.input":
            commands.append({
                "timestamp": event.get("timestamp"),
                "session": event.get("session"),
                "source_ip": event.get("src_ip"),
                "command": event.get("input")
            })

        elif event_id in (
            "cowrie.login.success",
            "cowrie.login.failed"
        ):
            logins.append({
                "timestamp": event.get("timestamp"),
                "session": event.get("session"),
                "source_ip": event.get("src_ip"),
                "username": event.get("username"),
                "status": (
                    "Success"
                    if event_id == "cowrie.login.success"
                    else "Failed"
                )
            })

    return (
        pd.DataFrame(sessions),
        pd.DataFrame(commands),
        pd.DataFrame(logins)
    )


def show_report(events, sessions, commands, logins):
    """Display security analytics."""

    print("\n========== COWRIE SECURITY REPORT ==========")

    print("\nTotal events:", len(events))
    print("Total connections:", len(sessions))
    print("Unique sessions:", sessions["session"].nunique()
          if not sessions.empty else 0)

    print("\nLogin statistics:")
    if not logins.empty:
        print(logins["status"].value_counts().to_string())
    else:
        print("No login events recorded.")

    print("\nUnique source IPs:")
    if not sessions.empty:
        print(sessions["source_ip"].nunique())

    print("\nTop usernames:")
    if not logins.empty:
        print(logins["username"].value_counts().head(5).to_string())
    else:
        print("No usernames recorded.")

    print("\nTop commands:")
    if not commands.empty:
        print(commands["command"].value_counts().head(10).to_string())
    else:
        print("No commands recorded.")

    print("\nCaptured command details:")
    if not commands.empty:
        print(commands.to_string(index=False))
    else:
        print("No commands recorded.")

    print("\n=============================================")


def main():
    events = load_events()

    sessions, commands, logins = create_dataframes(events)

    show_report(events, sessions, commands, logins)


if __name__ == "__main__":
    main()

