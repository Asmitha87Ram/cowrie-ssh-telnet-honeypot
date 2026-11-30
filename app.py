
import json
from pathlib import Path

import pandas as pd
import streamlit as st
from streamlit_autorefresh import st_autorefresh

from analysis.log_processor import load_events, create_dataframes


# Page configuration
st.set_page_config(
    page_title="Cowrie Honeypot Dashboard",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ Cowrie SSH Honeypot Dashboard")
st.caption("Security monitoring and attacker activity analysis")

LOG_FILE = Path("var/log/cowrie/cowrie.json")


def get_dashboard_data():
    events = load_events()
    sessions, commands, logins = create_dataframes(events)
    return events, sessions, commands, logins


def get_event_date(event):
    """Return the calendar date (UTC) of an event, or None if unreadable."""
    timestamp = pd.to_datetime(
        event.get("timestamp"), utc=True, errors="coerce"
    )
    if pd.isna(timestamp):
        return None
    return timestamp.date()


def filter_events(events, event_types, source_ips, date_range):
    """Apply all selected filters together.

    event_types / source_ips: list of allowed values, or None for all.
    An empty list matches nothing. date_range: (start, end) or None.
    """
    filtered = []

    for event in events:
        if (event_types is not None
                and event.get("eventid", "unknown") not in event_types):
            continue

        if source_ips is not None and event.get("src_ip") not in source_ips:
            continue

        if date_range is not None:
            event_date = get_event_date(event)
            start_date, end_date = date_range
            if event_date is None or not (start_date <= event_date <= end_date):
                continue

        filtered.append(event)

    return filtered


def events_to_csv(events):
    """Convert event records to CSV, leaving out captured passwords."""
    events_df = pd.DataFrame(events, dtype=object)
    events_df = events_df.drop(columns=["password"], errors="ignore")
    return events_df.to_csv(index=False).encode("utf-8")


# Automatically refresh dashboard every 5 seconds
st_autorefresh(interval=5000, key="dashboard_refresh")

#Manual refresh button
if st.button("🔄 Refresh data"):
    st.rerun()

if not LOG_FILE.exists():
    st.error("Cowrie log file not found. Check that Cowrie is initialized.")
    st.stop()

# Load all events once; overall metrics use the full data set
all_events, all_sessions, all_commands, all_logins = get_dashboard_data()

# Sidebar filters
st.sidebar.header("Filters")

# A. Event type filter
event_type_options = sorted(
    {event.get("eventid", "unknown") for event in all_events}
)
all_event_types = st.sidebar.checkbox(
    "All event types", value=True, key="filter_all_event_types"
)
if all_event_types:
    selected_event_types = event_type_options
else:
    selected_event_types = st.sidebar.multiselect(
        "Select event types",
        options=event_type_options,
        default=event_type_options,
        key="filter_event_types"
    )

# B. Source IP filter
source_ip_options = sorted(
    {event.get("src_ip") for event in all_events if event.get("src_ip")}
)
all_source_ips = st.sidebar.checkbox(
    "All source IPs", value=True, key="filter_all_source_ips"
)
if all_source_ips:
    selected_source_ips = None  # None = do not filter by IP
else:
    selected_source_ips = st.sidebar.multiselect(
        "Select source IP addresses",
        options=source_ip_options,
        default=source_ip_options,
        key="filter_source_ips"
    )

# C. Date range filter
st.sidebar.subheader("Date range")
event_dates = [
    event_date for event_date in map(get_event_date, all_events)
    if event_date is not None
]

selected_date_range = None  # None = do not filter by date
all_dates = st.sidebar.checkbox(
    "All dates", value=True, key="filter_all_dates"
)
if not all_dates and event_dates:
    min_date, max_date = min(event_dates), max(event_dates)
    date_input = st.sidebar.date_input(
        "Select date range (UTC)",
        value=(min_date, max_date),
        min_value=min_date,
        max_value=max_date,
        key="filter_date_range"
    )
    # The widget returns one date while the user is still picking the end
    if isinstance(date_input, (list, tuple)):
        if len(date_input) == 2:
            selected_date_range = (date_input[0], date_input[1])
        elif len(date_input) == 1:
            selected_date_range = (date_input[0], date_input[0])
    else:
        selected_date_range = (date_input, date_input)

# All three filters are applied together to the same events
events = filter_events(
    all_events,
    selected_event_types,
    selected_source_ips,
    selected_date_range
)
sessions, commands, logins = create_dataframes(events)

st.sidebar.caption(f"Showing {len(events)} of {len(all_events)} events")

# D. CSV export of the filtered events
st.sidebar.download_button(
    label="⬇️ Download filtered events (CSV)",
    data=events_to_csv(events),
    file_name="cowrie_filtered_events.csv",
    mime="text/csv",
    disabled=not events,
    key="download_filtered_csv"
)

# Calculate metrics (overall, across all recorded events)
total_events = len(all_events)
total_connections = len(all_sessions)
unique_sessions = (
    all_sessions["session"].nunique() if not all_sessions.empty else 0
)
unique_ips = (
    all_sessions["source_ip"].nunique() if not all_sessions.empty else 0
)
successful_logins = (
    (all_logins["status"] == "Success").sum() if not all_logins.empty else 0
)
failed_logins = (
    (all_logins["status"] == "Failed").sum() if not all_logins.empty else 0
)

# Summary metrics
st.header("Overview")
st.caption("Overall totals for all recorded events. The sections below follow the sidebar filters.")

col1, col2, col3 = st.columns(3)

col1.metric("Total Events", total_events)
col2.metric("Connections", total_connections)
col3.metric("Unique Sessions", unique_sessions)

col4, col5, col6 = st.columns(3)

col4.metric("Unique Source IPs", unique_ips)
col5.metric("Successful Logins", successful_logins)
col6.metric("Failed Logins", failed_logins)

st.divider()

# Event distribution
st.header("Event Activity")

if events:
    event_counts = {}

    for event in events:
        event_id = event.get("eventid", "unknown")
        event_counts[event_id] = event_counts.get(event_id, 0) + 1

    st.bar_chart(event_counts)
else:
    st.info("No events have been recorded yet.")

st.divider()

# Command analysis
st.header("Captured Commands")

if not commands.empty:
    command_counts = commands["command"].value_counts()
    st.bar_chart(command_counts)

    st.subheader("Command Details")
    st.dataframe(
        commands,
        use_container_width=True,
        hide_index=True
    )
else:
    st.info("No commands have been captured yet.")

st.divider()

# Login analysis
st.header("Login Activity")

if not logins.empty:
    st.dataframe(
        logins,
        use_container_width=True,
        hide_index=True
    )
else:
    st.info("No login attempts have been recorded yet.")

st.divider()

# Session information
st.header("Connection Details")

if not sessions.empty:
    st.dataframe(
        sessions,
        use_container_width=True,
        hide_index=True
    )
else:
    st.info("No connections have been recorded yet.")

st.caption("Cowrie Honeypot | Local Security Monitoring")
