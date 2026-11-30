
import json
from pathlib import Path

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


# Automatically refresh dashboard every 5 seconds
st_autorefresh(interval=5000, key="dashboard_refresh")

#Manual refresh button
if st.button("🔄 Refresh data"):
    st.rerun()

if not LOG_FILE.exists():
    st.error("Cowrie log file not found. Check that Cowrie is initialized.")
    st.stop()

events, sessions, commands, logins = get_dashboard_data()
# Calculate metrics
total_events = len(events)
total_connections = len(sessions)
unique_sessions = (
    sessions["session"].nunique() if not sessions.empty else 0
)
unique_ips = (
    sessions["source_ip"].nunique() if not sessions.empty else 0
)
successful_logins = (
    (logins["status"] == "Success").sum() if not logins.empty else 0
)
failed_logins = (
    (logins["status"] == "Failed").sum() if not logins.empty else 0
)

# Summary metrics
st.header("Overview")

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
