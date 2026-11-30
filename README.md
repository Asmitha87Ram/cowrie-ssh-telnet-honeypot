# Cowrie SSH and Telnet Honeypot with Security Dashboard

## 1. Project Overview

This project implements a Cowrie-based SSH and Telnet honeypot to simulate a vulnerable Linux server and record interactions from connecting clients.

A Python log-processing engine analyzes Cowrie event logs, while a Streamlit dashboard presents connection statistics, login activity, and captured commands.

The project is configured to listen on localhost for controlled testing.

## 2. Objectives

- Deploy an SSH and Telnet honeypot using Cowrie.
- Capture connection, login, and command activity.
- Process JSON event logs using Python.
- Analyze sessions, source IP addresses, usernames, and commands.
- Display security activity through an interactive dashboard.

## 3. Technologies Used

- Operating System: Ubuntu on WSL2
- Honeypot: Cowrie
- Programming Language: Python
- Data Processing: Pandas
- Dashboard: Streamlit
- Environment: Python virtual environment

## 4. Project Structure

```text
my-honeypot/
├── analysis/
│   └── log_processor.py
├── app.py
├── README.md
├── etc/
│   └── cowrie.cfg
├── var/
│   ├── log/
│   │   └── cowrie/
│   │       ├── cowrie.log
│   │       └── cowrie.json
│   └── run/
└── cowrie-env/
```

## 5. Network Configuration

The honeypot uses these localhost endpoints:

| Service | Port |
|---|---:|
| SSH | 2222 |
| Telnet | 2223 |
| Proxy | 6415 |

The SSH and Telnet services are configured to listen on `127.0.0.1` for local testing.

## 6. Starting the Project

Activate the Cowrie account and enter the project directory:

```bash
sudo su - cowrie
cd ~/my-honeypot
source cowrie-env/bin/activate
```

Start Cowrie:

```bash
cowrie start
```

Check its status:

```bash
cowrie status
```

Start the Streamlit dashboard in a separate terminal:

```bash
sudo su - cowrie
cd ~/my-honeypot
source cowrie-env/bin/activate
streamlit run app.py --server.address 127.0.0.1
```

Open the dashboard:

http://localhost:8501

## 7. Testing the Honeypot

### SSH Test

```bash
ssh -p 2222 root@127.0.0.1
```

### Telnet Test

```bash
telnet 127.0.0.1 2223
```

Use test credentials in the simulated login environment and try commands such as:

```bash
whoami
pwd
ls
uname -a
exit
```

These commands interact with Cowrie's simulated shell.

## 8. Log Processing

The Python analysis engine is located at:

`analysis/log_processor.py`

Run it using:

```bash
python analysis/log_processor.py
```

The processor analyzes Cowrie JSON events and generates a report containing:

- Total events
- Total connections
- Unique sessions
- Login statistics
- Unique source IP addresses
- Frequently used usernames
- Frequently executed commands
- Captured command details

Raw passwords are excluded from the report.

## 9. Dashboard Features

The Streamlit dashboard (`app.py`) provides:

- Total event statistics
- Connection and session counts
- Unique source IP count
- Successful and failed login statistics
- Event activity visualization
- Captured command analysis
- Login activity table
- Connection details table
- Automatic data refresh

The dashboard refreshes periodically to display newly recorded events.

## 10. Security Considerations

- The honeypot is configured for localhost testing.
- Use test credentials only.
- Do not expose the honeypot to public networks without additional security planning.
- Do not share raw authentication logs because they may contain attempted passwords.
- The simulated shell is provided by Cowrie and is not the actual host operating system.

## 11. Conclusion

This project demonstrates how a honeypot can capture and analyze SSH and Telnet interactions. By combining Cowrie, Python-based log processing, Pandas, and Streamlit, it provides a practical environment for studying connection activity and basic security monitoring.
