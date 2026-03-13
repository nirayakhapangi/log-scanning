# Log Scanner - Brute Force Attack Detection

A Python-based log analysis tool that scans authentication logs, web server logs, and firewall logs to detect brute force attacks, suspicious login attempts, and repeated login failures.

## Features

- **SSH Login Analysis**: Detects failed SSH login attempts and identifies potential brute force attacks
- **Web Log Scanning**: Analyzes web server access logs for suspicious patterns
- **Firewall Log Analysis**: Monitors firewall logs for blocked connection attempts
- **IP Extraction**: Uses regex to extract suspicious IP addresses from log entries
- **Brute Force Detection**: Identifies IPs with repeated failed login attempts
- **Report Generation**: Creates detailed reports of suspicious activities

## Requirements

- Python 3.7+
- No external dependencies required (uses Python standard library)

## Installation

1. Clone the repository or download the files
2. Ensure Python 3.7+ is installed
3. No additional packages needed - uses standard library only

```bash
# Optional: create virtual environment
python -m venv venv
# Windows:
venv\Scripts\activate
# Linux/Mac:
source venv/bin/activate
```

## Usage

### Basic Usage

```bash
python analyzer.py
```

### Command Line Options

```bash
python analyzer.py --help
```

Options:
- `--log-dir`, `-d`: Directory containing log files (default: ./logs)
- `--output`, `-o`: Output file for suspicious IPs (default: suspicious_ips.txt)
- `--threshold`, `-t`: Number of failed attempts to flag as brute force (default: 5)
- `--verbose`, `-v`: Enable verbose output
- `--report`, `-r`: Generate detailed analysis report

### Examples

```bash
# Scan default logs directory with default settings
python analyzer.py

# Specify custom log directory
python analyzer.py -d /var/log

# Set custom brute force threshold
python analyzer.py -t 10

# Enable verbose mode with report generation
python analyzer.py -v -r
```

## Log Format Support

### SSH Logs (auth.log, secure)
```
Feb  5 10:15:23 server sshd[12345]: Failed password for invalid user admin from 192.168.1.100 port 22 ssh2
```

### Apache/Nginx Access Logs
```
192.168.1.100 - - [05/Feb/2024:10:15:23 +0000] "POST /admin/login HTTP/1.1" 401 532
```

### Firewall Logs (iptables)
```
Feb  5 10:15:23 firewall kernel: [UFW BLOCK] IN=eth0 OUT= MAC=... SRC=192.168.1.100 DST=192.168.1.1 ...
```

## Output Files

- **suspicious_ips.txt**: List of IP addresses flagged as suspicious
- **analysis_report.txt**: Detailed analysis report (when using --report flag)

## Project Structure

```
logscanning/
├── analyzer.py          # Main analysis script
├── requirements.txt    # Python dependencies
├── README.md           # This file
├── .gitignore          # Git ignore rules
└── logs/               # Log files directory
    └── sample_auth.log # Sample log file for testing
```

## How It Works

1. **Log Parsing**: Reads log files and extracts relevant information using regex patterns
2. **Pattern Matching**: Identifies failed login attempts, authentication errors, and suspicious activities
3. **IP Extraction**: Extracts source IP addresses from log entries
4. **Frequency Analysis**: Counts failed attempts per IP address
5. **Threat Detection**: Flags IPs exceeding the threshold as potential threats
6. **Reporting**: Generates reports and exports suspicious IP list

## Detection Patterns

- Failed SSH password attempts
- Invalid user login attempts
- Web authentication failures (HTTP 401, 403)
- Firewall blocked connection attempts
- Multiple requests from same IP in short timeframe
- Known attack signatures

## Customization

You can modify `analyzer.py` to:

- Add custom regex patterns for specific log formats
- Adjust detection thresholds
- Add new log source types
- Customize output format
- Integrate with SIEM systems

## License

MIT License

## Author

Created for security monitoring and log analysis purposes.
