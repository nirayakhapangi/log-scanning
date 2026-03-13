#!/usr/bin/env python3
"""
Log Scanner - Brute Force Attack Detection Tool

This script analyzes log files to detect brute force attacks, suspicious login
attempts, and repeated login failures. It extracts suspicious IP addresses and
generates reports.

Supported Log Types:
- SSH logs (auth.log, secure)
- Apache/Nginx access logs
- Firewall logs (iptables, UFW)
- Postfix SMTP logs
"""

import re
import os
import sys
import argparse
import logging
from pathlib import Path
from collections import defaultdict
from datetime import datetime

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class LogScanner:
    """Main class for scanning logs and detecting suspicious activities."""
    
    # Regex patterns for different log types
    PATTERNS = {
        # SSH failed password attempts
        'ssh_failed': re.compile(
            r'(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)\s+'
            r'(?P<host>\S+)\s+sshd\[\d+\]:\s+'
            r'Failed password for\s+'
            r'(?:(?P<invalid>invalid user\s+)?(?P<user>\S+)\s+)?'
            r'from\s+(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+'
            r'port\s+\d+'
        ),
        
        # SSH accepted connections
        'ssh_accepted': re.compile(
            r'(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)\s+'
            r'(?P<host>\S+)\s+sshd\[\d+\]:\s+'
            r'Accepted\s+(?P<method>\w+)\s+for\s+'
            r'(?P<user>\S+)\s+from\s+'
            r'(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+'
        ),
        
        # Apache/Nginx authentication failures
        'web_auth_failed': re.compile(
            r'(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}).*?'
            r'(?:authentication failure|401|403).*?'
            r'(?:user\s+(\S+))?'
        ),
        
        # Apache/Nginx access log with auth failure
        'apache_auth': re.compile(
            r'(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+.*?'
            r'"(?:GET|POST|PUT|DELETE)\s+(?P<path>\S+).*?"\s+'
            r'(?P<status>\d{3})'
        ),
        
        # UFW/Firewall blocked connections
        'firewall_block': re.compile(
            r'(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)\s+'
            r'(?P<host>\S+)\s+kernel:.*?'
            r'\[UFW\s+BLOCK\].*?'
            r'SRC=(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
        ),
        
        # iptables blocked connections
        'iptables_block': re.compile(
            r'(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)\s+'
            r'(?P<host>\S+)\s+kernel:.*?'
            r'DROP.*?'
            r'SRC=(?P<ip>\d{1,1}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
        ),
        
        # PAM authentication failures
        'pam_auth_fail': re.compile(
            r'(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)\s+'
            r'(?P<host>\S+)\s+.*?:.*?'
            r'pam_unix.*?:.*?authentication failure.*?'
            r'rhost=(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
        ),
        
        # Postfix SASL authentication failures
        'postfix_sasl_fail': re.compile(
            r'(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)\s+'
            r'(?P<host>\S+)\s+postfix.*?:.*?'
            r'warning:.*?\[(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]:.*?'
            r'SASL\s+LOGIN\s+authentication failed'
        ),
        
        # Generic IP extraction for unknown patterns
        'generic_ip': re.compile(
            r'\b(?P<ip>(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?))\b'
        ),
    }
    
    # Known private IP ranges to potentially exclude
    PRIVATE_IP_RANGES = [
        '10.',
        '172.16.', '172.17.', '172.18.', '172.19.',
        '172.20.', '172.21.', '172.22.', '172.23.', '172.24.',
        '172.25.', '172.26.', '172.27.', '172.28.', '172.29.',
        '172.30.', '172.31.', '192.168.',
        '127.',
    ]
    
    def __init__(self, threshold: int = 5, verbose: bool = False):
        """
        Initialize the LogScanner.
        
        Args:
            threshold: Number of failed attempts to flag as brute force
            verbose: Enable verbose logging
        """
        self.threshold = threshold
        self.verbose = verbose
        
        # Data storage
        self.suspicious_ips = defaultdict(int)
        self.failed_attempts = defaultdict(list)
        self.blocked_connections = defaultdict(int)
        self.successful_logins = defaultdict(list)
        self.detailed_events = []
        
        if verbose:
            logger.setLevel(logging.DEBUG)
    
    def is_private_ip(self, ip: str) -> bool:
        """Check if an IP address is a private/local IP."""
        return any(ip.startswith(prefix) for prefix in self.PRIVATE_IP_RANGES)
    
    def scan_log_file(self, filepath: Path) -> None:
        """
        Scan a single log file for suspicious activities.
        
        Args:
            filepath: Path to the log file
        """
        logger.info(f"Scanning file: {filepath}")
        
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                for line_num, line in enumerate(f, 1):
                    self._analyze_line(line, line_num, filepath.name)
        
        except FileNotFoundError:
            logger.error(f"File not found: {filepath}")
        except PermissionError:
            logger.error(f"Permission denied: {filepath}")
        except Exception as e:
            logger.error(f"Error reading {filepath}: {e}")
    
    def _analyze_line(self, line: str, line_num: int, filename: str) -> None:
        """Analyze a single log line for suspicious patterns."""
        line = line.strip()
        if not line:
            return
        
        # Try each pattern
        matched = False
        
        # Check SSH failed password
        match = self.PATTERNS['ssh_failed'].search(line)
        if match:
            self._handle_ssh_failed(match.groupdict(), line, line_num, filename)
            matched = True
        
        # Check SSH accepted
        match = self.PATTERNS['ssh_accepted'].search(line)
        if match:
            data = match.groupdict()
            ip = data.get('ip')
            if ip:
                self.successful_logins[ip].append({
                    'user': data.get('user', 'unknown'),
                    'timestamp': data.get('timestamp', ''),
                    'line': line
                })
            matched = True
        
        # Check firewall blocks
        match = self.PATTERNS['firewall_block'].search(line)
        if match:
            ip = match.group('ip')
            if ip and not self.is_private_ip(ip):
                self.blocked_connections[ip] += 1
                self.suspicious_ips[ip] += 1
                self.detailed_events.append({
                    'type': 'firewall_block',
                    'ip': ip,
                    'timestamp': match.group('timestamp'),
                    'line': line,
                    'line_num': line_num,
                    'file': filename
                })
            matched = True
        
        # Check PAM auth failures
        match = self.PATTERNS['pam_auth_fail'].search(line)
        if match:
            ip = match.group('ip')
            if ip:
                self._record_failed_attempt(ip, 'pam', line, line_num, filename)
            matched = True
        
        # Check Postfix SASL failures
        match = self.PATTERNS['postfix_sasl_fail'].search(line)
        if match:
            ip = match.group('ip')
            if ip:
                self._record_failed_attempt(ip, 'smtp', line, line_num, filename)
            matched = True
        
        # Check web auth failures (basic pattern)
        if 'authentication failure' in line.lower() or '401' in line or '403' in line:
            ip_match = self.PATTERNS['generic_ip'].search(line)
            if ip_match:
                ip = ip_match.group('ip')
                if ip and not self.is_private_ip(ip):
                    self._record_failed_attempt(ip, 'web', line, line_num, filename)
            matched = True
        
        # If verbose and no match, log the line
        if self.verbose and not matched:
            logger.debug(f"No pattern match for line {line_num}: {line[:80]}...")
    
    def _handle_ssh_failed(self, data: dict, line: str, line_num: int, filename: str) -> None:
        """Handle SSH failed password attempt."""
        ip = data.get('ip')
        if not ip or self.is_private_ip(ip):
            return
        
        is_invalid = data.get('invalid') is not None
        user = data.get('user', 'unknown')
        timestamp = data.get('timestamp', '')
        
        self._record_failed_attempt(ip, 'ssh', line, line_num, filename, user=user, is_invalid_user=is_invalid)
    
    def _record_failed_attempt(self, ip: str, log_type: str, line: str, line_num: int, 
                               filename: str, user: str = None, is_invalid_user: bool = False) -> None:
        """Record a failed login attempt."""
        self.suspicious_ips[ip] += 1
        self.failed_attempts[ip].append({
            'type': log_type,
            'timestamp': '',
            'user': user,
            'is_invalid_user': is_invalid_user,
            'line': line,
            'line_num': line_num,
            'file': filename
        })
        
        self.detailed_events.append({
            'type': f'{log_type}_failed',
            'ip': ip,
            'user': user,
            'is_invalid_user': is_invalid_user,
            'line': line,
            'line_num': line_num,
            'file': filename
        })
    
    def analyze_results(self) -> dict:
        """
        Analyze the collected data and identify threats.
        
        Returns:
            Dictionary containing analysis results
        """
        threats = []
        
        # Analyze IPs with failed attempts
        for ip, count in self.suspicious_ips.items():
            if count >= self.threshold:
                attempts = self.failed_attempts.get(ip, [])
                threat_level = self._calculate_threat_level(ip, count, attempts)
                
                # Determine attack type
                attack_types = set()
                for attempt in attempts:
                    if attempt.get('is_invalid_user'):
                        attack_types.add('invalid_user_scan')
                    attack_types.add(f"{attempt['type']}_brute_force")
                
                threats.append({
                    'ip': ip,
                    'failed_attempts': count,
                    'threat_level': threat_level,
                    'attack_types': list(attack_types),
                    'first_attempt': attempts[0] if attempts else None,
                    'recent_attempts': attempts[-3:] if attempts else []
                })
        
        # Sort by threat level and count
        threats.sort(key=lambda x: (x['threat_level'], x['failed_attempts']), reverse=True)
        
        return {
            'total_suspicious_ips': len(self.suspicious_ips),
            'threats': threats,
            'successful_logins': dict(self.successful_logins),
            'blocked_connections': dict(self.blocked_connections),
            'threshold': self.threshold,
            'total_failed_attempts': sum(len(v) for v in self.failed_attempts.values())
        }
    
    def _calculate_threat_level(self, ip: str, count: int, attempts: list) -> int:
        """
        Calculate threat level (1-10) for an IP.
        
        Args:
            ip: IP address
            count: Number of failed attempts
            attempts: List of failed attempt details
            
        Returns:
            Threat level (1-10)
        """
        base_level = min(count // 2, 5)  # Base level based on count
        
        # Increase for invalid user attempts
        invalid_user_count = sum(1 for a in attempts if a.get('is_invalid_user'))
        if invalid_user_count > 0:
            base_level += 2
        
        # Increase for multiple attack types
        attack_types = set(a.get('type') for a in attempts)
        base_level += len(attack_types) - 1
        
        # Cap at 10
        return min(base_level, 10)
    
    def generate_report(self, results: dict) -> str:
        """
        Generate a detailed text report.
        
        Args:
            results: Analysis results from analyze_results()
            
        Returns:
            Formatted report string
        """
        lines = []
        lines.append("=" * 70)
        lines.append("LOG SCANNER - SECURITY ANALYSIS REPORT")
        lines.append("=" * 70)
        lines.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"Threshold: {results['threshold']} failed attempts")
        lines.append("")
        
        lines.append("-" * 70)
        lines.append("SUMMARY")
        lines.append("-" * 70)
        lines.append(f"Total suspicious IPs found: {results['total_suspicious_ips']}")
        lines.append(f"Total failed attempts: {results['total_failed_attempts']}")
        lines.append(f"IPs exceeding threshold: {len(results['threats'])}")
        lines.append(f"Successful logins analyzed: {len(results['successful_logins'])}")
        lines.append("")
        
        if results['threats']:
            lines.append("-" * 70)
            lines.append("DETECTED THREATS (Brute Force Attackers)")
            lines.append("-" * 70)
            
            for i, threat in enumerate(results['threats'], 1):
                lines.append(f"\n[{i}] IP Address: {threat['ip']}")
                lines.append(f"    Threat Level: {threat['threat_level']}/10")
                lines.append(f"    Failed Attempts: {threat['failed_attempts']}")
                lines.append(f"    Attack Types: {', '.join(threat['attack_types'])}")
                
                if threat['recent_attempts']:
                    lines.append("    Recent Attempts:")
                    for attempt in threat['recent_attempts']:
                        user_info = f"user={attempt.get('user', 'unknown')}"
                        if attempt.get('is_invalid_user'):
                            user_info += " (invalid user)"
                        lines.append(f"      - {attempt['file']}:{attempt['line_num']} - {user_info}")
        
        lines.append("\n" + "=" * 70)
        lines.append("END OF REPORT")
        lines.append("=" * 70)
        
        return "\n".join(lines)
    
    def save_suspicious_ips(self, output_file: str, results: dict) -> None:
        """
        Save suspicious IPs to a file.
        
        Args:
            output_file: Path to output file
            results: Analysis results
        """
        with open(output_file, 'w') as f:
            f.write("# Suspicious IP Addresses\n")
            f.write(f"# Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"# Threshold: {results['threshold']} failed attempts\n")
            f.write("#\n")
            
            for threat in results['threats']:
                f.write(f"{threat['ip']}\n")
            
            # Also add IPs that didn't meet threshold but were flagged
            flagged_ips = set(t['ip'] for t in results['threats'])
            
            if self.verbose:
                f.write("\n# Other flagged IPs (below threshold):\n")
                for ip, count in sorted(self.suspicious_ips.items(), key=lambda x: x[1], reverse=True):
                    if ip not in flagged_ips:
                        f.write(f"# {ip} ({count} attempts)\n")
        
        logger.info(f"Suspicious IPs saved to: {output_file}")


def scan_directory(log_dir: str, scanner: LogScanner) -> None:
    """
    Recursively scan a directory for log files.
    
    Args:
        log_dir: Directory containing log files
        scanner: LogScanner instance
    """
    log_path = Path(log_dir)
    
    if not log_path.exists():
        logger.error(f"Directory not found: {log_dir}")
        return
    
    if log_path.is_file():
        scanner.scan_log_file(log_path)
        return
    
    # Find all .log files
    log_files = list(log_path.glob("**/*.log"))
    
    if not log_files:
        logger.warning(f"No .log files found in: {log_dir}")
        # Try other common log extensions
        log_files = list(log_path.glob("**/*"))
        log_files = [f for f in log_files if f.is_file() and f.suffix in ['.log', '.txt']]
    
    logger.info(f"Found {len(log_files)} log files to scan")
    
    for log_file in log_files:
        scanner.scan_log_file(log_file)


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description='Log Scanner - Detect brute force attacks and suspicious logins',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s                          # Scan default logs/ directory
  %(prog)s -d /var/log              # Scan custom directory
  %(prog)s -t 10                    # Set threshold to 10
  %(prog)s -v -r                    # Verbose mode with report
        """
    )
    
    parser.add_argument(
        '-d', '--log-dir',
        default='./logs',
        help='Directory containing log files (default: ./logs)'
    )
    
    parser.add_argument(
        '-o', '--output',
        default='suspicious_ips.txt',
        help='Output file for suspicious IPs (default: suspicious_ips.txt)'
    )
    
    parser.add_argument(
        '-t', '--threshold',
        type=int,
        default=5,
        help='Number of failed attempts to flag as brute force (default: 5)'
    )
    
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose output'
    )
    
    parser.add_argument(
        '-r', '--report',
        action='store_true',
        help='Generate detailed analysis report'
    )
    
    args = parser.parse_args()
    
    # Initialize scanner
    scanner = LogScanner(threshold=args.threshold, verbose=args.verbose)
    
    # Scan logs
    logger.info(f"Starting log scan of: {args.log_dir}")
    scan_directory(args.log_dir, scanner)
    
    # Analyze results
    logger.info("Analyzing results...")
    results = scanner.analyze_results()
    
    # Print summary
    print(f"\n{'=' * 50}")
    print("SCAN COMPLETE")
    print(f"{'=' * 50}")
    print(f"Suspicious IPs found: {results['total_suspicious_ips']}")
    print(f"Failed attempts: {results['total_failed_attempts']}")
    print(f"Threats detected (exceeding threshold): {len(results['threats'])}")
    
    # Save suspicious IPs
    scanner.save_suspicious_ips(args.output, results)
    
    # Generate and save report if requested
    if args.report:
        report = scanner.generate_report(results)
        report_file = 'analysis_report.txt'
        
        with open(report_file, 'w') as f:
            f.write(report)
        
        logger.info(f"Analysis report saved to: {report_file}")
        print(f"\n{report}")
    
    # Print threats if any found
    if results['threats']:
        print(f"\n{'=' * 50}")
        print("DETECTED THREATS")
        print(f"{'=' * 50}")
        
        for threat in results['threats'][:10]:  # Show top 10
            print(f"  [{threat['threat_level']}/10] {threat['ip']} - {threat['failed_attempts']} attempts")
        
        if len(results['threats']) > 10:
            print(f"  ... and {len(results['threats']) - 10} more")


if __name__ == '__main__':
    main()
