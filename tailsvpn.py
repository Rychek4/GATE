#!/usr/bin/env python3
"""
TailsVPN: Native TOR→VPN Bridge for Tails OS

A self-contained Tails application that discovers, tests, and connects to
free VPN servers entirely through TOR. No intermediate files, no manual
imports, no GUI clicking. One command, anonymous egress.

Usage:
    sudo tailsvpn              # Find best server and connect
    tailsvpn --list            # List available servers
    tailsvpn --country japan   # Filter by country
    sudo tailsvpn --down       # Disconnect

Requirements:
    - Tails OS with admin mode enabled
    - sudo apt install python3-socks openvpn
"""

import argparse
import base64
import csv
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

# Attempt to import socks - provide helpful error if missing
try:
    import socks
except ImportError:
    print("Error: PySocks not installed.")
    print("Run: sudo apt update && sudo apt install python3-socks")
    sys.exit(1)

# Attempt to import requests with SOCKS support
try:
    import requests
except ImportError:
    # Fall back to urllib if requests not available
    requests = None


# =============================================================================
# CONSTANTS
# =============================================================================

TOR_PROXY_HOST = "127.0.0.1"
TOR_PROXY_PORT = 9050
VPNGATE_API_URL = "https://www.vpngate.net/api/iphone/"
CONNECTION_TIMEOUT = 15
TEST_TIMEOUT = 10
MAX_TEST_WORKERS = 15
MIN_GOOD_SERVERS = 5
PREFERRED_PORTS = [443, 1194, 8080, 80]

# ANSI colors for terminal output
class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BOLD = '\033[1m'
    RESET = '\033[0m'


# =============================================================================
# DATA CLASSES
# =============================================================================

@dataclass
class Server:
    """Represents a VPN Gate server."""
    ip: str
    port: int
    protocol: str
    country: str
    country_code: str
    speed: int  # Mbps
    uptime: float  # percentage
    ping: int  # ms
    sessions: int
    config_base64: str
    hostname: str = ""
    operator: str = ""

    @property
    def score(self) -> float:
        """Calculate server quality score."""
        # Prefer: high speed, high uptime, low ping, port 443
        port_bonus = 20 if self.port == 443 else (10 if self.port in PREFERRED_PORTS else 0)
        speed_score = min(self.speed / 10, 50)  # Cap at 50 points
        uptime_score = self.uptime * 0.3
        ping_penalty = min(self.ping / 10, 20)  # Penalize high ping
        return speed_score + uptime_score + port_bonus - ping_penalty


@dataclass
class TestedServer:
    """Server that has been tested for TOR acceptance."""
    server: Server
    latency_ms: float
    tested_at: float = field(default_factory=time.time)

    @property
    def combined_score(self) -> float:
        """Score combining server quality and test latency."""
        latency_penalty = min(self.latency_ms / 100, 30)
        return self.server.score - latency_penalty


# =============================================================================
# UTILITIES
# =============================================================================

class Logger:
    """Simple logger with verbosity control."""

    def __init__(self, verbose: bool = False):
        self.verbose = verbose

    def info(self, msg: str):
        print(f"{Colors.CYAN}[*]{Colors.RESET} {msg}")

    def success(self, msg: str):
        print(f"{Colors.GREEN}[+]{Colors.RESET} {msg}")

    def warn(self, msg: str):
        print(f"{Colors.YELLOW}[!]{Colors.RESET} {msg}")

    def error(self, msg: str):
        print(f"{Colors.RED}[-]{Colors.RESET} {msg}")

    def debug(self, msg: str):
        if self.verbose:
            print(f"{Colors.BLUE}[D]{Colors.RESET} {msg}")

    def header(self, msg: str):
        print(f"\n{Colors.BOLD}{Colors.HEADER}{msg}{Colors.RESET}")
        print("=" * len(msg))


# Global logger instance
log = Logger()


def check_tor_running() -> bool:
    """Check if TOR SOCKS proxy is available."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        result = sock.connect_ex((TOR_PROXY_HOST, TOR_PROXY_PORT))
        sock.close()
        return result == 0
    except Exception:
        return False


def check_root() -> bool:
    """Check if running as root."""
    return os.geteuid() == 0


def check_openvpn_installed() -> bool:
    """Check if OpenVPN is installed."""
    try:
        result = subprocess.run(
            ['which', 'openvpn'],
            capture_output=True,
            timeout=5
        )
        return result.returncode == 0
    except Exception:
        return False


# =============================================================================
# SERVER DISCOVERY
# =============================================================================

def create_tor_session() -> requests.Session:
    """Create a requests session configured to use TOR."""
    if requests is None:
        raise RuntimeError("requests library not available")

    session = requests.Session()
    session.proxies = {
        'http': f'socks5h://{TOR_PROXY_HOST}:{TOR_PROXY_PORT}',
        'https': f'socks5h://{TOR_PROXY_HOST}:{TOR_PROXY_PORT}'
    }
    session.headers.update({
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; rv:102.0) Gecko/20100101 Firefox/102.0'
    })
    return session


def fetch_server_list_requests() -> str:
    """Fetch VPN Gate server list using requests library."""
    session = create_tor_session()

    log.debug(f"Fetching server list from {VPNGATE_API_URL}")

    for attempt in range(3):
        try:
            response = session.get(VPNGATE_API_URL, timeout=30)
            response.raise_for_status()
            return response.text
        except Exception as e:
            log.debug(f"Attempt {attempt + 1} failed: {e}")
            if attempt < 2:
                time.sleep(2 ** attempt)  # Exponential backoff

    raise RuntimeError("Failed to fetch server list after 3 attempts")


def fetch_server_list_urllib() -> str:
    """Fetch VPN Gate server list using urllib with SOCKS (fallback)."""
    import urllib.request
    import ssl

    # Configure SOCKS proxy for urllib
    socks.set_default_proxy(socks.SOCKS5, TOR_PROXY_HOST, TOR_PROXY_PORT, rdns=True)
    socket.socket = socks.socksocket

    log.debug(f"Fetching server list from {VPNGATE_API_URL} (urllib)")

    ctx = ssl.create_default_context()
    req = urllib.request.Request(
        VPNGATE_API_URL,
        headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; rv:102.0) Gecko/20100101 Firefox/102.0'}
    )

    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=30, context=ctx) as response:
                return response.read().decode('utf-8')
        except Exception as e:
            log.debug(f"Attempt {attempt + 1} failed: {e}")
            if attempt < 2:
                time.sleep(2 ** attempt)

    raise RuntimeError("Failed to fetch server list after 3 attempts")


def fetch_server_list() -> str:
    """Fetch VPN Gate server list through TOR."""
    if requests is not None:
        return fetch_server_list_requests()
    else:
        return fetch_server_list_urllib()


def parse_server_list(csv_data: str) -> List[Server]:
    """Parse VPN Gate CSV data into Server objects."""
    servers = []
    lines = csv_data.strip().split('\n')

    # Find the header line (skip the first line which is "*vpn_servers")
    start_idx = 0
    for i, line in enumerate(lines):
        if line.startswith('#HostName'):
            start_idx = i
            break

    # Parse CSV
    csv_reader = csv.reader(lines[start_idx:])
    header = next(csv_reader, None)

    if not header:
        raise ValueError("Invalid CSV format: no header found")

    # Map column names to indices
    col_map = {name.lstrip('#'): idx for idx, name in enumerate(header)}

    required_cols = ['HostName', 'IP', 'OpenVPN_ConfigData_Base64']
    for col in required_cols:
        if col not in col_map:
            raise ValueError(f"Missing required column: {col}")

    for row in csv_reader:
        try:
            # Skip invalid rows
            if len(row) < len(header) or row[0].startswith('*'):
                continue

            config_b64 = row[col_map.get('OpenVPN_ConfigData_Base64', -1)]
            if not config_b64:
                continue

            # Extract port and protocol from config
            port, protocol = extract_port_protocol(config_b64)

            # Only use TCP servers (UDP doesn't work over TOR)
            if protocol.upper() != 'TCP':
                continue

            server = Server(
                hostname=row[col_map.get('HostName', 0)],
                ip=row[col_map.get('IP', 1)],
                port=port,
                protocol=protocol,
                country=row[col_map.get('CountryLong', 5)] if 'CountryLong' in col_map else 'Unknown',
                country_code=row[col_map.get('CountryShort', 6)] if 'CountryShort' in col_map else 'XX',
                speed=int(row[col_map.get('Speed', 4)] or 0) // 1_000_000,  # Convert to Mbps
                ping=int(row[col_map.get('Ping', 3)] or 999),
                uptime=float(row[col_map.get('Uptime', 8)] or 0) / 1_000_000,  # Normalize
                sessions=int(row[col_map.get('NumVpnSessions', 7)] or 0),
                operator=row[col_map.get('Operator', 12)] if 'Operator' in col_map else '',
                config_base64=config_b64
            )

            servers.append(server)

        except (ValueError, IndexError) as e:
            log.debug(f"Skipping malformed row: {e}")
            continue

    return servers


def extract_port_protocol(config_b64: str) -> Tuple[int, str]:
    """Extract port and protocol from base64 OpenVPN config."""
    try:
        config = base64.b64decode(config_b64).decode('utf-8', errors='ignore')

        port = 443  # Default
        protocol = 'UDP'  # Default

        for line in config.split('\n'):
            line = line.strip()
            if line.startswith('remote '):
                parts = line.split()
                if len(parts) >= 3:
                    port = int(parts[2])
            elif line.startswith('proto '):
                protocol = line.split()[1].upper()

        return port, protocol

    except Exception:
        return 443, 'UDP'


def discover_servers(country_filter: Optional[str] = None) -> List[Server]:
    """Discover VPN Gate servers through TOR."""
    log.info("Fetching VPN Gate server list through TOR...")

    csv_data = fetch_server_list()
    servers = parse_server_list(csv_data)

    log.success(f"Found {len(servers)} TCP servers")

    # Apply country filter if specified
    if country_filter:
        filter_lower = country_filter.lower()
        servers = [
            s for s in servers
            if filter_lower in s.country.lower() or filter_lower in s.country_code.lower()
        ]
        log.info(f"Filtered to {len(servers)} servers in '{country_filter}'")

    # Sort by score
    servers.sort(key=lambda s: s.score, reverse=True)

    return servers


# =============================================================================
# TOR ACCEPTANCE TESTER
# =============================================================================

def test_single_server(server: Server) -> Optional[TestedServer]:
    """Test if a single server accepts connections through TOR."""
    try:
        # Create SOCKS socket
        sock = socks.socksocket(socket.AF_INET, socket.SOCK_STREAM)
        sock.set_proxy(socks.SOCKS5, TOR_PROXY_HOST, TOR_PROXY_PORT, rdns=True)
        sock.settimeout(TEST_TIMEOUT)

        start_time = time.time()
        sock.connect((server.ip, server.port))
        latency = (time.time() - start_time) * 1000  # ms

        sock.close()

        return TestedServer(server=server, latency_ms=latency)

    except Exception as e:
        log.debug(f"Server {server.ip}:{server.port} rejected: {e}")
        return None


def test_servers(servers: List[Server], max_good: int = MIN_GOOD_SERVERS) -> List[TestedServer]:
    """Test multiple servers in parallel for TOR acceptance."""
    log.info(f"Testing {len(servers)} servers for TOR acceptance...")

    tested = []
    tested_lock = threading.Lock()
    stop_early = threading.Event()

    def test_with_callback(server: Server) -> Optional[TestedServer]:
        if stop_early.is_set():
            return None

        result = test_single_server(server)

        if result:
            with tested_lock:
                tested.append(result)
                count = len(tested)

            log.debug(f"Server {server.ip}:{server.port} ({server.country}) accepted - {result.latency_ms:.0f}ms")

            # Stop early if we have enough good servers
            if count >= max_good * 2:
                stop_early.set()

        return result

    # Test in parallel
    with ThreadPoolExecutor(max_workers=MAX_TEST_WORKERS) as executor:
        futures = {executor.submit(test_with_callback, s): s for s in servers[:50]}  # Test top 50

        for future in as_completed(futures):
            if stop_early.is_set():
                break
            try:
                future.result()
            except Exception:
                pass

    # Sort by combined score
    tested.sort(key=lambda t: t.combined_score, reverse=True)

    log.success(f"Found {len(tested)} servers accepting TOR connections")

    return tested


# =============================================================================
# IN-MEMORY CONFIG BUILDER
# =============================================================================

# TOR routing directives to inject into OpenVPN config
TOR_DIRECTIVES = """
# TailsVPN: TOR routing directives
socks-proxy {proxy_host} {proxy_port}
socks-proxy-retry

# Prevent VPN from hijacking TOR routes
route-nopull
pull-filter ignore "redirect-gateway"
pull-filter ignore "dhcp-option DNS"

# DNS leak prevention
block-outside-dns

# Script security for hooks
script-security 2

# Verbosity for monitoring
verb 3
""".strip()


def build_config(server: TestedServer) -> str:
    """Build OpenVPN config in memory from server data."""
    try:
        # Decode base64 config
        config = base64.b64decode(server.server.config_base64).decode('utf-8')

        # Remove any existing socks-proxy directives
        lines = config.split('\n')
        filtered_lines = []

        for line in lines:
            stripped = line.strip().lower()
            # Skip lines we'll override
            if any(stripped.startswith(x) for x in [
                'socks-proxy', 'route-nopull', 'pull-filter',
                'block-outside-dns', 'script-security', 'verb '
            ]):
                continue
            filtered_lines.append(line)

        config = '\n'.join(filtered_lines)

        # Inject TOR directives
        tor_config = TOR_DIRECTIVES.format(
            proxy_host=TOR_PROXY_HOST,
            proxy_port=TOR_PROXY_PORT
        )

        # Find a good place to inject (after client directive)
        if 'client' in config.lower():
            # Insert after first line containing 'client'
            lines = config.split('\n')
            new_lines = []
            injected = False

            for line in lines:
                new_lines.append(line)
                if not injected and 'client' in line.lower():
                    new_lines.append('')
                    new_lines.append(tor_config)
                    injected = True

            if not injected:
                new_lines.append('')
                new_lines.append(tor_config)

            config = '\n'.join(new_lines)
        else:
            config = tor_config + '\n\n' + config

        return config

    except Exception as e:
        raise RuntimeError(f"Failed to build config: {e}")


# =============================================================================
# CONNECTION MANAGER
# =============================================================================

class VPNConnection:
    """Manages OpenVPN connection with auto-rotation."""

    def __init__(self, servers: List[TestedServer]):
        self.servers = servers
        self.current_index = 0
        self.process: Optional[subprocess.Popen] = None
        self.connected = False
        self.should_stop = False
        self.monitor_thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

    @property
    def current_server(self) -> Optional[TestedServer]:
        """Get current server."""
        if 0 <= self.current_index < len(self.servers):
            return self.servers[self.current_index]
        return None

    def connect(self) -> bool:
        """Connect to the current server."""
        if not self.current_server:
            log.error("No servers available")
            return False

        server = self.current_server.server
        log.info(f"Connecting to {server.country} ({server.ip}:{server.port})...")

        try:
            # Build config in memory
            config = build_config(self.current_server)
            log.debug(f"Config size: {len(config)} bytes")

            # Spawn OpenVPN with config via stdin
            self.process = subprocess.Popen(
                ['openvpn', '--config', '/dev/stdin'],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1
            )

            # Write config to stdin and close
            self.process.stdin.write(config)
            self.process.stdin.close()

            # Wait for connection or failure
            return self._wait_for_connection()

        except FileNotFoundError:
            log.error("OpenVPN not found. Run: sudo apt install openvpn")
            return False
        except PermissionError:
            log.error("Permission denied. Run with sudo.")
            return False
        except Exception as e:
            log.error(f"Failed to start OpenVPN: {e}")
            return False

    def _wait_for_connection(self, timeout: int = 60) -> bool:
        """Wait for OpenVPN to establish connection."""
        start_time = time.time()

        while time.time() - start_time < timeout:
            if self.process.poll() is not None:
                # Process exited
                remaining = self.process.stdout.read()
                log.debug(f"OpenVPN exited: {remaining}")
                return False

            # Read output line
            line = self.process.stdout.readline()
            if not line:
                time.sleep(0.1)
                continue

            line = line.strip()
            log.debug(f"OpenVPN: {line}")

            # Check for success
            if 'Initialization Sequence Completed' in line:
                self.connected = True
                log.success("VPN connection established!")
                return True

            # Check for failures
            failure_indicators = [
                'AUTH_FAILED',
                'Connection refused',
                'TLS Error',
                'SIGTERM',
                'Exiting due to fatal error',
                'Cannot resolve host',
                'Connection timed out'
            ]

            for indicator in failure_indicators:
                if indicator in line:
                    log.debug(f"Connection failed: {indicator}")
                    return False

        log.warn("Connection timeout")
        return False

    def rotate_and_reconnect(self) -> bool:
        """Rotate to next server and reconnect."""
        self.disconnect_internal()

        self.current_index += 1

        if self.current_index >= len(self.servers):
            log.warn("All servers exhausted")
            return False

        server = self.current_server.server
        log.info(f"Rotating to server {self.current_index + 1}/{len(self.servers)}: {server.country}")

        return self.connect()

    def disconnect_internal(self):
        """Internal disconnect without logging."""
        with self._lock:
            if self.process:
                try:
                    self.process.terminate()
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait()
                except Exception:
                    pass
                self.process = None
            self.connected = False

    def disconnect(self):
        """Disconnect from VPN."""
        log.info("Disconnecting VPN...")
        self.should_stop = True
        self.disconnect_internal()
        log.success("Disconnected")

    def monitor(self):
        """Monitor connection and auto-reconnect on failure."""
        log.info("Monitoring connection (Ctrl+C to disconnect)...")

        while not self.should_stop:
            if self.process is None:
                break

            # Check if process is still running
            if self.process.poll() is not None:
                if self.should_stop:
                    break

                log.warn("Connection dropped!")

                if not self.rotate_and_reconnect():
                    log.error("Failed to reconnect to any server")
                    break

            # Read any output
            try:
                line = self.process.stdout.readline()
                if line:
                    log.debug(f"OpenVPN: {line.strip()}")
            except Exception:
                pass

            time.sleep(0.5)

    def run(self) -> bool:
        """Connect and monitor with auto-reconnection."""
        # Try connecting to servers until one works
        while self.current_index < len(self.servers):
            if self.connect():
                self.monitor()
                return True

            self.current_index += 1
            if self.current_index < len(self.servers):
                log.warn("Connection failed, trying next server...")

        log.error("Could not connect to any server")
        return False


# =============================================================================
# CLI AND MAIN
# =============================================================================

def display_server_list(servers: List[TestedServer]):
    """Display server list in a nice table."""
    log.header("Available VPN Servers")

    print(f"\n{'#':<3} {'Country':<20} {'IP':<16} {'Port':<6} {'Speed':<8} {'Latency':<10} {'Score':<6}")
    print("-" * 75)

    for i, tested in enumerate(servers[:20], 1):
        s = tested.server
        print(
            f"{i:<3} {s.country[:19]:<20} {s.ip:<16} {s.port:<6} "
            f"{s.speed:>4} Mbps {tested.latency_ms:>6.0f} ms {tested.combined_score:>6.1f}"
        )

    if len(servers) > 20:
        print(f"\n... and {len(servers) - 20} more servers")

    print()


def find_and_kill_openvpn() -> bool:
    """Find and kill any running OpenVPN process."""
    try:
        result = subprocess.run(
            ['pgrep', '-f', 'openvpn'],
            capture_output=True,
            text=True
        )

        if result.returncode != 0:
            log.info("No OpenVPN process found")
            return False

        pids = result.stdout.strip().split('\n')
        for pid in pids:
            if pid:
                subprocess.run(['kill', '-TERM', pid], check=False)
                log.success(f"Killed OpenVPN process {pid}")

        return True

    except Exception as e:
        log.error(f"Failed to kill OpenVPN: {e}")
        return False


def print_banner():
    """Print the TailsVPN banner."""
    banner = f"""
{Colors.CYAN}╔═══════════════════════════════════════════════════════════╗
║                                                               ║
║   {Colors.BOLD}TailsVPN{Colors.RESET}{Colors.CYAN} - Native TOR→VPN Bridge for Tails OS           ║
║                                                               ║
║   Anonymous VPN through TOR. No files. No traces.             ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝{Colors.RESET}
"""
    print(banner)


def main():
    """Main entry point."""
    global log

    # Parse arguments
    parser = argparse.ArgumentParser(
        description='TailsVPN: Native TOR→VPN Bridge for Tails OS',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo tailsvpn              Connect to best available server
  tailsvpn --list            List available servers
  tailsvpn -l -c japan       List Japanese servers
  sudo tailsvpn -c germany   Connect to German server
  sudo tailsvpn --down       Disconnect VPN
        """
    )

    parser.add_argument('-l', '--list', action='store_true',
                        help='List available servers without connecting')
    parser.add_argument('-c', '--country', type=str, default=None,
                        help='Filter by country name or code')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='Enable verbose output')
    parser.add_argument('-d', '--down', action='store_true',
                        help='Disconnect active VPN')
    parser.add_argument('--test-count', type=int, default=20,
                        help='Number of servers to test (default: 20)')

    args = parser.parse_args()

    # Set up logging
    log = Logger(verbose=args.verbose)

    # Print banner
    print_banner()

    # Handle disconnect
    if args.down:
        if not check_root():
            log.error("Disconnect requires root. Run with sudo.")
            return 1
        find_and_kill_openvpn()
        return 0

    # Pre-flight checks
    log.info("Running pre-flight checks...")

    if not check_tor_running():
        log.error(f"TOR SOCKS proxy not available at {TOR_PROXY_HOST}:{TOR_PROXY_PORT}")
        log.error("Make sure TOR is running in Tails")
        return 1
    log.success("TOR SOCKS proxy is available")

    if not args.list and not check_root():
        log.error("Connecting requires root privileges. Run with sudo.")
        log.info("Use --list to view servers without root.")
        return 1

    if not args.list and not check_openvpn_installed():
        log.error("OpenVPN not installed. Run: sudo apt install openvpn")
        return 1

    # Discover servers
    try:
        servers = discover_servers(country_filter=args.country)
    except Exception as e:
        log.error(f"Failed to discover servers: {e}")
        return 1

    if not servers:
        log.error("No servers found matching criteria")
        return 1

    # Test servers
    try:
        tested = test_servers(servers, max_good=args.test_count)
    except Exception as e:
        log.error(f"Failed to test servers: {e}")
        return 1

    if not tested:
        log.error("No servers accept TOR connections. Try again later.")
        return 1

    # List mode
    if args.list:
        display_server_list(tested)
        return 0

    # Connect mode
    connection = VPNConnection(tested)

    # Set up signal handlers
    def signal_handler(signum, frame):
        log.info("\nReceived interrupt signal")
        connection.disconnect()
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    # Connect and monitor
    try:
        if connection.run():
            return 0
        else:
            return 1
    except KeyboardInterrupt:
        connection.disconnect()
        return 0


if __name__ == '__main__':
    sys.exit(main())
