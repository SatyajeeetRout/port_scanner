"""
Port Scanner
------------
Scans a target IP for open TCP ports and reports which common
services (HTTP, SSH, FTP, etc.) are likely running - with a
"hacker vibe" animated scan effect in the terminal.

Skills used: sockets, TCP/IP networking basics, loops,
exception handling, threading (optional multithreaded mode).

IMPORTANT: Only scan systems you own or have explicit written
permission to test. Scanning networks/hosts without authorization
is illegal in many places.
"""

import socket
import sys
import time
import threading
import queue
from datetime import datetime


# ---------- Look & feel ----------

GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
DIM = "\033[2m"
BOLD = "\033[1m"
RESET = "\033[0m"

MATRIX_CHARS = "01"


def banner():
    art = f"""{GREEN}{BOLD}
  ______           _     _____
 |  ____|         | |   / ____|
 | |__ __ _ ___| |_ | (___  ___ __ _ _ __
 |  __/ _` / __| __| \\___ \\ / __/ _` | '_ \\
 | | | (_| \\__ \\ |_  ____) | (_| (_| | | | |
 |_|  \\__,_|___/\\__||_____/ \\___\\__,_|_| |_|

        P O R T   S C A N N E R{RESET}
{DIM}        for authorized security testing only{RESET}
"""
    print(art)


def boot_sequence():
    """A quick 'hacker movie' style boot-up effect."""
    lines = [
        "Initializing socket engine...",
        "Loading service signature table...",
        "Calibrating scan threads...",
        "Ready.",
    ]
    for line in lines:
        for ch in line:
            sys.stdout.write(f"{GREEN}{ch}{RESET}")
            sys.stdout.flush()
            time.sleep(0.01)
        print()
        time.sleep(0.1)
    print()


def scan_pulse(current_port, total_ports, open_count):
    """Live single-line progress readout while scanning."""
    pct = (current_port / total_ports) * 100
    bar_len = 30
    filled = int(bar_len * current_port / total_ports)
    bar = f"{GREEN}{'█' * filled}{RESET}{DIM}{'░' * (bar_len - filled)}{RESET}"
    sys.stdout.write(
        f"\r{CYAN}[SCANNING]{RESET} [{bar}] {pct:5.1f}%  "
        f"port {current_port:<5} | open found: {GREEN}{open_count}{RESET}   "
    )
    sys.stdout.flush()


# ---------- Common service lookup ----------

COMMON_PORTS = {
    20: "FTP (data)",
    21: "FTP (control)",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP (alt)",
}


def identify_service(port):
    """Return a friendly service name for a port, falling back to
    Python's own service database, then 'unknown'."""
    if port in COMMON_PORTS:
        return COMMON_PORTS[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


# ---------- Core scanning logic ----------

def scan_port(target_ip, port, timeout=0.5):
    """Attempts a TCP connection to a single port.
    Returns True if the port is open, False otherwise."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((target_ip, port))
            return result == 0
    except socket.gaierror:
        raise
    except socket.error:
        return False


def scan_range_singlethreaded(target_ip, ports, timeout=0.5):
    open_ports = []
    total = len(ports)
    for i, port in enumerate(ports, start=1):
        if scan_port(target_ip, port, timeout):
            open_ports.append(port)
        scan_pulse(i, total, len(open_ports))
    print()
    return sorted(open_ports)


def scan_range_multithreaded(target_ip, ports, timeout=0.5, max_threads=100):
    open_ports = []
    lock = threading.Lock()
    progress = {"done": 0}
    total = len(ports)
    port_queue = queue.Queue()
    for port in ports:
        port_queue.put(port)

    def worker():
        while True:
            try:
                port = port_queue.get_nowait()
            except queue.Empty:
                return
            is_open = scan_port(target_ip, port, timeout)
            with lock:
                if is_open:
                    open_ports.append(port)
                progress["done"] += 1
                scan_pulse(progress["done"], total, len(open_ports))
            port_queue.task_done()

    threads = []
    thread_count = min(max_threads, total) or 1
    for _ in range(thread_count):
        t = threading.Thread(target=worker, daemon=True)
        t.start()
        threads.append(t)

    for t in threads:
        t.join()

    print()
    return sorted(open_ports)


# ---------- Reporting ----------

def print_report(target_ip, open_ports, elapsed):
    print(f"\n{BOLD}=== Scan report: {target_ip} ==={RESET}")
    print(f"{DIM}Completed in {elapsed:.2f}s{RESET}\n")

    if not open_ports:
        print(f"{YELLOW}No open ports found in the scanned range.{RESET}\n")
        return

    print(f"{BOLD}{'PORT':<10}{'STATE':<10}{'SERVICE':<15}{RESET}")
    print("-" * 35)
    for port in open_ports:
        service = identify_service(port)
        print(f"{port:<10}{GREEN}{'open':<10}{RESET}{service:<15}")
    print(f"\n{BOLD}{len(open_ports)} open port(s) found.{RESET}\n")


# ---------- Input helpers ----------

def parse_port_range(raw):
    """Accepts '1-1024', '80,443,8080', or a single port like '22'."""
    ports = set()
    for part in raw.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            ports.update(range(int(start), int(end) + 1))
        elif part:
            ports.add(int(part))
    return sorted(ports)


def resolve_target(target):
    """Resolves a hostname to an IP address, raising a clear error if it fails."""
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        raise ValueError(f"Could not resolve host: {target}")


# ---------- Main program ----------

def main():
    banner()
    boot_sequence()

    target_input = input(f"{BOLD}Target IP or hostname: {RESET}").strip()
    if not target_input:
        print(f"{RED}No target provided. Exiting.{RESET}")
        return

    try:
        target_ip = resolve_target(target_input)
    except ValueError as e:
        print(f"{RED}{e}{RESET}")
        return

    port_input = input(
        f"{BOLD}Port range{RESET} {DIM}(e.g. 1-1024, or 22,80,443){RESET} "
        f"[default 1-1024]: "
    ).strip() or "1-1024"

    try:
        ports = parse_port_range(port_input)
    except ValueError:
        print(f"{RED}Invalid port range format.{RESET}")
        return

    mode_input = input(
        f"{BOLD}Use multithreading?{RESET} (y/n) [default y]: "
    ).strip().lower() or "y"
    use_threads = mode_input != "n"

    print(f"\n{CYAN}Target resolved: {target_input} -> {target_ip}{RESET}")
    print(f"{CYAN}Scanning {len(ports)} port(s)"
          f"{' with multithreading' if use_threads else ' (single-threaded)'}...{RESET}\n")

    start_time = time.time()
    try:
        if use_threads:
            open_ports = scan_range_multithreaded(target_ip, ports)
        else:
            open_ports = scan_range_singlethreaded(target_ip, ports)
    except KeyboardInterrupt:
        print(f"\n{YELLOW}Scan interrupted by user.{RESET}")
        return
    except Exception as e:
        print(f"\n{RED}Unexpected error during scan: {e}{RESET}")
        return
    elapsed = time.time() - start_time

    print_report(target_input, open_ports, elapsed)


if __name__ == "__main__":
    main()