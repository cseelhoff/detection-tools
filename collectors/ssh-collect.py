#!/usr/bin/env python3
"""
ssh-collect.py -- Unified remote snapshot collector over SSH for Linux and Windows targets.

Replaces both the former ssh-collect.py and ssh-collect-windows.py.
Passwords are NEVER passed on the command line (sys.argv); supply them via:
  - SSH_COLLECT_PASSWORD environment variable, OR
  - --password-stdin (reads a single line from stdin), OR
  - --key-file <path> for SSH key-based authentication.

Usage:
    # Linux target (password via env var)
    SSH_COLLECT_PASSWORD=... python collectors/ssh-collect.py \\
        --host 198.51.100.10 --user root \\
        --collector collectors/linux-collector.py \\
        --output system-info_198.51.100.10.json

    # Windows target (password via stdin)
    python collectors/ssh-collect.py --platform windows \\
        --host 192.0.2.10 --user localadmin --password-stdin \\
        --collector collectors/windows-collector.ps1 \\
        --output system-info_192.0.2.10.json

    # Key-based auth
    python collectors/ssh-collect.py --host 198.51.100.10 --user root \\
        --key-file ~/.ssh/id_ed25519 \\
        --collector collectors/linux-collector.py \\
        --output system-info_198.51.100.10.json
"""
import argparse
import io
import json
import os
import subprocess
import sys
import time


def _shquote(s):
    """Minimal single-quote POSIX shell quoting."""
    return "'" + s.replace("'", "'\"'\"'") + "'"


def _ensure_paramiko():
    try:
        import paramiko
        return paramiko
    except ImportError:
        print("Installing paramiko for SSH authentication...", file=sys.stderr)
        subprocess.run([sys.executable, '-m', 'pip', 'install', 'paramiko', '-q'], check=True)
        import paramiko
        return paramiko


def _validate_snapshot_json(path, host):
    try:
        with open(path, 'r', encoding='utf-8-sig') as f:
            data = json.load(f)
        fields = len(data.keys()) if isinstance(data, dict) else 0
        size_kb = os.path.getsize(path) // 1024
        comp = data.get('ComputerInfo', {}) if isinstance(data, dict) else {}
        hostname = '?'
        if isinstance(comp, dict):
            hostname = comp.get('Hostname') or comp.get('CsName') or '?'
        print(f"OK: {host} ({hostname}) -> {path} ({size_kb} KB, {fields} fields)")
        return True
    except json.JSONDecodeError as e:
        print(f"WARNING: Output is not valid JSON: {e}", file=sys.stderr)
        return False


def collect_linux_via_ssh_key(host, user, key_path, collector_script, output_file, timeout):
    """Run linux-collector.py on remote Linux host via native ssh with key auth."""
    with open(collector_script, 'r', encoding='utf-8') as f:
        script_content = f.read()

    ssh_cmd = [
        'ssh',
        '-o', 'StrictHostKeyChecking=accept-new',
        '-o', 'ConnectTimeout=30',
        '-o', 'BatchMode=yes',
        '-i', key_path,
        f'{user}@{host}',
        'python3 -',
    ]

    print(f"Connecting to {user}@{host}...")
    proc = subprocess.run(
        ssh_cmd,
        input=script_content.encode('utf-8'),
        capture_output=True,
        timeout=timeout,
    )

    if proc.returncode != 0:
        stderr = proc.stderr.decode('utf-8', errors='replace')
        print(f"SSH failed (exit {proc.returncode}): {stderr}", file=sys.stderr)
        return False

    stdout = proc.stdout.decode('utf-8', errors='replace')
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write(stdout)

    return _validate_snapshot_json(output_file, host)


def collect_linux_via_paramiko(host, user, password, key_path, collector_script, output_file, timeout):
    """
    Use paramiko for Linux SSH collection.

    When password auth is used, primes sudo's tty credential cache via `sudo -v`
    in a pty-backed session, then execs the collector in the SAME pty so all
    `sudo -n <cmd>` calls succeed without storing password material on disk or env.
    """
    paramiko = _ensure_paramiko()

    with open(collector_script, 'r', encoding='utf-8') as f:
        script_content = f.read()

    print(f"Connecting to {user}@{host} via paramiko (linux)...")
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    connect_kwargs = {
        'hostname': host,
        'username': user,
        'timeout': 30,
        'allow_agent': bool(key_path),
        'look_for_keys': bool(key_path),
    }
    if key_path:
        connect_kwargs['key_filename'] = key_path
    else:
        connect_kwargs['password'] = password

    try:
        client.connect(**connect_kwargs)
    except Exception as e:
        print(f"SSH connection failed: {e}", file=sys.stderr)
        return False

    try:
        sftp = client.open_sftp()
        remote_script = f'/tmp/.collector_{os.getpid()}_{int(time.time())}.py'
        with sftp.file(remote_script, 'w') as f:
            f.write(script_content)
        sftp.chmod(remote_script, 0o700)
        sftp.close()

        transport = client.get_transport()
        channel = transport.open_session()
        channel.get_pty(term='dumb', width=200, height=50)
        channel.settimeout(timeout)

        if password:
            wrapper = (
                f"stty -echo 2>/dev/null; "
                f"trap 'rm -f {remote_script}' EXIT; "
                f"IFS= read -rs _PW || exit 90; "
                f"stty echo 2>/dev/null; "
                f"printf '%s\\n' \"$_PW\" | sudo -S -p '' -v 2>/dev/null; "
                f"_sudo_rc=$?; "
                f"_PW=; unset _PW; "
                f"if [ $_sudo_rc -ne 0 ]; then echo 'SUDO_AUTH_FAILED' >&2; fi; "
                f"exec python3 {remote_script}"
            )
            channel.exec_command(f"bash -c {_shquote(wrapper)}")
            channel.sendall((password + "\n").encode("utf-8"))
        else:
            wrapper = f"trap 'rm -f {remote_script}' EXIT; exec python3 {remote_script}"
            channel.exec_command(f"bash -c {_shquote(wrapper)}")

        out_buf = io.BytesIO()
        err_buf = io.BytesIO()
        while True:
            got_data = False
            if channel.recv_ready():
                out_buf.write(channel.recv(65536))
                got_data = True
            if channel.recv_stderr_ready():
                err_buf.write(channel.recv_stderr(65536))
                got_data = True
            if channel.exit_status_ready() and not got_data:
                while channel.recv_ready():
                    out_buf.write(channel.recv(65536))
                while channel.recv_stderr_ready():
                    err_buf.write(channel.recv_stderr(65536))
                break
            if not got_data:
                time.sleep(0.05)

        exit_code = channel.recv_exit_status()
        output = out_buf.getvalue().decode("utf-8", errors="replace").replace("\r\n", "\n")
        errors = err_buf.getvalue().decode("utf-8", errors="replace")

        brace_idx = output.find("{")
        if brace_idx > 0:
            output = output[brace_idx:]

        if "SUDO_AUTH_FAILED" in errors:
            print(f"SUDO_AUTH_FAILED: sudo rejected the password on {host}", file=sys.stderr)

        if errors.strip():
            err_file = output_file.replace(".json", ".err")
            with open(err_file, "w", encoding="utf-8") as f:
                f.write(errors)

        with open(output_file, "w", encoding="utf-8") as f:
            f.write(output)

        ok = _validate_snapshot_json(output_file, host)
        if not ok:
            print(f"  exit={exit_code}  head={output[:300]!r}", file=sys.stderr)
        return ok
    finally:
        client.close()


def collect_windows_via_paramiko(host, user, password, key_path, collector_script, output_file, timeout):
    """Upload windows-collector.ps1 via SFTP, execute it on Windows, download JSON, and clean up."""
    paramiko = _ensure_paramiko()

    print(f"Connecting to {user}@{host} via paramiko (windows)...")
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    connect_kwargs = {
        'hostname': host,
        'username': user,
        'timeout': 30,
    }
    if key_path:
        connect_kwargs['key_filename'] = key_path
    else:
        connect_kwargs['password'] = password
        connect_kwargs['allow_agent'] = False
        connect_kwargs['look_for_keys'] = False

    try:
        client.connect(**connect_kwargs)
    except Exception as e:
        print(f"SSH connection failed: {e}", file=sys.stderr)
        return False

    try:
        sftp = client.open_sftp()
        remote_dir = "C:/Windows/Temp"
        remote_script = f"{remote_dir}/windows-collector_{os.getpid()}_{int(time.time())}.ps1"
        remote_output = f"{remote_dir}/system-info.json"

        print(f"Uploading {collector_script} -> {remote_script}")
        sftp.put(collector_script, remote_script)

        cmd = f'powershell.exe -ExecutionPolicy Bypass -File "{remote_script}" -OutputDir "C:\\Windows\\Temp"'
        print(f"Running collector on {host}...")
        stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)

        stdout.channel.recv_exit_status()
        out = stdout.read().decode('utf-8', errors='replace')
        err = stderr.read().decode('utf-8', errors='replace')

        if out.strip():
            print(f"Remote stdout: {out.strip()}")
        if err.strip():
            print(f"Remote stderr: {err.strip()}", file=sys.stderr)

        try:
            sftp.stat(remote_output)
        except FileNotFoundError:
            print(f"Remote output file not found: {remote_output}", file=sys.stderr)
            return False

        print(f"Downloading {remote_output} -> {output_file}")
        sftp.get(remote_output, output_file)

        for path in (remote_script, remote_output):
            try:
                sftp.remove(path)
            except Exception:
                pass
        sftp.close()

        return _validate_snapshot_json(output_file, host)
    finally:
        client.close()


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Unified SSH snapshot collector for Linux and Windows targets."
    )
    parser.add_argument('--host', required=True, help='Remote hostname or IP')
    parser.add_argument('--user', required=True, help='SSH username')
    parser.add_argument('--collector', required=True, help='Path to collector script (.py or .ps1)')
    parser.add_argument('--output', required=True, help='Local output JSON path')
    parser.add_argument('--platform', choices=['auto', 'linux', 'windows'], default='auto',
                        help='Target OS platform (default: auto from collector extension)')
    parser.add_argument('--key-file', default=None, help='Path to SSH private key')
    parser.add_argument('--password-stdin', action='store_true',
                        help='Read SSH password from a single line on stdin')
    parser.add_argument('--timeout', type=int, default=600,
                        help='Collection timeout in seconds (default: 600)')
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)

    platform = args.platform
    if platform == 'auto':
        platform = 'windows' if args.collector.lower().endswith('.ps1') else 'linux'

    key_path = args.key_file
    password = None
    if not key_path:
        if args.password_stdin:
            password = sys.stdin.readline().rstrip('\r\n')
        else:
            password = os.environ.get('SSH_COLLECT_PASSWORD')

    if not key_path and not password:
        print(
            "ERROR: Authentication required. Provide --key-file, --password-stdin, "
            "or set SSH_COLLECT_PASSWORD in the environment.",
            file=sys.stderr,
        )
        return 1

    if platform == 'windows':
        ok = collect_windows_via_paramiko(
            args.host, args.user, password, key_path, args.collector, args.output, args.timeout
        )
    elif key_path:
        ok = collect_linux_via_ssh_key(
            args.host, args.user, key_path, args.collector, args.output, args.timeout
        )
    else:
        ok = collect_linux_via_paramiko(
            args.host, args.user, password, None, args.collector, args.output, args.timeout
        )

    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())

