# sim/topo_helpers.py
# Pure helpers for sim/segmentation_topo.py (no Mininet import, so they are unit-testable on the host).
import json
import shlex


def client_cmd(client_path, args):
    """Shell command that runs the lab client with safely quoted arguments."""
    return " ".join(["python3", shlex.quote(client_path)] + [shlex.quote(str(a)) for a in args])


def parse_last_json(output):
    """Return the last JSON object printed by the lab client, or an explicit error dict."""
    for line in reversed(output.splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                return json.loads(line)
            except ValueError:
                continue
    return {"error": "no_json", "raw": output[-300:]}


def server_cmd(argv, log_path):
    """Detached server start: stdout and stderr go to log_path, so a crash is visible instead of silent."""
    quoted = " ".join(shlex.quote(str(a)) for a in argv)
    return f"nohup {quoted} > {shlex.quote(log_path)} 2>&1 &"


def keys_write_cmd(path, keys_json):
    """Write the key file through python, so JSON quoting is never left to the shell."""
    code = "import pathlib,sys; pathlib.Path(sys.argv[1]).write_text(sys.argv[2])"
    return "python3 -c " + shlex.quote(code) + " " + shlex.quote(path) + " " + shlex.quote(keys_json)


def count_json_lines(text):
    return sum(1 for line in text.splitlines() if line.strip().startswith("{"))
