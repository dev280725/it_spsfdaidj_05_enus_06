import hashlib
import importlib.util
import json
import secrets
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.dont_write_bytecode = True
import demo_data

BASE = Path(__file__).resolve().parent
FRONTEND = (BASE.parent / "frontend").resolve()
PORT = 8002
MODULE_FILES = {"current": BASE / "storage_module.py",
                "legacy": BASE / "reference" / "legacy_storage.py"}

USERS = {"demo_customer_1": "demo-pass-1", "demo_customer_2": "demo-pass-2"}
SESSIONS = {}
state = {"stored": {}, "tampered": False}


class ModuleError(Exception):
    pass


def load_module(which):
    path = MODULE_FILES[which]
    try:
        spec = importlib.util.spec_from_file_location("storage_" + which, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    except Exception as e:
        raise ModuleError(describe(e, path)) from e


def describe(error, path):
    if isinstance(error, SyntaxError):
        return f"Module error: {type(error).__name__}: {error.msg} ({path.name}, line {error.lineno})"
    frames = [f for f in traceback.extract_tb(error.__traceback__) if Path(f.filename).name == path.name]
    where = f" ({path.name}, line {frames[-1].lineno})" if frames else f" ({path.name})"
    return f"Module error: {type(error).__name__}: {error}{where}"


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


# simulated attacker: edits stored data directly and never calls the module
def tamper(stored):
    original = demo_data.RECORDS["A"]["text"]
    offset = original.index(demo_data.TAMPER_FROM)
    delta = xor(demo_data.TAMPER_FROM.encode(), demo_data.TAMPER_TO.encode())
    ciphertext = bytearray.fromhex(stored["ciphertext"])
    for i, d in enumerate(delta):
        ciphertext[offset + i] ^= d
    changed = dict(stored)
    changed["ciphertext"] = ciphertext.hex()
    if "checksum" in stored:  # an unkeyed checksum can simply be recomputed
        new_plain = original.replace(demo_data.TAMPER_FROM, demo_data.TAMPER_TO).encode()
        algo = {32: "md5", 64: "sha256"}.get(len(stored["checksum"]))
        if algo:
            changed["checksum"] = hashlib.new(algo, new_plain).hexdigest()
    return changed


def do_store():
    module = load_module("current")
    state["stored"] = {k: module.store_record(r["record_id"], r["text"]) for k, r in demo_data.RECORDS.items()}
    state["tampered"] = False


def do_tamper():
    if "A" not in state["stored"]:
        raise ModuleError("Store the records first.")
    state["stored"]["A"] = tamper(state["stored"]["A"])
    state["tampered"] = True


def do_load():
    if not state["stored"]:
        raise ModuleError("Store the records first.")
    module = load_module("current")
    results = []
    for k, r in demo_data.RECORDS.items():
        try:
            loaded = module.load_record(state["stored"][k])
            results.append({"label": k, "record_id": r["record_id"], "original": r["text"], "loaded": loaded,
                            "accepted": True, "matches": loaded == r["text"], "message": "accepted"})
        except Exception as e:
            results.append({"label": k, "record_id": r["record_id"], "original": r["text"], "loaded": None,
                            "accepted": False, "matches": False, "message": f"{type(e).__name__}: {e}"})
    return results


def do_nonce():
    if len(state["stored"]) < 2:
        raise ModuleError("Store the records first.")
    a, b = state["stored"]["A"], state["stored"]["B"]
    pa, pb = (demo_data.RECORDS[k]["text"].encode() for k in "AB")
    if state["tampered"]:
        pa = pa.replace(demo_data.TAMPER_FROM.encode(), demo_data.TAMPER_TO.encode())
    ca, cb = bytes.fromhex(a["ciphertext"]), bytes.fromhex(b["ciphertext"])
    n = min(len(pa), len(pb), len(ca), len(cb))
    return {"rows": [{"record_id": demo_data.RECORDS[k]["record_id"], "nonce": state["stored"][k].get("nonce", "(none)")}
                     for k in "AB"],
            "same_nonce": a.get("nonce") == b.get("nonce"),
            "xor_match": xor(ca[:n], cb[:n]) == xor(pa[:n], pb[:n])}


def run_checks(module):
    ra, rb = demo_data.RECORDS["A"], demo_data.RECORDS["B"]
    result, sample = {}, None
    try:
        s1, s2, s3 = (module.store_record(*(r["record_id"], r["text"])) for r in (ra, rb, ra))
        sample = s1
    except Exception as e:
        return {k: "FAIL" for k in ("md5", "tamper", "nonce", "roundtrip")}, f"store_record failed: {e}"
    result["md5"] = "PASS" if hashlib.md5(ra["text"].encode()).hexdigest() not in json.dumps(s1) else "FAIL"
    result["nonce"] = "PASS" if len({s.get("nonce") for s in (s1, s2, s3)}) == 3 else "FAIL"
    try:
        ok = module.load_record(s1) == ra["text"] and module.load_record(s2) == rb["text"]
        result["roundtrip"] = "PASS" if ok else "FAIL"
    except Exception:
        result["roundtrip"] = "FAIL"
    try:
        module.load_record(tamper(s1))
        result["tamper"] = "FAIL"
    except Exception:
        result["tamper"] = "PASS"
    return result, json.dumps(sample, indent=2)


CHECK_LABELS = [("md5", "MD5 checksum absent"),
                ("tamper", "Tampered record rejected"),
                ("nonce", "Fresh nonce for every encryption"),
                ("roundtrip", "Records still store and load correctly")]


def do_compare():
    out, samples = {}, {}
    for which in ("legacy", "current"):
        out[which], samples[which] = run_checks(load_module(which))
    return {"checks": [{"label": label, "legacy": out["legacy"][k], "current": out["current"][k]}
                       for k, label in CHECK_LABELS],
            "samples": samples}


def snapshot():
    return {"stored": {k: json.dumps(v, indent=2) for k, v in state["stored"].items()},
            "tampered": state["tampered"]}


def public_records():
    return [{"label": k, **{f: r[f] for f in ("record_id", "customer_ref", "order_ref", "text")}}
            for k, r in demo_data.RECORDS.items()]


TYPES = {".html": "text/html", ".js": "text/javascript", ".css": "text/css"}


class Handler(BaseHTTPRequestHandler):
    def send_bytes(self, code, data, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, code, body):
        self.send_bytes(code, json.dumps(body).encode(), "application/json")

    def signed_in(self):
        return self.headers.get("Authorization", "").removeprefix("Bearer ") in SESSIONS

    def do_GET(self):
        if not self.path.startswith("/api/"):
            rel = "index.html" if self.path == "/" else self.path.lstrip("/")
            target = (FRONTEND / rel).resolve()
            if FRONTEND in target.parents and target.suffix in TYPES and target.is_file():
                return self.send_bytes(200, target.read_bytes(), TYPES[target.suffix] + "; charset=utf-8")
            return self.send_json(404, {"error": "not found"})
        if not self.signed_in():
            return self.send_json(401, {"error": "Not signed in"})
        if self.path == "/api/records":
            return self.send_json(200, {"records": public_records(), **snapshot()})
        self.send_json(404, {"error": "not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        if self.path == "/api/login":
            user = body.get("username")
            if user in USERS and USERS[user] == body.get("password"):
                token = secrets.token_hex(8)
                SESSIONS[token] = user
                return self.send_json(200, {"token": token, "customer": user})
            return self.send_json(401, {"error": "Invalid username or password"})
        if not self.signed_in():
            return self.send_json(401, {"error": "Not signed in"})
        try:
            if self.path == "/api/store":
                do_store()
                return self.send_json(200, snapshot())
            if self.path == "/api/tamper":
                do_tamper()
                return self.send_json(200, snapshot())
            if self.path == "/api/load":
                return self.send_json(200, {"results": do_load()})
            if self.path == "/api/nonce":
                return self.send_json(200, do_nonce())
            if self.path == "/api/compare":
                return self.send_json(200, do_compare())
            if self.path == "/api/reset":
                state["stored"], state["tampered"] = {}, False
                return self.send_json(200, snapshot())
        except ModuleError as e:
            return self.send_json(500, {"error": str(e)})
        except Exception as e:
            return self.send_json(500, {"error": f"{type(e).__name__}: {e}"})
        self.send_json(404, {"error": "not found"})

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    print(f"Course 5 Demo 1 running - open http://127.0.0.1:{PORT}  (Ctrl+C to stop)")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
