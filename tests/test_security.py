import hashlib, json, pathlib, sys, tempfile
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from src.tuf_gate import TufGate
from src.control_plane import ProjectCanaryControlPlane

key = Ed25519PrivateKey.generate(); d = pathlib.Path(tempfile.mkdtemp()); img = d / "img"; img.write_bytes(b"v2")
def put(role, version, payload, expires="2099-01-01T00:00:00Z", sign=True):
    body = json.dumps({"role": role, "version": version, "expires": expires, "payload": payload}).encode()
    (d / f"{role}.json").write_text(json.dumps({"signed_hex": body.hex(), "signatures": {"primary": key.sign(body).hex()} if sign else {}}))
def chain(v=2, **bad):
    put("root", 1, {}); put("timestamp", v, {}); put("snapshot", v, {"timestamp_version": v, "targets_version": v})
    put("targets", v, {"image_sha256": hashlib.sha256(img.read_bytes()).hexdigest()}, **bad)
def check(): return TufGate(key.public_key(), d / "versions").verify_slot(img, d)[0]
chain(sign=False); assert not check(), "unsigned targets accepted"
chain(expires="2000-01-01T00:00:00Z"); assert not check()
chain(); assert check()
chain(v=1); assert not check(), "rollback accepted after restart"
cp = ProjectCanaryControlPlane(d / "none.py", d / "ledger.jsonl")
try: cp.request_agent(pathlib.Path(__file__).resolve().parents[1] / "policies/default.json", ["echo"]); raise SystemExit("no approval needed")
except PermissionError as e: assert "approval" in str(e)
print("All security tests passed.")
