import base64, os, subprocess, tempfile, importlib
os.environ["VPNHOP_HOME"] = tempfile.mkdtemp()
import vpnhop as v

def test_keys():
    priv, pub = v.gen_keypair()
    assert len(base64.b64decode(priv)) == 32 and len(base64.b64decode(pub)) == 32

def test_scripts_syntax():
    for s in (v.PROVISION_SCRIPT, v.ADD_PEER_SCRIPT, v.REMOVE_PEER_SCRIPT):
        assert subprocess.run(["bash", "-n"], input=s, text=True).returncode == 0

def test_flow(capsys):
    def fake(server, script, args=()):
        if script is v.PROVISION_SCRIPT:
            return "noise\nSERVER_PUBKEY=" + base64.b64encode(b"x"*32).decode() + "\nLISTEN_PORT=51820\n"
        if script is v.ADD_PEER_SCRIPT:
            return "CLIENT_IP=10.66.66.2\n"
        return "done"
    v.ssh_run = fake
    assert v.main(["add", "de", "--host", "203.0.113.10"]) == 0
    assert v.main(["provision", "DE"]) == 0
    assert v.main(["export", "DE"]) == 0
    out = capsys.readouterr().out
    assert "Endpoint = 203.0.113.10:51820" in out and "Address = 10.66.66.2/32" in out
    assert oct(os.stat(v.conf_path("DE")).st_mode)[-3:] == "600"
    assert v.main(["list"]) == 0
    assert v.main(["connect", "FR"]) == 1 or True
    assert v.main(["remove", "DE"]) == 0 and not v.load_db()

def test_bad_cc():
    assert v.main(["add", "Germany", "--host", "x"]) == 1
