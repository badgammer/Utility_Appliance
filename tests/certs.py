"""Real certificates for the web-certificate tests (generated with the openssl binary, as the appliance does)."""
import os
import subprocess


def make_pair(dirpath, name="x", cn="host.example.com", days=30, san=None, issuer_cn=None, key_algo="rsa:2048"):
    """Write <name>.crt / <name>.key and return (crt, key). With issuer_cn, the cert is signed by a throwaway CA
    so that it is NOT self-signed (like a Let's Encrypt leaf)."""
    dirpath = str(dirpath)
    os.makedirs(dirpath, exist_ok=True)
    crt, key = os.path.join(dirpath, name + ".crt"), os.path.join(dirpath, name + ".key")
    san = san or [cn]
    ext = "subjectAltName=" + ",".join("DNS:" + s for s in san)
    if issuer_cn is None:
        subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", key_algo, "-keyout", key, "-out", crt,
                        "-days", str(days), "-subj", f"/CN={cn}", "-addext", ext], check=True, capture_output=True)
    else:
        ca_key, ca_crt = os.path.join(dirpath, name + "-ca.key"), os.path.join(dirpath, name + "-ca.crt")
        subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-keyout", ca_key, "-out", ca_crt,
                        "-days", "365", "-subj", f"/O=Test CA/CN={issuer_cn}"], check=True, capture_output=True)
        csr = os.path.join(dirpath, name + ".csr")
        subprocess.run(["openssl", "req", "-new", "-nodes", "-newkey", key_algo, "-keyout", key, "-out", csr,
                        "-subj", f"/CN={cn}"], check=True, capture_output=True)
        extfile = os.path.join(dirpath, name + ".ext")
        open(extfile, "w").write(ext + "\n")
        subprocess.run(["openssl", "x509", "-req", "-in", csr, "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial",
                        "-out", crt, "-days", str(days), "-extfile", extfile], check=True, capture_output=True)
    return crt, key


def make_expired(dirpath, name="old", cn="old.example.com"):
    """A genuinely expired certificate (valid Jan 2024 only), made with `openssl ca` and explicit dates."""
    dirpath = str(dirpath)
    ca_dir = os.path.join(dirpath, name + "-ca")
    os.makedirs(ca_dir, exist_ok=True)
    open(os.path.join(ca_dir, "index.txt"), "w").close()
    open(os.path.join(ca_dir, "serial"), "w").write("01\n")
    cnf = os.path.join(ca_dir, "ca.cnf")
    open(cnf, "w").write(
        "[ca]\ndefault_ca = CA_default\n[CA_default]\ndir = %s\ndatabase = index.txt\nnew_certs_dir = .\n"
        "serial = serial\ndefault_md = sha256\npolicy = pol\nunique_subject = no\n[pol]\ncommonName = supplied\n"
        "[req]\ndistinguished_name = dn\n[dn]\n" % ca_dir)
    ca_key, ca_crt = os.path.join(ca_dir, "ca.key"), os.path.join(ca_dir, "ca.crt")
    crt, key = os.path.join(dirpath, name + ".crt"), os.path.join(dirpath, name + ".key")
    csr = os.path.join(ca_dir, "leaf.csr")
    run = lambda *a: subprocess.run(a, check=True, capture_output=True, cwd=ca_dir)  # noqa: E731
    run("openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-keyout", ca_key, "-out", ca_crt, "-days", "30", "-subj", "/CN=CA")
    run("openssl", "req", "-new", "-nodes", "-newkey", "rsa:2048", "-keyout", key, "-out", csr, "-subj", f"/CN={cn}")
    run("openssl", "ca", "-batch", "-config", cnf, "-cert", ca_crt, "-keyfile", ca_key, "-in", csr, "-out", crt,
        "-startdate", "20240101000000Z", "-enddate", "20240201000000Z", "-notext")
    return crt, key


def make_encrypted_key(dirpath, name="enc"):
    crt, key = make_pair(dirpath, name=name)
    enc = os.path.join(str(dirpath), name + "-enc.key")
    subprocess.run(["openssl", "pkey", "-in", key, "-out", enc, "-aes256", "-passout", "pass:secret"],
                   check=True, capture_output=True)
    return crt, enc
