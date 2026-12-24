"""Strict Ed25519-only subset of OpenSSH SSHSIG v1.
Protocol reference: https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig
No remote SSH authentication, network operation, or private key input.
"""
import base64
import hashlib
import struct
import re

RESULT_NAMESPACE=b"clasflo-r1-l-result-v1"
ENROLLMENT_NAMESPACE=b"clasflo-r1-l-enrollment-v1"
MAGIC=b"SSHSIG"
BEGIN=b"-----BEGIN SSH SIGNATURE-----"
END=b"-----END SSH SIGNATURE-----"
class BadSignature(ValueError):pass

def need(ok):
    if not ok:raise BadSignature("invalid_sshsig")

def string(b):
    return struct.pack(">I",len(b))+b

class Reader:
    def __init__(self,data):self.data=data;self.i=0
    def read(self,n):
        need(type(n) is int and 0<=n<=len(self.data)-self.i)
        out=self.data[self.i:self.i+n];self.i+=n;return out
    def u32(self):return struct.unpack(">I",self.read(4))[0]
    def str(self):
        n=self.u32();need(n<=4096);return self.read(n)
    def end(self):need(self.i==len(self.data))

def public_raw(blob):
    r=Reader(blob)
    need(r.str()==b"ssh-ed25519")
    pub=r.str();need(len(pub)==32);r.end();return pub

def parse_public(line):
    need(type(line) is str and len(line)<=128 and re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+",line) is not None)
    try:blob=base64.b64decode(line.split()[1],validate=True)
    except ValueError:raise BadSignature("public_key") from None
    return public_raw(blob)

def signed_data(message,namespace):
    return MAGIC+string(namespace)+string(b"")+string(b"sha512")+string(hashlib.sha512(message).digest())

def verify(signature,message,public_key,namespace):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    need(type(signature) is bytes and 0<len(signature)<=4096 and
         type(message) is bytes and type(public_key) is bytes and len(public_key)==32 and
         namespace in (RESULT_NAMESPACE,ENROLLMENT_NAMESPACE))
    try:
        lines=signature.splitlines()
        need(len(lines)>=3 and lines[0]==BEGIN and lines[-1]==END and
             all(re.fullmatch(rb"[A-Za-z0-9+/=]+",x) for x in lines[1:-1]))
        blob=base64.b64decode(b"".join(lines[1:-1]),validate=True)
        r=Reader(blob);need(r.read(6)==MAGIC and r.u32()==1)
        need(public_raw(r.str())==public_key)
        need(r.str()==namespace and r.str()==b"" and r.str()==b"sha512")
        sig=Reader(r.str());r.end()
        need(sig.str()==b"ssh-ed25519")
        raw=sig.str();sig.end();need(len(raw)==64)
        Ed25519PublicKey.from_public_bytes(public_key).verify(raw,signed_data(message,namespace))
    except (ValueError,InvalidSignature,struct.error) as exc:
        if isinstance(exc,BadSignature):raise
        raise BadSignature("signature_invalid") from None
