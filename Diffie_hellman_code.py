import hashlib
import hmac as _hmac
import secrets
import socket
import gcm
import hmac_lib

class DiffieHellmanKeyExchange:
    P = int(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
        "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
        "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
        "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
        "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16
    )
    G = 5
    def __init__(self):
        self.private_key = secrets.randbelow(self.P-2)+2
        self.public_key=pow(self.G,self.private_key,self.P)
        self.shared_secret=None

    def get_public_key(self)->bytes:
        return self.public_key.to_bytes(256,'big')

    def compute_shared_secret(self, peer_public_key:bytes)->bytes:
        if len(peer_public_key)!=256:
            raise ValueError("Invalid peer public key length")
        peer_int=int.from_bytes(peer_public_key,'big')
        # Reject 0, 1, P-1 and anything outside [2, P-2]
        if peer_int<2 or peer_int>self.P-2:
            raise ValueError("Invalid peer public key")
        shared_secret=pow(peer_int,self.private_key,self.P)
        if shared_secret in (0,1,self.P-1):
            raise ValueError("Invalid shared secret")
        shared_secret_bytes=shared_secret.to_bytes(256,byteorder='big')
        # HKDF-SHA256 over the handshake transcript (both public keys, sorted
        # so both sides derive identically regardless of role).
        pubs=sorted([self.get_public_key(), peer_public_key])
        transcript=b"safevision-dh-v2|"+pubs[0]+b"|"+pubs[1]
        prk=_hmac.new(hashlib.sha256(transcript).digest(),
                      shared_secret_bytes, hashlib.sha256).digest()
        self.shared_secret=_hmac.new(
            prk, b"safevision-session-key-v2\x01", hashlib.sha256).digest()
        return self.shared_secret
    def get_shared_secret(self)->bytes:
        if self.shared_secret is None:
            raise ValueError("Shared secret not generated")
        return self.shared_secret

class SecureVideoStreamWithDH:
    AAD_PREFIX = b"safeVision"
    def __init__(self):
        self.gcm=None
        self.hd=DiffieHellmanKeyExchange()
        self.is_key_established=False
        self.frame_count = 0

    def _initialize_gcm(self, shared_secret:bytes):
        self.shared_key=shared_secret
        self.gcm=gcm.GCM()
        self.gcm.setKey(list(shared_secret))

    def _hmac(self, key: bytes, data: bytes) -> bytes:
        # hmac_lib expects lists of ints and returns a list of ints
        result = hmac_lib.hmac_sha256(list(key), list(data))
        return bytes(result)
    @staticmethod
    def _recv_exactly(sock:socket.socket,n:int)->bytes:
        data=b''
        try:
            while len(data)<n:
                packet=sock.recv(n-len(data))
                if not packet:
                    raise RuntimeError(f"Socket connection broken - expected {n} bytes, got {len(data)}")
                data+=packet
        except socket.timeout:
            raise TimeoutError(f"Socket timeout while receiving {n} bytes - got {len(data)}")
        except Exception as e:
            raise RuntimeError(f"Error receiving data: {e}")
        return data