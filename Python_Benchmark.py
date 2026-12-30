"""
Lylah Clark 12/07

Python Benchmarking for the following operations:
ECDSA-P256
ML-DSA-44
ML-DSA-65
Falcon-512
ML-KEM-768

The code measures:
1) Latency for all operations,
    measures median & p99 for signatures and verification for cached and uncached certificates
2) how many verifications per second it can sustain,
    R is the messages per second, N vehicles x 10Hz, where new senders and pseudonym changes
    cost a chain 2 (CA) check instead
3) the byte size of certificates, signatures, and keys.
"""

import gc, json, math, multiprocessing, os, platform, random, statistics
import subprocess, time
from contextlib import ExitStack
from datetime import datetime
from pathlib import Path

import cryptography
import oqs
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

'''Global parameters'''
iters = 10000 # timed runs per operation
warmup = 1000 # warmup runs per operation
throughput_secs = 10 # seconds to measure throughput
CPM_bytes = 1120 # size of fake CPM
cert_bytes = 100 # size of fake certificate -- realistic size

N = [25, 50, 100, 200, 400] # Number of vehicles
R = 10 # 10 messages per second per vehicle
sec_in_range = 60 # seconds the vehicles are in range of each other
pseud_lifetime = 300 # seconds before the pseudonym changes
sig_schemes = ['ECDSA-P256', 'ML-DSA-44', 'ML-DSA-65','Falcon-512']
kem_scheme = 'ML-KEM-768'

'''Timers'''
#Time a zero argument function and return median and p99
def benchmark(fn, iters=iters, warmup=warmup):
    if iters <= 0:
        raise ValueError("iters must be greater than 0")
    if warmup < 0:
        raise ValueError("warmup cannot be negative")

    for _ in range(warmup): # warming up fn
        fn()

    times = [0] * iters
    gc.collect()
    gc_was_enabled = gc.isenabled()
    gc.disable()

    try:
        for i in range(iters):
            start = time.perf_counter_ns()
            fn()
            end = time.perf_counter_ns()
            times[i] = end - start
    finally:
        if gc_was_enabled:
            gc.enable()

    times.sort()
    median = statistics.median(times)
    p99 = times[math.ceil(0.99 * iters) - 1]
    return {"median_us": median / 1000, 'p99_us': p99/1000, "mean_us": statistics.fmean(times) / 1000}

def throughput(fn, seconds=throughput_secs):
    # See how many times we can call fn in given seconds
    count = 0
    start = time.perf_counter() #starting the timer
    stop = start + seconds
    while time.perf_counter() < stop:
        fn()
        count += 1
    return count / (time.perf_counter() - start)

'''Adapting the signatures so they can all be used together'''
def make_sig_scheme(name, stack):
    if name == "ECDSA-P256":
        alg = ec.ECDSA(hashes.SHA256())
        curve = ec.SECP256R1()

        def new_signer():
            key = ec.generate_private_key(curve) #generate the private key
            pub = key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint) #extract public key as plain bytes
            return pub, lambda data: key.sign(data, alg)

        def prepare_public_key(pub):
            return ec.EllipticCurvePublicKey.from_encoded_point(curve, pub)

        def verify(data, signature, pub):
            try:
                pub.verify(signature, data, alg)
                return True
            except InvalidSignature:
                return False
        return new_signer, prepare_public_key, verify
    
    if name not in oqs.get_enabled_sig_mechanisms():
        raise ValueError(f"{name} is not enabled in the installed liboqs")
    verifier = stack.enter_context(oqs.Signature(name))

    def new_signer():
        signer = stack.enter_context(oqs.Signature(name)) # each signer holds its own secret key
        return signer.generate_keypair(), signer.sign

    return new_signer, lambda pub: pub, verifier.verify # oqs verify(message, signature, public_key) returns True or False

def must_verify(verify, data, signature, pub, description):
    if not verify(data, signature, pub):
       raise RuntimeError(f"Verification failed for {description} with signature {signature.hex()} and public key {pub.hex()}")

'''Certificates and the chain of trust root -> CA -> leaf -> message'''

def make_cert(identity, public_key):
    return identity + b"\0" + bytes(cert_bytes) + public_key

def parse_cert(cert, identity):
    # Check the identity tag and pull the public key back out
    header_len = len(identity) + 1 + cert_bytes
    if not cert.startswith(identity + b"\0") or len(cert) <= header_len:
        raise ValueError(f"Invalid certificate for {identity.decode()} certificate")
    return cert[header_len:]

def build_sig_ops(name, message, stack):
    # return (operations, sizes)
    new_signer, prepare_public_key, verify = make_sig_scheme(name, stack)
    root_pub, root_sign = new_signer()
    ca_pub, ca_sign = new_signer()
    leaf_pub, leaf_sign = new_signer()
    root_pub = prepare_public_key(root_pub)

    ca_cert = make_cert(b"ca", ca_pub)
    leaf_cert = make_cert(b"leaf", leaf_pub)
    ca_sig = root_sign(ca_cert) # root backs up the CA
    leaf_sig = ca_sign(leaf_cert) # CA backs up the leaf
    msg_sig = leaf_sign(message) # leaf signs the CPM

    #keys we would already hold if the certificates were cached
    cached_ca_pub = prepare_public_key(parse_cert(ca_cert, b"ca"))
    cached_leaf_pub = prepare_public_key(parse_cert(leaf_cert, b"leaf"))

    def chain_3():
        # when nothing is cached so we have to verify the whole chain
        ca_key = prepare_public_key(parse_cert(ca_cert, b"ca"))
        must_verify(verify, ca_cert, ca_sig, root_pub, "CA certificate")
        leaf_key = prepare_public_key(parse_cert(leaf_cert, b"leaf"))
        must_verify(verify, leaf_cert, leaf_sig, ca_key, "Leaf certificate")
        must_verify(verify, message, msg_sig, leaf_key, "Message")

    def chain_2():
        # only the CA is cached so we have to verify the leaf and message -- this is the usual case
        leaf_key = prepare_public_key(parse_cert(leaf_cert, b"leaf"))
        must_verify(verify, leaf_cert, leaf_sig, cached_ca_pub, "Leaf certificate")
        must_verify(verify, message, msg_sig, leaf_key, "Message")

    def chain_1():
        # just have to check the message signature 
        must_verify(verify, message, msg_sig, cached_leaf_pub, "Message")
        
    for check in (chain_3, chain_2, chain_1):
        check()
    ops = {
        "sign": lambda: leaf_sign(message),
        "verify": chain_1,
        "verify-2": chain_2,
        "verify-3": chain_3,
    }
    leaf_cert_total = len(leaf_cert) + len(leaf_sig)  # renamed so it doesn't shadow the global cert_bytes
    sizes = {
        "public_key_bytes": len(leaf_pub),
        "signature_bytes": len(msg_sig),
        "certificate_bytes": leaf_cert_total,
        "message_bytes": len(message),
        "full_message_bytes": len(message) + len(msg_sig) + 2 * leaf_cert_total, #msg + sig + leaf & ca certs
    }
    return ops, sizes

def throughput_worker(name, op, message, seconds, barrier, queue):
    with ExitStack() as stack:
        ops, _ = build_sig_ops(name, message, stack)
        fn = ops[op]
        for _ in range(warmup):
            fn()
        barrier.wait(timeout=300) # wait for all processes to be ready
        queue.put(throughput(fn, seconds))

def measure_v(name, op, message, n_procs, seconds):
    ctx = multiprocessing.get_context("spawn")
    barrier = ctx.Barrier(n_procs)
    queue = ctx.Queue()
    procs = [
        ctx.Process(target=throughput_worker, args=(name, op, message, seconds, barrier, queue))
        for _ in range(n_procs)
    ]
    for p in procs:
        p.start()
    rates = [queue.get(timeout=seconds +300) for _ in procs]
    for p in procs:
        p.join()
    return sum(rates)

""" KEM (key exchange is different from signature schemes)"""
def build_kem_ops(name):
    if name not in oqs.get_enabled_kem_mechanisms():
        raise ValueError(f"{name} is not enabled in the installed liboqs")
    
    with oqs.KeyEncapsulation(name) as keygen_kem, oqs.KeyEncapsulation(name) as kem:
        public_key = kem.generate_keypair()
        ciphertext, shared_secret = kem.encap_secret(public_key)
        if kem.decap_secret(ciphertext) != shared_secret:
            raise RuntimeError(f"Key exchange failed for {name}")

        ops = {
            "keygen": lambda: keygen_kem.generate_keypair(),
            "encap": lambda: kem.encap_secret(public_key),
            "decap": lambda: kem.decap_secret(ciphertext),
        }
        latency = {op: benchmark(fn) for op, fn in ops.items()}
        sizes = {
            "public_key_bytes": len(public_key),
            "ciphertext_bytes": len(ciphertext),
            "shared_secret_bytes": len(shared_secret),
        }
        return latency, sizes

"""V/R"""
def v_over_r(v_verify, v_chain2, n):
    r = n * R
    events = n / sec_in_range + n / pseud_lifetime
    busy = (r - events) / v_verify + events / v_chain2
    return {"N": n, "R_msg_per_sec": r, "events_per_sec": events, "V_over_R": 1/busy}

"""Environment information and saving"""""

def read_first_line(path):
    try:
        return Path(path).read_text().strip("\x00\n ")
    except OSError:
        return None

def available_cpu_count():
    if hasattr(os, "sched_getaffinity"):
        return len(os.sched_getaffinity(0))
    cpu_count = os.cpu_count()
    if cpu_count is None:
        raise RuntimeError("Unable to determine the available CPU count")
    return cpu_count

def run_cmd(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
def environment_info():
    return {
        "date": datetime.now().isoformat(timespec="seconds"),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "device_model": read_first_line("/proc/device-tree/model"),  # e.g. the Jetson name
        "cpu_count_logical": os.cpu_count(),
        "cpu_governor": read_first_line("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"),
        "jetson_power_mode": run_cmd(["nvpmodel", "-q"]),           # None on non-Jetson
        "python": platform.python_version(),
        "cryptography": cryptography.__version__,
        "liboqs": oqs.oqs_version() if hasattr(oqs, "oqs_version") else None,
        "liboqs_python": oqs.oqs_python_version() if hasattr(oqs, "oqs_python_version") else None,
        "cpu_affinity": sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else None,
        "settings": {
            "iters": iters, "warmup": warmup, "throughput_seconds": throughput_secs,
            "cpm_bytes": CPM_bytes, "cert_metadata_bytes": cert_bytes,
            "rate_hz": R, "seconds_in_range": sec_in_range,
            "pseudonym_lifetime_s": pseud_lifetime,
        },
    }

def save_json(results):
    folder = Path("results")
    folder.mkdir(exist_ok=True)
    path = folder / f"benchmark_{datetime.now():%Y%m%d_%H%M%S}.json"
    path.write_text(json.dumps({"environment": environment_info(), "results": results}, indent=2))
    return path

"""Running everything!"""
def run_benchmarks(schemes=sig_schemes, iters=iters, warmup=warmup, seconds=throughput_secs):
    message = random.Random(0).randbytes(CPM_bytes)
    all_cores = available_cpu_count()
    results = {}

    for name in schemes:
        print(f"Benchmarking {name} ...", flush=True)
        with ExitStack() as stack:
            ops, sizes = build_sig_ops(name, message, stack)
            latency = {op: benchmark(fn, iters, warmup) for op, fn in ops.items()}

        v = {}
        for op in ("verify", "verify-2"):
            v[op] = {
                "single_core_per_s": measure_v(name, op, message, 1, seconds),
                "all_core_per_s": measure_v(name, op, message, all_cores, seconds) if all_cores > 1 else None,
            }
        vr = {
            which: [v_over_r(v["verify"][which], v["verify-2"][which], n) for n in N]
            for which in ("single_core_per_s", "all_core_per_s")
            if v["verify"][which] is not None  # all-core is None when pinned to one core
        }
        results[name] = {"latency": latency, "throughput": v, "sizes": sizes, "V_over_R": vr}

    if kem_scheme:
        latency, sizes = build_kem_ops(kem_scheme)
        results[kem_scheme] = {"latency": latency, "sizes": sizes}
    return results

def print_results(results):
    header = f"{'Scheme':<12} {'Operation':<12} {'Median (us)':<12} {'P99 (us)':<12}"
    print("\n" + header)
    print("-" * len(header))
    for scheme, data in results.items():
        for op, stats in data["latency"].items():
            print(f"{scheme:<12} {op:<12} {stats['median_us']:<12.2f} {stats['p99_us']:<12.2f}")

    print("\nSizes (bytes)")
    for scheme, data in results.items():
        print(f"  {scheme:<12} {data['sizes']}")

    print("\nThroughput V (verifications per second)")
    for scheme, data in results.items():
        for op, rates in data.get("throughput", {}).items():
            all_core = rates['all_core_per_s']
            all_core_text = f"{all_core:>10.0f}" if all_core is not None else "   skipped"
            print(f"  {scheme:<12} {op:<8} 1 core: {rates['single_core_per_s']:>10.0f}   "
                  f"all cores: {all_core_text}")

    print("\nV/R  (>= 1 keeps up)")
    for scheme, data in results.items():
        for which, rows in data.get("V_over_R", {}).items():
            line = "  ".join(f"N={r['N']}: {r['V_over_R']:.2f}" for r in rows)
            print(f"  {scheme:<12} {which:<18} {line}")


if __name__ == "__main__":
    results = run_benchmarks()
    print_results(results)
    print(f"\nSaved to {save_json(results)}")