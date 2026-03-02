"""
KLDF Suite – Cryptography Module Backend
Real hash cracking (Dictionary, Brute Force)
"""
import hashlib
import itertools
import string
import time
import os

# A small embedded list of common passwords to avoid depending on external files
COMMON_PASSWORDS = [
    "123456", "password", "12345678", "qwerty", "12345", "123456789",
    "football", "1234", "1234567", "monkey", "dragon", "letmein", "admin",
    "iloveyou", "princess", "111111", "welcome", "shadow", "mustang",
    "superman", "starwars", "batman", "liverpool", "freedom", "matrix"
]

def hash_string(text: str, algo: str) -> str:
    """Generate hash of the given string using specified algorithm."""
    algo_map = {
        "MD5": hashlib.md5,
        "SHA-1": hashlib.sha1,
        "SHA-256": hashlib.sha256,
        "SHA-512": hashlib.sha512
    }
    if algo not in algo_map:
        raise ValueError(f"Unsupported algorithm: {algo}")
    fn = algo_map[algo]
    return fn(text.encode('utf-8')).hexdigest()

def perform_dictionary_attack(target_hash: str, algo: str, progress_cb, log_cb, abort_check) -> str:
    """
    Performs a simple dictionary attack using an embedded list and optional local wordlist file.
    Returns the plaintext if found, else None.
    """
    wordlist = list(COMMON_PASSWORDS)

    # Optional: try to load a local rockyou snippet if available
    local_wordlist = os.path.join(os.path.dirname(__file__), "wordlist.txt")
    if os.path.exists(local_wordlist):
        try:
            with open(local_wordlist, "r", encoding="utf-8", errors="ignore") as f:
                wordlist.extend([line.strip() for line in f if line.strip()])
        except Exception:
            pass

    total = len(wordlist)
    start_time = time.time()
    for i, word in enumerate(wordlist):
        if abort_check():
            return None

        # Report progress periodically
        if i % 5000 == 0:
            elapsed = time.time() - start_time
            speed = int(i / elapsed) if elapsed > 0 else 0
            progress_cb(min(99, int((i / total) * 100)), speed, i, elapsed)

        if hash_string(word, algo) == target_hash:
            return word

    return None

def perform_brute_force_attack(target_hash: str, algo: str, max_length: int, progress_cb, log_cb, abort_check) -> str:
    """
    Performs a brute-force attack up to max_length characters (a-z, 0-9).
    Returns the plaintext if found, else None.
    """
    charset = string.ascii_lowercase + string.digits
    start_time = time.time()
    attempts = 0

    for length in range(1, max_length + 1):
        if abort_check():
            return None
            
        total_for_length = len(charset) ** length
        log_cb(f"Testing length {length} ({total_for_length} combinations)...")
        
        for p in itertools.product(charset, repeat=length):
            if abort_check():
                return None
            
            word = "".join(p)
            attempts += 1
            
            # Report progress periodically
            if attempts % 10000 == 0:
                elapsed = time.time() - start_time
                speed = int(attempts / elapsed) if elapsed > 0 else 0
                progress_cb(min(99, int((attempts / (total_for_length * 2)) * 100)), speed, attempts, elapsed)

            if hash_string(word, algo) == target_hash:
                return word

    return None
