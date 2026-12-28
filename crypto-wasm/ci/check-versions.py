#!/usr/bin/env python3
"""Fail unless Cargo.lock resolves exactly the required, non-pre-release versions.

Also prints the resolved-version summary that is uploaded as a CI artifact.
"""
import re
import sys
import tomllib

REQUIRED = {
    "openmls": "0.10.0",
    "openmls_traits": "0.7.0",
    "openmls_rust_crypto": "0.7.0",
    "openmls_basic_credential": "0.7.0",
    "openmls_memory_storage": "0.7.0",
}
REPORTED = [
    "getrandom", "wasm-bindgen", "js-sys", "ed25519-dalek", "sha2", "zeroize",
    "serde", "serde_json", "tls_codec", "hpke-rs", "rand_chacha", "web-time",
]

with open("Cargo.lock", "rb") as handle:
    packages = tomllib.load(handle)["package"]

resolved = {}
for package in packages:
    resolved.setdefault(package["name"], []).append(package["version"])

errors = []
print("Resolved versions (from Cargo.lock)")
for name, wanted in REQUIRED.items():
    found = resolved.get(name, [])
    print(f"  {name} = {', '.join(found) or 'MISSING'}")
    if found != [wanted]:
        errors.append(f"{name}: expected exactly {wanted}, found {found}")
    if any(re.search(r"-(rc|alpha|beta|pre)", v) for v in found):
        errors.append(f"{name}: pre-release version resolved: {found}")
for name in REPORTED:
    print(f"  {name} = {', '.join(resolved.get(name, ['(not present)']))}")

# The browser CSPRNG backend depends on the getrandom major line:
#   0.2.x -> feature `js`;  0.3.x / 0.4.x -> feature `wasm_js`.
# Cargo.toml enables `wasm_js`, so every resolved getrandom must be >= 0.3.
for version in resolved.get("getrandom", []):
    major, minor = (int(part) for part in version.split(".")[:2])
    if (major, minor) < (0, 3):
        errors.append(
            f"getrandom {version} resolved: it needs the `js` feature, "
            "but Cargo.toml only enables `wasm_js`"
        )
if "getrandom" not in resolved:
    errors.append("getrandom is not in Cargo.lock")

if errors:
    print("\nVERSION CHECK FAILED", file=sys.stderr)
    for error in errors:
        print(f"  - {error}", file=sys.stderr)
    sys.exit(1)
print("\nVersion check passed.")
