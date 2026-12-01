#!/usr/bin/env python3
"""Discover local OpenSSL post-quantum algorithm support and emit a migration report."""
from __future__ import annotations
import argparse, json, shutil, subprocess
from datetime import datetime, timezone

GROUPS={
 "kem":{"title":"Key encapsulation","signals":["ML-KEM","KYBER","KEM"]},
 "signatures":{"title":"Digital signatures","signals":["ML-DSA","DILITHIUM","SLH-DSA","SPHINCS","FALCON"]},
}
def run(command):
    try:
        p=subprocess.run(command,capture_output=True,text=True,timeout=15)
        return {"available":p.returncode==0,"output":(p.stdout+"\n"+p.stderr).strip(),"error":None}
    except subprocess.TimeoutExpired:return {"available":False,"output":"","error":"Timed out"}
    except OSError as exc:return {"available":False,"output":"","error":str(exc)}
def main():
    ap=argparse.ArgumentParser(description="Check OpenSSL's advertised PQ algorithm support; does not perform cryptography.")
    ap.add_argument("--json",action="store_true",help="Print machine-readable output")
    args=ap.parse_args()
    openssl=shutil.which("openssl")
    report={"tool":"QUANTUM-SHIELD","generatedAt":datetime.now(timezone.utc).isoformat(),"openssl":openssl,"version":None,"capabilities":{},"notes":[]}
    if openssl:
        v=run([openssl,"version"]);report["version"]=v["output"]
        for key,group in GROUPS.items():
            result=run([openssl,"list","-"+("kem" if key=="kem" else "signature")+"-algorithms"])
            output=result["output"]
            upper=output.upper()
            names=[signal for signal in group["signals"] if signal in upper]
            report["capabilities"][key]={"title":group["title"],"querySucceeded":result["available"],"signalsFound":names,"advertisedAlgorithms":output.splitlines()[:80],"error":result["error"]}
    else:
        report["notes"].append("OpenSSL was not found on PATH.")
    found=sum(bool(x["signalsFound"]) for x in report["capabilities"].values())
    report["readiness"]="some-pq-support-advertised" if found else "no-pq-support-detected"
    report["notes"] += [
      "This checks algorithm names advertised by the local OpenSSL build; support can depend on providers and configuration.",
      "Do not treat name presence as a security certification or production readiness.",
      "Migration plans should inventory protocols, certificates, libraries, peers, and rollback paths before changing cryptography."
    ]
    if args.json:print(json.dumps(report,indent=2));return
    print("QUANTUM-SHIELD · local post-quantum capability check")
    print("OpenSSL:",report["version"] or "not available")
    for key,item in report["capabilities"].items():
        print(f"\n{item['title']}: {', '.join(item['signalsFound']) if item['signalsFound'] else 'no recognized PQ names found'}")
        if item["error"]:print("  ",item["error"])
    print("\nReadiness:",report["readiness"])
    for note in report["notes"]:print("•",note)
if __name__=="__main__":main()
