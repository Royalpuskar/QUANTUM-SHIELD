#!/usr/bin/env python3
"""Discover local OpenSSL post-quantum algorithm support and emit a migration report."""
from __future__ import annotations
import argparse, json, re, shutil, subprocess
from datetime import datetime, timezone

GROUPS={
 "kem":{"title":"Key encapsulation","signals":["ML-KEM","KYBER"]},
 "signatures":{"title":"Digital signatures","signals":["ML-DSA","DILITHIUM","SLH-DSA","SPHINCS","FALCON"]},
}
def run(command):
    try:
        p=subprocess.run(command,capture_output=True,text=True,timeout=15)
        return {"available":p.returncode==0,"output":(p.stdout+"\n"+p.stderr).strip(),"error":None}
    except subprocess.TimeoutExpired:return {"available":False,"output":"","error":"Timed out"}
    except OSError as exc:return {"available":False,"output":"","error":str(exc)}

def family_evidence(output, signals):
    """Match family identifiers, not generic prose or substrings in other names."""
    identifiers={token.replace("_","-") for token in re.findall(r"[A-Z0-9]+(?:[-_][A-Z0-9]+)*",output.upper())}
    evidence={}
    for signal in signals:
        family=signal.upper().replace("_","-")
        matches=[]
        for identifier in identifiers:
            if identifier==family:
                matches.append(identifier)
            elif identifier.startswith(family):
                suffix=identifier[len(family):]
                if suffix.startswith("-") or (suffix and suffix[0].isdigit()):
                    matches.append(identifier)
        if matches:evidence[signal]=sorted(matches)
    return evidence

def build_report(openssl, runner=run, generated_at=None):
    report={"tool":"QUANTUM-SHIELD","generatedAt":generated_at or datetime.now(timezone.utc).isoformat(),"openssl":openssl,"version":None,"versionQuerySucceeded":False,"capabilities":{},"notes":[]}
    if openssl:
        version=runner([openssl,"version"])
        report["versionQuerySucceeded"]=version["available"]
        report["version"]=version["output"] if version["available"] else None
        for key,group in GROUPS.items():
            query="kem" if key=="kem" else "signature"
            result=runner([openssl,"list","-"+query+"-algorithms"])
            output=result["output"]
            evidence=family_evidence(output,group["signals"]) if result["available"] else {}
            report["capabilities"][key]={
                "title":group["title"],"querySucceeded":result["available"],
                "signalsFound":list(evidence),"identifierEvidence":evidence,
                "advertisedAlgorithms":output.splitlines()[:80],"error":result["error"]
            }
    else:
        report["notes"].append("OpenSSL was not found on PATH.")
    found=sum(bool(x["signalsFound"]) for x in report["capabilities"].values())
    report["readiness"]="some-pq-support-advertised" if found else "no-pq-support-detected"
    report["notes"] += [
      "Only successful OpenSSL algorithm-list queries are analyzed; matches are exact family identifiers or their hyphenated/numeric variants.",
      "This checks algorithm names advertised by the local OpenSSL build; support can depend on providers and configuration.",
      "Do not treat name presence as a security certification or production readiness.",
      "Migration plans should inventory protocols, certificates, libraries, peers, and rollback paths before changing cryptography."
    ]
    return report

def main(argv=None, openssl_path=None, runner=run, now=None):
    ap=argparse.ArgumentParser(description="Check OpenSSL's advertised PQ algorithm support; does not perform cryptography.")
    ap.add_argument("--json",action="store_true",help="Print machine-readable output")
    args=ap.parse_args(argv)
    openssl=openssl_path if openssl_path is not None else shutil.which("openssl")
    report=build_report(openssl,runner=runner,generated_at=now.isoformat() if now else None)
    if args.json:print(json.dumps(report,indent=2));return report
    print("QUANTUM-SHIELD · local post-quantum capability check")
    print("OpenSSL:",report["version"] or "not available")
    for key,item in report["capabilities"].items():
        print(f"\n{item['title']}: {', '.join(item['signalsFound']) if item['signalsFound'] else 'no recognized PQ names found'}")
        if item["error"]:print("  ",item["error"])
    print("\nReadiness:",report["readiness"])
    for note in report["notes"]:print("•",note)
    return report
if __name__=="__main__":main()

