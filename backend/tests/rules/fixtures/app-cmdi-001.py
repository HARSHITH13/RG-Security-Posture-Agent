import os
import subprocess


def positives(host, path):
    # ruleid: APP-CMDI-001.python
    subprocess.run("ping -c 1 " + host, shell=True)
    # ruleid: APP-CMDI-001.python
    os.system(f"tar czf /tmp/out.tgz {path}")
    # ruleid: APP-CMDI-001.python
    subprocess.check_output(f"nslookup {host}", shell=True)


def negatives(host):
    # ok: APP-CMDI-001.python
    subprocess.run(["ping", "-c", "1", host], check=True)
    # ok: APP-CMDI-001.python
    os.system("uptime")
    # ok: APP-CMDI-001.python
    subprocess.run("ls -la", shell=True)
