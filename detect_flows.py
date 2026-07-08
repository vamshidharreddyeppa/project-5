import csv
import re
import sys
from datetime import datetime


ports_to_check = [22, 445, 3389, 5985, 5986]


def readFile(filename):
    data = []

    f = open(filename, newline="")
    reader = csv.DictReader(f)

    for row in reader:
        try:
            if row["ts"].startswith("#"):
                continue

            row["dst_port"] = int(row["dst_port"])
            row["bytes_out"] = int(row["bytes_out"])
            row["bytes_in"] = int(row["bytes_in"])
            row["time"] = datetime.fromisoformat(row["ts"].replace("Z", "+00:00"))

            data.append(row)
        except:
            pass

    f.close()
    return data


def readP95(filename):
    nums = {}

    f = open(filename)
    for line in f:
        if line.startswith("# host"):
            m = re.search(r"# host (\S+).*p95_out=([0-9.]+)KB", line)
            if m:
                host = m.group(1)
                val = float(m.group(2)) * 1024
                nums[host] = val
    f.close()

    return nums


def makeProfile(data, nums):
    prof = {}

    for row in data:
        host = row["src_ip"]

        if host not in prof:
            prof[host] = {
                "ports": [],
                "destinations": [],
                "bytes": [],
                "p95": 0,
            }

        if row["dst_port"] not in prof[host]["ports"]:
            prof[host]["ports"].append(row["dst_port"])

        if row["dst_ip"] not in prof[host]["destinations"]:
            prof[host]["destinations"].append(row["dst_ip"])

        prof[host]["bytes"].append(row["bytes_out"])

    for host in prof:
        if host in nums:
            prof[host]["p95"] = nums[host]
        else:
            prof[host]["p95"] = max(prof[host]["bytes"])

    return prof


def checkBeaconing(win, prof):
    ans = []
    groups = {}

    for row in win:
        key = row["src_ip"] + "|" + row["dst_ip"] + "|" + str(row["dst_port"])

        if key not in groups:
            groups[key] = []

        groups[key].append(row)

    for key in groups:
        flows = groups[key]

        if len(flows) >= 4:
            flows.sort(key=lambda x: x["time"])

            times = []
            sizes = []

            for i in range(1, len(flows)):
                diff = flows[i]["time"] - flows[i - 1]["time"]
                times.append(diff.total_seconds())

            for row in flows:
                sizes.append(row["bytes_out"])

            timeDiff = max(times) - min(times)
            sizeDiff = max(sizes) - min(sizes)

            host = flows[0]["src_ip"]
            dest = flows[0]["dst_ip"]
            port = flows[0]["dst_port"]

            oldDest = []
            oldPorts = []
            if host in prof:
                oldDest = prof[host]["destinations"]
                oldPorts = prof[host]["ports"]

            if timeDiff <= 5 and sizeDiff <= 50:
                if dest not in oldDest or port not in oldPorts:
                    avgTime = round(sum(times) / len(times))
                    reason = str(len(flows)) + " repeated flows every " + str(avgTime) + " seconds to destination/port not in baseline"
                    ans.append(["beaconing", host, dest, port, reason])

    return ans


def checkPortScan(win, prof):
    ans = []
    scan = {}

    for row in win:
        if row["dst_port"] in ports_to_check:
            host = row["src_ip"]

            if host not in scan:
                scan[host] = {
                    "destinations": [],
                    "ports": [],
                }

            if row["dst_ip"] not in scan[host]["destinations"]:
                scan[host]["destinations"].append(row["dst_ip"])

            if row["dst_port"] not in scan[host]["ports"]:
                scan[host]["ports"].append(row["dst_port"])

    for host in scan:
        destinations = scan[host]["destinations"]
        ports = scan[host]["ports"]

        if len(destinations) >= 4:
            oldPorts = []
            if host in prof:
                oldPorts = prof[host]["ports"]

            reason = "host touched " + str(len(destinations)) + " destinations on admin ports " + str(sorted(ports)) + "; baseline ports were " + str(sorted(oldPorts))
            ans.append(["port_scan", host, ",".join(destinations), ",".join(str(p) for p in ports), reason])

    return ans


def checkExfil(win, prof):
    ans = []

    for row in win:
        host = row["src_ip"]

        if host in prof:
            p95 = prof[host]["p95"]
            limit = p95 * 10

            if row["bytes_out"] > limit and row["bytes_out"] > 1000000:
                reason = "bytes_out " + str(row["bytes_out"]) + " is more than 10x host p95 " + str(round(p95)) + " bytes"
                ans.append(["exfil", host, row["dst_ip"], row["dst_port"], reason])

    return ans


def main():
    if len(sys.argv) != 3:
        print("usage: python3 detect_flows.py code/baseline_flows.csv code/window_flows.csv")
        return

    baseFile = sys.argv[1]
    winFile = sys.argv[2]

    base = readFile(baseFile)
    win = readFile(winFile)
    nums = readP95(baseFile)
    prof = makeProfile(base, nums)

    findings = []
    findings = findings + checkBeaconing(win, prof)
    findings = findings + checkPortScan(win, prof)
    findings = findings + checkExfil(win, prof)

    print("Findings")
    for f in findings:
        print(f[0] + " | host=" + f[1] + " | destination=" + str(f[2]) + " | port=" + str(f[3]) + " | why=" + f[4])

    print("")
    print("Total findings:", len(findings))


main()
