# Surface Ledger | Enterprise Attack Surface Management

Surface Ledger helps a SOC analyst answer one question after importing a new report: **What changed since the previous snapshot?** It compares DNS records and open services for approved assets and records when each change was reviewed.

**Python 3.13 · FastAPI · SQLite · Optional PostgreSQL · Local web dashboard**

![Illustrative inventory showing owners, risk labels and open services](docs/dashboard.png)

*All three previews are AI-generated mockups based on synthetic lab data. The running application differs slightly in layout.*

## Investigation walkthrough

The sample baseline contains one DNS A record and one HTTPS service. The second snapshot contains three observed assets and two open ports. Four changes enter the review queue.

| Observation | Evidence | Analyst follow-up |
| --- | --- | --- |
| Service metadata changed | TCP 443 on 192.0.2.10 changed from Example 1 to Example 2 | Compare the reported version with the deployment record. |
| Additional open port | TCP 8443 appeared on 192.0.2.10 | Ask the infrastructure owner whether this listener is expected. |
| Newly observed hostname | portal.example.test was already approved but absent from the baseline | Check the launch date with the web team. |
| DNS record added | portal.example.test now aliases example.test | Confirm the intended destination with the DNS owner. |

![Four changes reviewed in the sample run](docs/change-review.png)

A review timestamp records analyst acknowledgement. It does not establish that an exposure was fixed. Pending counts apply to the selected snapshot only.

<details>
<summary>View snapshot history</summary>

![Sample history with review counts by snapshot](docs/history.png)

The preview includes an earlier practice import. A fresh two-import run produces two history entries.

</details>

## How it works

1. The browser submits an approved asset list, owner, risk label and manual authorization reference to FastAPI.
2. The importer checks exact hostnames and IPs before saving DNS CSV and Nmap XML evidence. An out-of-scope asset rejects the entire import.
3. The comparison engine checks each snapshot against the immediately preceding import. The first import establishes a baseline.
4. SQLite or PostgreSQL stores the inventory, evidence and review timestamps. Owner and risk assignments reflect current values across all views.

**Scope:** This single-user application processes existing reports offline. It does not verify domain control, discover hosts or run scans.

## Windows quick start

Install Python 3.13 and Git. From PowerShell run the following commands.

```powershell
git clone https://github.com/bhageerathinfosec/Enterprise-Attack-Surface-Management.git
cd Enterprise-Attack-Surface-Management
.\Start.cmd
```

The launcher creates a virtual environment, installs dependencies and opens http://127.0.0.1:8090. The first installation needs internet access. Press Ctrl+C to stop the server.

## Reproduce the sample run

Use a fresh SQLite database. All sample names and addresses are fictional.

1. Choose **Approve assets** and select [assets.csv](samples/assets.csv). Use the lab-only reference **LAB-001** and confirm the sample scope.
2. Choose **Import snapshot** twice, using the file pairs below in order.

| Label | DNS CSV | Nmap XML | Observed assets | Open ports | Initial pending |
| --- | --- | --- | ---: | ---: | ---: |
| Baseline-01 | [day1.csv](samples/day1.csv) | [day1.xml](samples/day1.xml) | 2 | 1 | 0 |
| Day-02 | [day2.csv](samples/day2.csv) | [day2.xml](samples/day2.xml) | 3 | 2 | 4 |

Open **Change review**, compare each finding with the table above and mark each reviewed. Day-02 should show zero pending. Use **History** to revisit earlier imports.

## Validation

```powershell
.\.venv\Scripts\python.exe -m unittest -v
```

Seven tests passed on Windows with SQLite. They cover transaction rollback, the review workflow, cross-site request rejection, scope enforcement, permission checks, repeated evidence and malformed XML. Tests use temporary databases. PostgreSQL has not been validated in this lab.

## Data contract

- Verify permission outside the app first. The checkbox records a manual attestation with a reference. It cannot prove domain control or validate a ticket. Enter a reference only, never a secret. There is no active discovery path.
- Use UTF-8 CSV with the exact headers in samples. Approve each hostname, subdomain and IP individually. No implicit wildcard or IP authorization. Add new names with an incremental asset CSV. Risk labels are Low, Medium, High and Critical.
- DNS values are evidence only. Remove sensitive TXT values before import. Only record owners are matched to scope. Each XML host needs one approved IPv4 or IPv6 address. Only open TCP, UDP and SCTP ports and service name, product and version are retained. Unsupported or out-of-scope data can reject the complete import.
- Use complete, comparable snapshots in chronological order with unique labels. Import order determines comparison. At least one DNS record or open service is required. Missing observations do not establish closure. A newly seen service does not by itself prove internet reachability. Confirm the report vantage point and authorized change ticket with the owner before escalation.
- Keep request JSON under 3 MB. This local lab stores the full ledger in a single transactional row. It has no multi-user login, role separation, revocation workflow or tamper-proof audit. Keep it loopback-only on a trusted workstation. Protect backups and never commit real inventories or reports.

## PostgreSQL option

Use an existing empty dedicated PostgreSQL database with a role allowed to create tables in its own schema. After the initial setup, stop the server and run in PowerShell from the project folder.

```powershell
.\.venv\Scripts\python.exe -m pip install "psycopg[binary]>=3.2,<4"
$env:ASM_DATABASE_URL = Read-Host "PostgreSQL connection URI (use pgpass for password)"
.\.venv\Scripts\python.exe launch.py
```

Example URI with credentials supplied separately via pgpass is postgresql://ledger@localhost:5432/ledger. This starts a separate ledger. No automatic migration. Remove-Item Env:ASM_DATABASE_URL switches back in the current shell after stopping the server.
