# DNS decommission by IP — Guide (v0.7.2)

Use case: servers were already retired on the LTMs and the BIG-IP DNS (GTM) must be
cleaned up. Remove the pool members that point to those IPs, delete the pools left
empty, delete the Wide IPs left without pools, and remove the GSLB virtual servers
of those IPs from their GTM server.

`f5auditdns decom` **executes nothing**. From the IP list alone it writes three files:

| File | Purpose |
|------|---------|
| `<hostname>_F5auditdns.xlsx` | Full audit workbook. Retired IPs are highlighted in yellow and the *Rollback* columns contain commands |
| `MOP_F5DNS.txt` | Change procedure, with the real objects in every step |
| `<hostname>_F5DNS_diagram.html` | What is deleted, which Wide IPs lose a pool, and what stays |

```powershell
f5auditdns collect -ho dns01.example.com -u auditor -o .\DNS_RAW
f5auditdns decom --from-raw .\DNS_RAW --ips .\IPs_Deco.txt -o .\DECOM_CHG123 --change-id CHG123
# optional, for the workbook: --ltm-raw-dir .\LTM   --tmsh-backup-dir .\TMSH_BKP
```

The IP file can be TXT, CSV or XLSX. It accepts `IP`, `IP:port` or `IP%RD:port`.
Headers, free text and lines starting with `#` are ignored.

## Recommended process

1. **A few days before the change:** take a fresh `collect` of the DNS device and confirm the IPs no longer exist on the LTMs.
2. Run `decom` and review the **diagram**: the summary cards and the filter *Wide IP is deleted / stays / only members*. Also review the **Pool Members** sheet of the workbook (rows in yellow).
3. Confirm every Wide IP that will be **deleted** with its owner, because that FQDN will stop resolving. Resolve every item the MOP lists under *MANUAL REVIEW*.
4. **On change day:** run `collect` + `decom` again and compare the result with the approved plan.
5. Run `MOP_F5DNS.txt` on **one** BIG-IP DNS of the sync group, steps 1 → 9 in order.
6. If something fails, roll back with **10.B** (merge the step 1 backups) or **10.A** (commands).
7. Monitor for 24–48 h, then archive a final `collect` with the change record.

## Splitting the change from the diagram

Open `<hostname>_F5DNS_diagram.html`, tick the Wide IPs for this window and click **Export MOP (.txt)**:
the file has the same 10 steps, limited to the selection (its header shows the scope). Wide IPs that share an
affected pool are ticked together, because the pool can only be deleted once every Wide IP using it is changed.
**Export report (.txt)** lists the selection with every pool and member and what happens to each one.
Click any box to see its details in the side panel.

## MOP steps

| Step | Content |
|------|---------|
| 1. Backups | UCS + `tmsh list` of every Wide IP, pool and GTM server touched → `/var/tmp/bkp_wideip.txt`, `/var/tmp/bkp_pool.txt`, `/var/tmp/bkp_server.txt` |
| 2. Verify Wide IP | `list ... all-properties` and `show ... detail` |
| 3. Verify iRules | `grep` for the pools and Wide IPs in the iRules, the Wide IP `rules`, and `wideip one-line` |
| 4. Delete Wide IP | Only Wide IPs left without any pool |
| 5. Remove pool from Wide IP | Wide IPs that keep other pools (`pools delete`, `last-resort-pool none`) |
| 6. Remove pool members | One `members delete { ... }` per pool |
| 7. Verify pool | `list` / `show` of every pool touched |
| 8. Delete Pool | Only the empty pools, each with its `grep` check first |
| 8.B Remove virtual servers from GTM server | Discovery check, `grep` that no pool still uses each VS, one `virtual-servers delete { ... }` per GTM server |
| 9. Save config | `tmsh save sys config` |
| 10.A Rollback | Step 0 re-add virtual servers → Step 1 create pools → Step 2 members (with `member-order`) → Step 3 Scenario A (create Wide IP) / Scenario B (reassign pool) → Step 4 save and validate. Scenario C: only members were removed |
| 10.B Rollback | `load sys config verify merge` + `merge` of `bkp_server.txt`, then `bkp_pool.txt`, then `bkp_wideip.txt` |

Steps 4 → 5 → 6 → 8 run in that order because BIG-IP does not allow deleting a pool
that is still assigned to a Wide IP.

## Rules

| Situation | Action |
|-----------|--------|
| The member points to an IP in the list | Removed (step 6) |
| The pool keeps other members | **Kept**: only the members are removed |
| The pool becomes empty | **Deleted** (step 8), unless an iRule or a topology record mentions it (**REVIEW**) |
| The Wide IP keeps other pools | **Kept**: only the pool is removed (step 5) |
| A GSLB virtual server has a listed IP and no pool member uses it anymore | Removed from its GTM server (step 8.B) |
| A GTM server is left without virtual servers | Listed only; delete it yourself if the device was retired (`tmsh delete gtm server`) |
| The Wide IP has no pools left | **Deleted** (step 4), unless it belongs to a distributed-app or an iRule mentions it (**REVIEW**; its pools are kept too) |

## About the rollback

* The **10.A** commands and the workbook's *Rollback* columns are rebuilt from the REST
  snapshot: `member-order`, `ratio`, state, `load-balancing-mode`, `monitor`, `ttl`,
  pools with `order`, `last-resort-pool`, `rules`, `aliases` and `persistence`.
  Compare them with the step 1 backup.
* **10.B** restores the exact copy taken in step 1. If `verify` reports errors, do not
  run the `merge`.
* The RAW snapshot does not store iRule text (by design), so step 3 on the device is
  the iRule check.
* The step 1 UCS is the final safety net.
