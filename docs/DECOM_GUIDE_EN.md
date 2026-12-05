# DNS decommission by IP — Guide (v0.7.3)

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
5. Run `MOP_F5DNS.txt` on **one** BIG-IP DNS of the sync group, steps 1 → 12 in order.
6. If something fails, roll back with **13.B** (merge the step 1 backups) or **13.A** (commands).
7. Monitor for 24–48 h, then archive a final `collect` with the change record.

## Splitting the change from the diagram

Open `<hostname>_F5DNS_diagram.html`, tick the Wide IPs for this window and click **Export MOP (.txt)**:
the file has the same steps, limited to the selection (its header shows the scope). Each box selects only its own
Wide IP. When a pool of the selection is deleted and another Wide IP also uses it, the MOP removes the pool from
that Wide IP too (step 5), because BIG-IP cannot delete a pool that is still assigned. A virtual server that another
pool still uses is kept.
**Export report (.txt)** lists the selection with every pool and member and what happens to each one.
Click any box to see its details in the side panel.

## Deleting extra objects (empty pools, whole Wide IPs, GTM servers)

Some objects are not touched by the IP list but you are authorized to remove them in the same window, for example
an empty pool that a Wide IP still references. Mark them directly in the diagram; there is no need to run `decom`
again:

1. Click the object and use **Mark for deletion** in the side panel (Wide IP, pool, pool member, GSLB virtual
   server, GTM server), or use the buttons in the group header: **Delete Wide IP**, **Delete empty pool**,
   **Delete GTM server**.
2. Tick **Cleanup findings** to show what usually deserves a look: empty pools, Wide IPs without pools, pools
   without a Wide IP and GTM servers without virtual servers. Empty pools carry an `EMPTY` badge.
3. **Delete list** shows what is marked, lets you unmark items or mark all empty pools at once, and previews the
   MOP (how many members, pools, Wide IPs, virtual servers and GTM servers).
4. **Export MOP (.txt)** builds the MOP for the ticked Wide IPs plus the marked objects, with the same steps,
   checks and rollback.

The browser applies the same rules as `decom`:

| Marked object | What the MOP does |
|---------------|-------------------|
| Wide IP | Deleted (step 4). Its pools are deleted too **only if no other Wide IP uses them** |
| Pool | Members removed (step 6), detached from its Wide IPs (step 5) and deleted (step 9); a Wide IP left without pools stays unless you mark it |
| Pool member | Removed (step 6); if the pool becomes empty it stays unless you mark it |
| GSLB virtual server | The pool members that use it are removed first, then the virtual server (step 11) |
| GTM server | All its virtual servers are removed (and the members that use them), then the server is deleted (step 11); rollback Step 0 re-creates it |

A topology record or a distributed application that references a marked pool or Wide IP blocks it: it goes to
*MANUAL REVIEW*. An iRule that mentions it is listed so that step 3 checks it on the device.
Marks are kept in your browser for that device and snapshot only. An object that is already deleted (by the IP list
plan or by another mark) cannot be marked again, and a mark that becomes redundant is removed from the list.
The cards at the top show the totals of the IP list when nothing is ticked or marked. As you tick Wide IPs or
mark objects they show the totals of that selection only. A Wide IP that keeps other pools is green **KEEP**.

Each object is marked on its own, in any combination (a Wide IP, a pool, a virtual server, or several together). Marking or unmarking one never changes another mark. Only the objects you mark by hand turn purple (labelled DELETE). Everything else keeps the colours of the IP-list
plan, so a pool that keeps members stays green. The side panel shows what each mark implies. Every mark is individual: it never ticks a group and never
deletes the parent object. A pool or Wide IP left empty by your marks **stays** (the MOP lists it as
`[no pools left]`); mark it too if it must go. Unticking a group removes the marks shown only in that group.
**Clear all** unticks every Wide IP and empties the delete list.

## Exports from the diagram

| Button | Output |
|--------|--------|
| **Export MOP (.txt)** | `MOP_F5DNS_selection_<date>.txt`: the MOP for the ticked Wide IPs plus the delete list |
| **Export report (.txt)** | `<hostname>_selection-report_<date>.txt`: summary, marked objects, manual review and a dependency tree per Wide IP (state, LB mode, iRules, pools in order, members with IP:port, state and plan) |
| **Export Excel (.xlsx)** | Pick the `<hostname>_F5auditdns.xlsx` that `decom` wrote; the browser downloads `<hostname>_F5auditdns_selection_<date>.xlsx` with only the rows of the selection (colours and yellow IPs kept). *Summary* gets a note with the scope; *Collection Health* and *Cleanup Procedure* are copied unchanged. The original file is not modified |

The browser can only read a file you choose, which is why Export Excel asks for the workbook.

## MOP steps

| Step | Content |
|------|---------|
| 1. Backups | UCS + `tmsh list` of every Wide IP, pool and GTM server touched → `/var/tmp/bkp_wideip.txt`, `/var/tmp/bkp_pool.txt`, `/var/tmp/bkp_server.txt` |
| 2. Verify Wide IP | `list ... all-properties` and `show ... detail` |
| 3. Verify iRules | `grep` for the pools and Wide IPs in the iRules, the Wide IP `rules`, and `wideip one-line` |
| 4. Delete Wide IP | Only Wide IPs left without any pool, or marked for deletion |
| 5. Remove pool from Wide IP | Wide IPs that keep other pools (`pools delete`, `last-resort-pool none`) |
| 6. Remove pool members | One `members delete { ... }` per pool |
| 7. Verify pool | `list` / `show` of every pool touched |
| 8. Verify pool references | `grep` in the Wide IPs and iRules for each pool to delete |
| 9. Remove pool | Only the empty pools (or marked pools) |
| 10. Verify virtual servers references | Per GTM server: discovery check and a `grep` that no pool still uses each VS |
| 11. Remove virtual servers from GTM server | One `virtual-servers delete { ... }` per GTM server, then the marked GTM servers |
| 12. Save config | `tmsh save sys config` |
| 13.A Rollback | Step 0 re-create GTM servers and re-add virtual servers → Step 1 create pools → Step 2 members (with `member-order`) → Step 3 Scenario A (create Wide IP) / Scenario B (reassign pool) → Step 4 save and validate. Scenario C: only members were removed |
| 13.B Rollback | `load sys config verify merge` + `merge` of `bkp_server.txt`, then `bkp_pool.txt`, then `bkp_wideip.txt` |

Steps 4 → 5 → 6 → 9 → 11 run in that order because BIG-IP does not allow deleting a pool
that is still assigned to a Wide IP, nor a virtual server still used by a pool member.

## Rules

| Situation | Action |
|-----------|--------|
| The member points to an IP in the list | Removed (step 6) |
| The pool keeps other members | **Kept**: only the members are removed |
| The pool becomes empty | **Deleted** (step 9), unless an iRule or a topology record mentions it (**REVIEW**) |
| The Wide IP keeps other pools | **Kept**: only the pool is removed (step 5) |
| A GSLB virtual server has a listed IP and no pool member uses it anymore | Removed from its GTM server (step 11) |
| A GTM server is left without virtual servers | Listed only; mark the GTM server in the diagram if the device was retired |
| The Wide IP has no pools left | **Deleted** (step 4), unless it belongs to a distributed-app or an iRule mentions it (**REVIEW**; its pools are kept too) |

## About the rollback

* The **13.A** commands and the workbook's *Rollback* columns are rebuilt from the REST
  snapshot: `member-order`, `ratio`, state, `load-balancing-mode`, `monitor`, `ttl`,
  pools with `order`, `last-resort-pool`, `rules`, `aliases` and `persistence`.
  Compare them with the step 1 backup.
* **13.B** restores the exact copy taken in step 1. If `verify` reports errors, do not
  run the `merge`.
* The RAW snapshot does not store iRule text (by design), so step 3 on the device is
  the iRule check.
* The step 1 UCS is the final safety net.
