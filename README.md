# pt-gtid-check

Verify, troubleshoot and fix GTID replication across a whole MySQL or MariaDB topology.

pt-gtid-check starts from any server, finds the rest of the topology (sources, replicas, Galera / Percona XtraDB
Cluster peers, Aurora instances), reads the GTID state of every server, and reports what is wrong: settings,
stopped or failing replicas, errant transactions, transactions a source has purged that a replica still needs,
duplicate server IDs and UUIDs. For each problem it explains the cause and prints the statements that fix it.
With `fix --execute` it runs the fixes that are safe to run as SQL, one at a time, after asking.

It supports MySQL 5.7 to 9.x, Percona Server, Percona XtraDB Cluster and MariaDB 10.x / 11.x, and follows
Percona Toolkit conventions (DSNs, connection options, `--recursion-method`, configuration files).

> **Status: 0.1.4.** Tested against MySQL 9.7 replication chains. MariaDB, Galera and Aurora support is covered by
> unit tests only so far: please try it on those and report problems.

## Quick start

```bash
# Check the whole topology, starting from any server in it
pt-gtid-check h=10.0.0.1

# Explain one replica in detail: GTID sets, channels, workers, comparison with its source
pt-gtid-check diagnose h=10.0.0.12

# Print the fixes, then run them one at a time (asks before each)
pt-gtid-check fix h=10.0.0.1
pt-gtid-check fix --execute h=10.0.0.1
```

Credentials come from `~/.my.cnf` by default, or `-F FILE`, `-u`/`--ask-pass`, or the DSN.

## Sample output

```
$ pt-gtid-check h=127.0.0.1,P=3310
Topology (3 servers, from 127.0.0.1:3308):
  127.0.0.1:3308                 top of the topology
                                 MySQL 9.7.1, gtid_mode ON
  127.0.0.1:3309                 replica of 127.0.0.1:3308 (SHOW REPLICAS)
                                 MySQL 9.7.1, gtid_mode ON
                                 IO Yes, SQL Yes, lag 0s, auto-position
  127.0.0.1:3310                 replica of 127.0.0.1:3309 (SHOW REPLICAS)
                                 MySQL 9.7.1, gtid_mode ON
                                 IO Yes, SQL No, lag -, auto-position

Findings:
  CRITICAL 127.0.0.1:3309
           1 errant transaction: on this server but not on 127.0.0.1:3308
           errant: 521b321c-ee62-11f1-abe2-0d3afe4d84af:1
           they carry this server's own server_uuid: written by a client connected to it (is read_only / super_read_only ON?)

  CRITICAL 127.0.0.1:3310
           The SQL thread stopped on error 1062 (the default channel, from 127.0.0.1:3309)
           worker 1: error 1062: Worker 1 failed executing transaction '51046d4e-...:6' ...; Duplicate entry '3' for key 't.PRIMARY' ...
           failing transaction: 51046d4e-ee62-11f1-89f6-7af14ca864fc:6

2 critical, 0 warnings, 0 notes on 3 servers.
Run pt-gtid-check diagnose for the reasons, and pt-gtid-check fix for the fixes (same options).
```

`fix` prints, for the same two problems:

```
[1] CRITICAL 127.0.0.1:3309
    1 errant transaction: on this server but not on 127.0.0.1:3308
    Fix: Inject empty transactions with these GTIDs at the top of the topology, from where they replicate to every server, on 127.0.0.1:3308 [runs with --execute]
      SET GTID_NEXT = '521b321c-ee62-11f1-abe2-0d3afe4d84af:1';
      BEGIN;
      COMMIT;
      SET GTID_NEXT = 'AUTOMATIC';
    Fix: Or remove them from this server's GTID history, on 127.0.0.1:3309 [run by hand: deletes all of 127.0.0.1:3309's binary logs]
      ...

[2] CRITICAL 127.0.0.1:3310
    The SQL thread stopped on error 1062 (the default channel, from 127.0.0.1:3309)
    Fix: Skip the failing transaction, on 127.0.0.1:3310 [runs with --execute --allow-inject-empty]
      SET GTID_NEXT = '51046d4e-ee62-11f1-89f6-7af14ca864fc:6';
      BEGIN;
      COMMIT;
      SET GTID_NEXT = 'AUTOMATIC';
      START REPLICA SQL_THREAD;
```

## What it checks

| Check | Severity | What it means |
|---|---|---|
| Errant transactions | critical | A replica has GTIDs its sources (or Galera peers) do not: someone wrote to the replica. After a failover the other replicas apply them, or cannot connect once they are purged. Confirmed with a fresh read of the source, so a transaction committed during the check is not reported. Reported once, on the server where it was written. A replica that is never promoted and has no replicas of its own can keep them: they never flow back to its source. |
| Errant transactions upstream | warning | Local writes on a Galera/PXC node (for example made with `wsrep_on=OFF`) that an async replica of another node does not have: it gets them if it moves to that node, or stops with error 1236 once they are purged. |
| Purged transactions | critical / warning | The source has purged binary logs holding transactions the replica does not have. Critical if the replica is disconnected (it cannot reconnect), warning if it is connected (it will fail on its next reconnect). Same calculation as MySQL's error 1236; on MariaDB it reads the Gtid_list of the source's oldest binary log. |
| SQL thread error | critical | The error, the failing GTID (from the applier workers), what the error code means, and how to get past it. |
| IO thread error | critical | Connection, authentication, purged binary logs (1236), duplicate IDs. |
| Stopped threads | warning | IO or SQL thread stopped without an error. |
| Lag | warning | More than `--max-lag` seconds behind, with the number of received but unapplied transactions. |
| Auto-positioning | warning | The replica uses binary log file and position instead of `SOURCE_AUTO_POSITION` (MariaDB: `MASTER_USE_GTID`), so it cannot be repointed after a failover. MariaDB `current_pos` is a note: `slave_pos` is recommended. |
| gtid_mode | critical / warning / note | `gtid_mode` / `enforce_gtid_consistency` not ON (MySQL). Critical on a server in asynchronous replication, a warning on the other nodes of its Galera cluster (its replicas cannot move to them), and only a note otherwise: a Galera/PXC cluster replicates between its nodes without GTIDs. |
| gtid_strict_mode | warning | Off on MariaDB. |
| Binary log settings | warning / critical | No binary log, or `log_replica_updates` off, on a replica (cannot be promoted cleanly). Critical on a Galera node with async replicas: they miss the other nodes' writes. |
| Duplicate server_uuid / server_id | critical | Usually a server cloned with its `auto.cnf`. Galera peers sharing a server_id are fine. |
| Shared gtid_domain_id | warning | Two sources of a MariaDB multi-source replica write to the same domain. |
| Replication filters | note | Filtered replicas keep matching GTIDs but different data: poor failover candidates. |
| Topology gaps | critical / warning | A server of the topology could not be reached, or a connected replica could not be identified. |

## Fixes

`fix` lists every fix. `fix --execute` runs only the first fix of each problem marked **[runs with --execute]**; when
none is, `fix` says so and does not suggest `--execute`:

| Problem | Fix | Runs with `--execute`? |
|---|---|---|
| Errant transactions (MySQL) | Inject empty transactions with those GTIDs at the top of the topology | only with `--allow-inject-empty`, up to `--max-inject` GTIDs, not on a read-only or Galera server |
| | Or remove them from the replica's GTID history (`RESET BINARY LOGS AND GTIDS` + `gtid_purged`) | by hand: deletes its binary logs |
| Errant transactions on a Galera/PXC node | On each async replica of the other nodes: commit an empty transaction with each GTID, so the replica never applies them. Nothing changes on the cluster. Right for local writes not meant to replicate, wrong for real data changes | only with `--allow-inject-empty`, up to `--max-inject` GTIDs |
| Errant transactions (MariaDB) | `RESET MASTER` and restore `gtid_slave_pos` | by hand |
| SQL error 1205, 1213 (lock wait, deadlock) | Retry: `START REPLICA SQL_THREAD` | yes |
| SQL error 1062, 1032, 1452, 1146, ... (data or schema differs) | Skip the transaction: an empty transaction with its GTID (MariaDB: `sql_slave_skip_counter`) | only with `--allow-inject-empty`, never on a Galera/PXC node |
| Stopped IO / SQL thread | `START REPLICA IO_THREAD` / `SQL_THREAD` | yes, unless the source purged what it needs |
| IO network errors | `START REPLICA IO_THREAD` once fixed | yes |
| Not using auto-positioning | `STOP REPLICA; CHANGE REPLICATION SOURCE TO SOURCE_AUTO_POSITION = 1; START REPLICA` | yes, only when running and nothing is purged or errant |
| gtid_strict_mode off (MariaDB) | `SET GLOBAL gtid_strict_mode = ON` | yes, unless errant transactions; on Galera by hand, on every node |
| Purged transactions | Rebuild the replica (clone, XtraBackup); or, if its data is already there, `SET GLOBAL gtid_purged = '+...'` (MySQL 5.7: `STOP SLAVE; RESET MASTER; SET GLOBAL gtid_purged` = executed + missing; `START SLAVE`) | by hand |
| gtid_mode (in async replication), log_bin, log_replica_updates, duplicate IDs | The steps to take | by hand (restart or a choice to make) |

How `--execute` stays safe:

- It asks before each fix (`--yes` to skip the question).
- Just before running a fix it checks the topology again, and runs the fix only if the same problem with the same
  statements is still there.
- The statements of a fix run on one connection (`SET GTID_NEXT` is per session). On an error it rolls back,
  resets `GTID_NEXT` and stops.
- Fixes that commit empty transactions (`SET GTID_NEXT`) or skip a transaction need `--allow-inject-empty` as well:
  injecting errant GTIDs, skipping a failing transaction, and marking a PXC node's local writes as done on a replica.
  The tool decides this from the statements themselves, so no fix can leave it out. Afterwards, compare the data
  with pt-table-checksum and repair it with pt-table-sync.
- On a Galera/PXC node it only starts and stops the node's own async replication and switches it to
  auto-positioning. It never writes there (no empty transactions, no skips) and never changes a setting: those fixes
  are printed for you to run by hand. This is checked twice: when the fixes are worked out, and again just before
  each one runs.
- At the end it checks the topology again and prints what is left.

## How the topology is found

From the server you name, pt-gtid-check follows `SHOW REPLICA STATUS` up to the top of the topology, then finds
every server below it, as pt-unused-indexes does:

- replicas from the Binlog Dump threads (`processlist`) and `SHOW REPLICAS` (`hosts`), see `--recursion-method`;
- Galera / PXC peers from `wsrep_incoming_addresses`, Aurora instances from `replica_host_status`;
- the nodes of `--inventory` and `--replicas` that replicate from a server found.

If a connected replica cannot be identified (the processlist does not show its port), it reports that instead of
leaving it out silently.

**A replica whose IO thread is stopped is not connected, so it cannot be found from the top.** Start from the
broken replica itself (`pt-gtid-check diagnose h=replica`): the tool always includes the server you name. Or keep
every server in `--inventory`.

## Options

```
pt-gtid-check [check|diagnose|fix] [OPTIONS] SERVER
```

| Option | Default | |
|---|---|---|
| `--inventory FILE` | | Nodes to consider, one per line: `alias=host:port`, `host:port` or a DSN |
| `--replicas LIST` | | More nodes: `alias=host:port,host:port` |
| `--recursion-method LIST` | `processlist,hosts` | `processlist`, `hosts`, `dsn=D=db,t=tbl`, `none` |
| `--max-lag SECS` | 300 | Lag warning threshold (0 disables) |
| `--execute` | | `fix`: run the fixes |
| `--yes` | | Do not ask before each fix |
| `--allow-inject-empty` | | Also run fixes that commit empty transactions or skip one (never on a Galera/PXC node) |
| `--max-inject N` | 1000 | Most empty transactions an errant-transaction fix injects |
| `--format text\|json` | text | JSON includes every server's GTID sets, channels and the findings with their fixes |
| `--color auto\|always\|never` | auto | |
| `-h -P -u -p -S -A` | | Host, port, user, password, socket, charset |
| `-F, --defaults-file FILE` | `~/.my.cnf` | |
| `--ask-pass` | | Prompt for the password |
| `--ssl-mode` | preferred | disabled, preferred, required, verify_identity |
| `--connect-timeout SECS` | 5 | |
| `--config FILE` | | Configuration files instead of the defaults (must be first) |

Configuration files, as for every Percona Toolkit tool: `/etc/percona-toolkit/percona-toolkit.conf`,
`/etc/percona-toolkit/pt-gtid-check.conf`, `~/.percona-toolkit.conf`, `~/.pt-gtid-check.conf`.

**Exit status:** 0 no problems (notes only); 1 error; 2 problems found. Use it from monitoring:
`pt-gtid-check h=db1 --format json` exits 2 when something needs attention.

### Privileges

- To check: `REPLICATION CLIENT`, `PROCESS`, and `SELECT` on `performance_schema` (applier workers).
- MariaDB: `BINLOG MONITOR` (or `REPLICATION SLAVE`) to read the oldest binary log's GTID list.
- To run fixes: what the statements themselves need: `REPLICATION_SLAVE_ADMIN` for START/STOP/CHANGE REPLICATION,
  `SYSTEM_VARIABLES_ADMIN` for SET GLOBAL and SET GTID_NEXT (or `SUPER` on MySQL 5.7 and MariaDB).

## Install

Download a binary from the [releases page](https://github.com/Percona-Lab/pt-gtid-check/releases) and check it:

```bash
curl -LO https://github.com/Percona-Lab/pt-gtid-check/releases/download/v0.1.4/pt-gtid-check-linux-amd64
curl -LO https://github.com/Percona-Lab/pt-gtid-check/releases/download/v0.1.4/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
chmod +x pt-gtid-check-linux-amd64
```

`pt-gtid-check-0.1.4-linux.tar.gz` holds both Linux binaries and a `pt-gtid-check` command that runs the right one.

### Build

```bash
make build          # bin/pt-gtid-check
make test           # unit tests
make test-live DSN=h=127.0.0.1,u=root
make dist VERSION=0.1.4
```

Go 1.22 or later; the only dependency is go-sql-driver/mysql.

## Percona Toolkit compatibility

pt-gtid-check is built to move into Percona Toolkit's `src/go/`: the command (`cmd/pt-gtid-check`) is separate from
the libraries (`gtid` for GTID set arithmetic, `topology` for discovery, `gtidcheck` for the checks and fixes); it
takes Toolkit DSNs, connection options, `--recursion-method` and configuration files, and is GPL-2.0 like the
Toolkit. Still to do before a Toolkit pull request: `--version-check` and the `.rst` documentation page.

## License

GPL-2.0. See [LICENSE](LICENSE).
