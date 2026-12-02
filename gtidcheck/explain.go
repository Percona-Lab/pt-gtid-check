package gtidcheck

import (
	"fmt"
	"strconv"
	"strings"
)

// errorKind classifies a replication error.
type errorKind int

const (
	kindOther     errorKind = iota
	kindTransient           // retrying is likely to work
	kindData                // the replica's data differs from the source's
	kindSchema              // a table or database differs
	kindNetwork             // cannot reach or log in to the source
	kindPurged              // the source purged binary logs the replica needs
	kindAhead               // the replica has transactions the source does not
	kindIdentity            // duplicate server_id / server_uuid
)

type explanation struct {
	kind errorKind
	text string
}

var sqlErrors = map[int]explanation{
	1062: {kindData, "Duplicate key: the row the transaction inserts is already on the replica. The replica's data differs from the source's, usually because someone wrote to the replica, or a transaction was skipped before."},
	1032: {kindData, "Row not found: the transaction updates or deletes a row the replica does not have. The replica's data differs from the source's."},
	1452: {kindData, "Foreign key check failed: a parent row is missing on the replica. The replica's data differs from the source's."},
	1451: {kindData, "Foreign key check failed: the row still has child rows on the replica. The replica's data differs from the source's."},
	1146: {kindSchema, "The table does not exist on the replica. It was dropped or never created there, or a replication filter left it out."},
	1050: {kindSchema, "The table already exists on the replica."},
	1051: {kindSchema, "The table to drop does not exist on the replica."},
	1007: {kindSchema, "The database already exists on the replica."},
	1008: {kindSchema, "The database to drop does not exist on the replica."},
	1049: {kindSchema, "The database does not exist on the replica."},
	1054: {kindSchema, "A column is missing on the replica: its table definition differs from the source's."},
	1060: {kindSchema, "The column already exists on the replica."},
	1061: {kindSchema, "The index already exists on the replica."},
	1091: {kindSchema, "The column or index to drop does not exist on the replica."},
	1677: {kindSchema, "A column type differs between the source and the replica (see replica_type_conversions)."},
	1205: {kindTransient, "Lock wait timeout: another session on the replica held a lock the transaction needed. Retrying usually works."},
	1213: {kindTransient, "Deadlock with another session on the replica. Retrying usually works."},
	1317: {kindTransient, "The query was interrupted."},
}

var ioErrors = map[int]explanation{
	1045:  {kindNetwork, "The replication user cannot log in to the source: check its user name, password and host in the source's mysql.user."},
	2003:  {kindNetwork, "The replica cannot reach the source: check that the source is running, and the network and firewall between them."},
	2005:  {kindNetwork, "The source's host name does not resolve."},
	2013:  {kindNetwork, "The connection to the source was lost."},
	2061:  {kindNetwork, "The replication user uses caching_sha2_password: the replica needs SOURCE_SSL=1 or GET_SOURCE_PUBLIC_KEY=1."},
	1593:  {kindIdentity, "The source and the replica have the same server_id or server_uuid."},
	13117: {kindIdentity, "The source and the replica have the same server_id or server_uuid."},
}

// explainSQL explains an SQL thread error.
func explainSQL(errno int, msg string) explanation {
	if e, ok := sqlErrors[errno]; ok {
		return e
	}
	// MySQL 8.0 reports a worker failure as 1062/1032... in the worker table, but the coordinator error can be
	// "Coordinator stopped because there were error(s) in the worker(s)" (13146 / 1756).
	for code, e := range sqlErrors {
		if strings.Contains(msg, "Error_code: "+itoa(code)) || strings.Contains(msg, "error code: "+itoa(code)) ||
			strings.Contains(msg, "Error_code: MY-"+pad6(code)) {
			return e
		}
	}
	return explanation{kindOther, ""}
}

// explainIO explains an IO thread error.
func explainIO(errno int, msg string) explanation {
	low := strings.ToLower(msg)
	if errno == 1236 || errno == 13114 {
		switch {
		case strings.Contains(low, "purged"):
			return explanation{kindPurged, "The source has purged binary logs that hold transactions the replica still needs. The replica cannot continue from this source: it has to be rebuilt, or pointed at a server that still has them."}
		case strings.Contains(low, "more gtids") || strings.Contains(low, "has more") || strings.Contains(low, "ahead"):
			return explanation{kindAhead, "The replica has transactions the source does not have: errant transactions on the replica, or the source lost transactions (restored from a backup, or RESET MASTER)."}
		case strings.Contains(low, "server_id") || strings.Contains(low, "server ids"):
			return explanation{kindIdentity, "The source and the replica have the same server_id."}
		}
		return explanation{kindOther, "The source cannot send the binary log the replica asked for."}
	}
	if e, ok := ioErrors[errno]; ok {
		return e
	}
	if strings.Contains(low, "uuid") && strings.Contains(low, "equal") {
		return explanation{kindIdentity, "The source and the replica have the same server_uuid."}
	}
	return explanation{kindOther, ""}
}

func itoa(n int) string { return strconv.Itoa(n) }

func pad6(n int) string { return fmt.Sprintf("%06d", n) }
