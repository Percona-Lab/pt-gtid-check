package gtidcheck

import "strings"

// Statement builders. MySQL renamed the replication statements in 8.0.22 (START/STOP REPLICA) and 8.0.23
// (CHANGE REPLICATION SOURCE TO), and RESET MASTER in 8.2 (RESET BINARY LOGS AND GTIDS); the old forms were removed
// in 8.4. MariaDB still accepts SLAVE and names a connection right after it.

func replicaWord(st State) string {
	if st.Flavor == MySQL && st.AtLeast(8, 0, 22) {
		return "REPLICA"
	}
	return "SLAVE"
}

// threadStatement builds START/STOP REPLICA [thread] for a channel. thread is "", "IO_THREAD" or "SQL_THREAD".
func threadStatement(st State, verb, thread string, c Channel) string {
	parts := []string{verb, replicaWord(st)}
	if st.Flavor == MariaDB {
		if c.Name != "" {
			parts = append(parts, quoteString(c.Name))
		}
		if thread != "" {
			parts = append(parts, thread)
		}
		return strings.Join(parts, " ")
	}
	if thread != "" {
		parts = append(parts, thread)
	}
	return strings.Join(parts, " ") + forChannel(c)
}

func forChannel(c Channel) string {
	if c.Name == "" {
		return ""
	}
	return " FOR CHANNEL " + quoteString(c.Name)
}

func startStatement(st State, thread string, c Channel) string {
	return threadStatement(st, "START", thread, c)
}

func stopStatement(st State, thread string, c Channel) string {
	return threadStatement(st, "STOP", thread, c)
}

// autoPositionStatement turns on GTID auto-positioning for a channel.
func autoPositionStatement(st State, c Channel) string {
	if st.Flavor == MariaDB {
		conn := ""
		if c.Name != "" {
			conn = " " + quoteString(c.Name)
		}
		return "CHANGE MASTER" + conn + " TO MASTER_USE_GTID = slave_pos"
	}
	if st.AtLeast(8, 0, 23) {
		return "CHANGE REPLICATION SOURCE TO SOURCE_AUTO_POSITION = 1" + forChannel(c)
	}
	return "CHANGE MASTER TO MASTER_AUTO_POSITION = 1" + forChannel(c)
}

func resetBinlogsStatement(st State) string {
	if st.Flavor == MySQL && st.AtLeast(8, 2, 0) {
		return "RESET BINARY LOGS AND GTIDS"
	}
	return "RESET MASTER"
}

// emptyTransactions commits an empty transaction for each GTID, which marks it as done.
func emptyTransactions(gtids []string) []string {
	var out []string
	for _, g := range gtids {
		out = append(out, "SET GTID_NEXT = "+quoteString(g), "BEGIN", "COMMIT")
	}
	return append(out, "SET GTID_NEXT = 'AUTOMATIC'")
}
