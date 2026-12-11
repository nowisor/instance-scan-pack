// Read-only: safe for production use
//
// nowisor bundle tool v2.6.1 - emits nowisor-scan-bundle schema 2
// Paste-into-Background-Script offline mode: no connection, no credentials.
//
// The fifth install-free sensor in tools/. Performs, inside your instance,
// the SAME reads the nowisor advisor makes over the REST Table API when an
// instance is connected, and prints them one section per line - the lines
// you save as nowisor-scan-bundle.json and upload (Instances > Upload
// results). The advisor replays these reads through the code a connected
// scan runs; nothing here scores, correlates or judges.
// Nothing is derived: every read is printed as the Table API would have
// answered it, encoded smaller (rows column by column, a reference as its
// value, a record's package once per read) and decoded exactly by the
// advisor. Two reads the advisor asks for are made narrower or without a
// column nothing uses; the advisor declares both.
//
// TIME: no read starts after 240 s (CAP_MS). A read not reached is recorded
// as not read, and the advisor reports its checks UNKNOWN, never passed.
// Since pack 1.4.6 the transaction-log reads (READ_TRANSACTION_LOG, below)
// are the last section and off as shipped: one took 415 s on an instance.
//
// SESSION (pack 1.4.7): run it from an admin session, in the global scope,
// without impersonation. Before any read the script checks the session it
// runs in and prints one "session" line. Outside the global scope it stops
// at its first line, having read nothing. A capture is partial when the
// session is not an admin's, is impersonating, is refused one of four
// tables, or is given fewer rows than the instance counts on a read of
// properties by name. The script says so in plain words and goes on. Rows
// the session is not given are missing from the capture, so its results
// are incomplete: run it again from an admin session.
// An admin is given fewer property rows than the instance counts when it
// walks them all: that count is recorded as a fact and decides nothing.
// It cannot tell whether "Execute in sandbox?" is ticked: leave it unticked.
//
// WHAT IS IN THE FILE (review it before you send it)
// Configuration property values - except password-type and secret-shaped
// values, which are replaced by "[redacted]" HERE, before anything is printed.
// ACL script and condition text, copied as-is. The users holding admin and
// security_admin (username, full name, last login). Scheduled-job run-as
// accounts. OAuth application names. Knowledge base titles. MID Server
// hostnames. Table and field metadata, plugin and application inventory.
// Since pack 1.4.0, the AI agent surface: agent definitions with their role
// and instruction text (copied as-is, like ACL scripts), tool definitions by
// name, type and target table (no script text), the tools each agent uses
// and the inputs it passes them (secret-shaped parameter values replaced by
// "[redacted]" HERE),
// teams, use cases and their triggers, MCP servers and the tools they expose,
// external agent providers, the user names of AI and machine identities and
// which of them hold admin or security_admin, and a row count of each AI table
// the Table API does not serve.
// Since pack 1.4.2, Security Center (Instance Scan) results: whether Security
// Center is installed and its version, the hardening compliance score, the
// native scans (number, state, type, finding count, duration, date), the
// check inventory (name, active, category, priority, class - never a check's
// code), and for the newest completed scan which check each finding is for
// and whether it is muted, the checks it executed and its category scores.
// It reads what an earlier scan left; it never starts one.
// Since pack 1.4.5, the REST API gate: the four REST_Endpoint ACLs that gate
// the Table, Aggregate, Attachment and Import Set APIs (name, active, last
// update, origin), the role on each, and a count of active users outside the
// global domain where users carry a domain - a count only, no user record.
// Since pack 1.4.7, the session the script ran in: whether it holds admin,
// its scope, whether it is impersonating, how many configuration properties
// it can see of how many exist, and which of four tables refuse it - no user
// data beyond the run-by account. And the name of each ACL operation the
// rules it read refer to by id.
// Since pack 1.4.8, what can grant a role: the create and write ACLs on the
// four role-grant tables (name, operation, decision type, origin, whether
// each has a script or a condition - in these reads,
// never the script or condition text),
// the roles those ACLs name, the user names of the active users who hold
// such a role, the groups that hold admin, which roles contain which, and
// the client-callable script includes and scripted REST operations whose
// script names one of those tables or a longer name that contains it
// (name and origin, and which of them name the table itself - never the
// script).
// Since pack 1.4.9, also the groups that hold security_admin, and - by
// id only - which of those ACLs have a script, and which have a script
// that is exactly a constant false (and which have none). In these four
// reads the script is in the query's condition and is not read out. The
// file as a whole does carry ACL script text (above): the ACL checks read it.
// An id the instance returns goes into a later query only when it is a
// sys_id.
// For those ACLs, script includes and operations, the user name of the
// record's creator, which the origin rule takes as one of its inputs. For
// the ACLs and script includes in the global package, whether that creator
// is a user on this instance: a read of sys_user by those names that
// returns the user name and nothing else.
// No ticket, CMDB or end-user records.
//
// INTEGRITY
// Each printed line's JSON is canonical (keys sorted at every depth, no
// whitespace); `sha256` is the SHA-256 of "<section> <sha256 of the line>\n"
// over every line, in order, and the end line carries it. The advisor
// recomputes it and refuses a file that does not match: edit nothing between
// here and the upload. The hash is printed below and appears on every report as the
// integrity reference; the printed run-by account and instance ID are the
// attribution.
//
// Run it as an admin. Every read is a GlideRecordSecure query (the rows the
// running user may read) or a GlideAggregate count - except the check reads
// added in pack 1.3.9 (the exposure, private-scope, typed dictionary and
// upgrade-history reads), pack 1.3.10 (the origin fields on the ACL,
// script-include, job and dictionary reads, the four counted dynamic-code
// pattern reads, the table-origin read and the knowledge-base reads) and
// pack 1.4.0 (the paged AI-surface reads), pack 1.4.2 (the Security
// Center reads), pack 1.4.5 (the REST API gate reads and the user count)
// and pack 1.4.8 (the routes-to-admin reads),
// which are plain GlideRecord
// queries: an admin's GlideRecordSecure query drops
// rows, so the read comes back short of its total. The 500-row empty-ACL
// summary read also carries origin fields since 1.3.10 but stays a
// GlideRecordSecure query with no total, so the advisor treats it as a floor
// ("at least N"), never the whole set. The mixed state is deliberate until
// the in-instance read plan is redesigned. Nothing is written.
//
// Verified identifiers: the tables and fields are the ones the advisor's
// connected scan reads (published at nowisor.com/access), no others.
//
// ES5-only (Rhino ES0). ASCII-only, short lines, one statement per line.

