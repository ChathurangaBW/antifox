// Command redact-activity masks credentials in activity text that was stored
// before write-time redaction existed. It is a dry run by default and updates
// only summary/detail text, never ids, tools, timestamps or error flags.
//
//	go run ./scripts/redact-activity                 # count matches
//	go run ./scripts/redact-activity -apply          # write redacted text
package main

import (
	"database/sql"
	"flag"
	"fmt"
	"os"

	"antifox/db"
)

func main() {
	apply := flag.Bool("apply", false, "write redacted text (default: dry run)")
	dsn := flag.String("dsn", os.Getenv("ANTIFOX_PG_DSN"), "PostgreSQL DSN (default: ANTIFOX_PG_DSN)")
	flag.Parse()
	if *dsn == "" {
		fmt.Fprintln(os.Stderr, "redact-activity: no DSN (pass -dsn or set ANTIFOX_PG_DSN)")
		os.Exit(2)
	}
	// Application startup runs migrations and seeds data, even on an existing DB.
	conn, err := sql.Open("pgx", *dsn)
	if err != nil {
		fmt.Fprintln(os.Stderr, "redact-activity:", err)
		os.Exit(1)
	}
	defer conn.Close()
	d := &db.DB{DB: conn}
	scanned, matched, err := d.RedactActivityHistory(!*apply)
	if err != nil {
		fmt.Fprintln(os.Stderr, "redact-activity:", err)
		os.Exit(1)
	}
	mode := "dry-run"
	if *apply {
		mode = "applied"
	}
	fmt.Printf("%s: scanned=%d matched=%d\n", mode, scanned, matched)
	if !*apply && matched > 0 {
		fmt.Println("no rows changed; rerun with -apply to write the redacted text")
	}
}
