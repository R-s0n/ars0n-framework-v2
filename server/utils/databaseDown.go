package utils

import (
	"errors"
	"log"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrDatabaseUnavailable is an identity check that could not be made. It says nothing about the
// session or token, so the caller must not be told that it is not valid.
var ErrDatabaseUnavailable = errors.New("the database is not answering")

// DatabaseUnavailable reports whether err means that the database gave no answer. An error that the
// server itself sent is an answer, unless it says that it is shutting down, starting or full.
func DatabaseUnavailable(err error) bool {
	if err == nil || errors.Is(err, pgx.ErrNoRows) {
		return false
	}
	var fromServer *pgconn.PgError
	if errors.As(err, &fromServer) {
		for _, class := range []string{"08", "53", "57P"} {
			if strings.HasPrefix(fromServer.Code, class) {
				return true
			}
		}
		return false
	}
	var badValue pgx.ScanArgError
	return !errors.As(err, &badValue)
}

// WriteDatabaseUnavailable tells the client to try again later. The browser keeps its session on this code.
func WriteDatabaseUnavailable(w http.ResponseWriter) {
	WriteError(w, http.StatusServiceUnavailable, "database_unavailable", "The database is not answering. Try again in a moment.")
}

// WriteDatabaseError answers a failed query: 503 while the database is away, else 500 with message.
func WriteDatabaseError(w http.ResponseWriter, err error, message string) {
	log.Printf("[ERROR] %s: %v", message, err)
	if DatabaseUnavailable(err) {
		WriteDatabaseUnavailable(w)
		return
	}
	WriteError(w, http.StatusInternalServerError, "db_error", message)
}

// WriteTargetLookupFailed answers a request whose access to a target could not be checked.
func WriteTargetLookupFailed(w http.ResponseWriter, err error) {
	if DatabaseUnavailable(err) {
		WriteDatabaseUnavailable(w)
		return
	}
	WriteError(w, http.StatusForbidden, "target_access_denied", "Cannot verify access to scope target")
}
