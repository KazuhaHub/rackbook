package apierr_test

import (
	"errors"
	"testing"

	"github.com/kazuhahub/rackbook/internal/apierr"
	"github.com/kazuhahub/rackbook/internal/edit"
)

// An unexpected error on one item must not reach the caller as a problem of the
// request: it would show the server's own message and not be logged.
func TestAnInternalErrorOfOneItemMakesTheBatchInternal(t *testing.T) {
	info := apierr.Classify(&edit.BatchError{Items: []edit.ItemError{
		{Index: 0, Err: edit.ErrBadRequest},
		{Index: 1, Err: errors.New("disk on fire at /srv/data")},
	}})
	if info.Status != 500 || info.Code != "internal" || info.Message != "internal error" || info.Extra != nil {
		t.Fatalf("%+v", info)
	}
}
