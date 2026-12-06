//go:build !windows

package audit

import "os"

// appendFlag makes every write go to the end of the file, whatever the offset.
const appendFlag = os.O_APPEND
