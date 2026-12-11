//go:build windows

package audit

// appendFlag is empty on Windows. Go turns O_APPEND there into FILE_APPEND_DATA without FILE_WRITE_DATA, and a handle like
// that cannot truncate the file (SetEndOfFile needs write access), so the line of a failed fsync could not be taken back and
// the log would go down. The file is opened for writing and the offset is set to the end instead; the log is the only writer
// (the state directory is locked), so nothing else can write in between.
const appendFlag = 0
