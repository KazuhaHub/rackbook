//go:build !linux

package main

import "errors"

func collect(*Config, string) error {
	return errors.New("collect is not supported on this system (Linux only)")
}
