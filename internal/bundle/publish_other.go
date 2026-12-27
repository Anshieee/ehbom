//go:build !linux && !darwin

package bundle

func exclusive(fd int, old, to string) error { return ErrIO }
