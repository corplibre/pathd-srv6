//go:build !linux

package installer

// NewBackend has no production implementation off Linux: the
// daemon's installer speaks rtnetlink. Off-platform builds keep
// the rest of the daemon (and the installer's logic tests, which
// use a fake backend) fully usable.
func NewBackend(string) (Backend, error) {
	return nil, ErrUnsupported
}
