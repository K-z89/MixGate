//go:build !linux

package classicvpn

func NewDefaultDriver() Driver {
	return NewMemoryDriver()
}
