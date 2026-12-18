//go:build !unix

package platform

func isLocalProcessAlive(pid int) bool {
	return pid > 0
}
