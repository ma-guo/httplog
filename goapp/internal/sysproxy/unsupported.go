//go:build !darwin && !windows && !linux

package sysproxy

import "fmt"

const platformName = "unsupported"

type unsupportedManager struct{}

func newPlatform() platformManager { return unsupportedManager{} }

func (unsupportedManager) listServices() ([]string, error) {
	return nil, fmt.Errorf("当前平台不支持自动设置系统代理")
}
func (unsupportedManager) snapshotService(string) (ServiceState, error) {
	return ServiceState{}, fmt.Errorf("当前平台不支持自动设置系统代理")
}
func (unsupportedManager) apply([]string, string, int) error {
	return fmt.Errorf("当前平台不支持自动设置系统代理")
}
func (unsupportedManager) restore(map[string]ServiceState) error {
	return fmt.Errorf("当前平台不支持自动设置系统代理")
}
