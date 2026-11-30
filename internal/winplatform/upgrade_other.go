//go:build !windows

package winplatform

import "errors"

type UpgradeStageOptions struct {
	NewBinaryPath string
	ExpectedSHA   string
	ManifestPath  string
	PubKeyHex     string
}

func VerifyUpgradeBinary(_ UpgradeStageOptions) error {
	return errors.New("self-upgrade binary verification is only supported on Windows hosts")
}

func StageSelfUpgrade(_ UpgradeStageOptions) (int, error) {
	return 0, errors.New("self-upgrade watchdog is only supported on Windows hosts")
}

func RunUpgradeWatchdog(_, _ string, _ int, _ string) error {
	return errors.New("upgrade watchdog is only supported on Windows")
}
