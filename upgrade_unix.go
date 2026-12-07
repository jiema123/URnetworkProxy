//go:build darwin || linux

package main

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

func platformInstallUpgrade(targetOS, archivePath, targetExe string, autoBackup bool, stopFn func(), smokeCheck func(string) error) (string, error) {
	switch targetOS {
	case "darwin":
		return "", installMacOSFromDMG(archivePath, targetExe, autoBackup, stopFn, smokeCheck)
	case "linux":
		return "", installLinuxFromTarGz(archivePath, targetExe, autoBackup, stopFn, smokeCheck)
	case "windows":
		return installWindowsFromZip(archivePath, targetExe, autoBackup, stopFn, smokeCheck)
	default:
		return "", fmt.Errorf("不支持的目标平台: %s", targetOS)
	}
}

func parseHdiutilMountPoint(plistXML []byte) (string, error) {
	dec := xml.NewDecoder(bytes.NewReader(plistXML))
	var currentKey string
	expectMountPoint := false
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch el := tok.(type) {
		case xml.StartElement:
			switch el.Name.Local {
			case "key":
				var k string
				if err := dec.DecodeElement(&k, &el); err == nil {
					currentKey = strings.TrimSpace(k)
					expectMountPoint = (currentKey == "mount-point")
				}
			case "string":
				if expectMountPoint {
					var val string
					if err := dec.DecodeElement(&val, &el); err == nil {
						val = strings.TrimSpace(val)
						if val != "" {
							return val, nil
						}
					}
					expectMountPoint = false
				}
			default:
				expectMountPoint = false
			}
		}
	}
	return "", errors.New("未从 hdiutil plist 输出中解析到 mount-point")
}

func mountDMG(dmgPath string) (mountPoint string, detach func(), err error) {
	out, err := exec.Command("hdiutil", "attach", "-nobrowse", "-readonly", "-plist", dmgPath).CombinedOutput()
	if err != nil {
		return "", nil, fmt.Errorf("挂载 DMG 失败: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	mp, err := parseHdiutilMountPoint(out)
	if err != nil {
		return "", nil, err
	}
	detach = func() {
		if err := exec.Command("hdiutil", "detach", mp).Run(); err != nil {
			_ = exec.Command("hdiutil", "detach", mp, "-force").Run()
		}
	}
	return mp, detach, nil
}

func findAppInMount(mountPoint string) (string, error) {
	preferred := filepath.Join(mountPoint, "URnetwork Console.app")
	if st, err := os.Lstat(preferred); err == nil && st.IsDir() && st.Mode()&os.ModeSymlink == 0 {
		return preferred, nil
	}
	entries, err := os.ReadDir(mountPoint)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if strings.HasSuffix(strings.ToLower(e.Name()), ".app") && e.IsDir() && e.Type()&os.ModeSymlink == 0 {
			return filepath.Join(mountPoint, e.Name()), nil
		}
	}
	return "", errors.New("DMG 内未找到 .app 应用包")
}

func copyAppBundle(srcApp, dstApp string) error {
	_ = os.RemoveAll(dstApp)
	if out, err := exec.Command("ditto", srcApp, dstApp).CombinedOutput(); err != nil {
		// 回退使用 cp -pR
		if out2, err2 := exec.Command("cp", "-pR", srcApp, dstApp).CombinedOutput(); err2 != nil {
			return fmt.Errorf("复制应用包失败: %v (%s / %s)", err2, strings.TrimSpace(string(out)), strings.TrimSpace(string(out2)))
		}
	}
	_ = exec.Command("xattr", "-dr", "com.apple.quarantine", dstApp).Run()
	return nil
}

func installMacOSFromDMG(dmgPath, targetExe string, autoBackup bool, stopFn func(), smokeCheck func(string) error) error {
	mp, detach, err := mountDMG(dmgPath)
	if err != nil {
		return err
	}
	defer detach()

	srcApp, err := findAppInMount(mp)
	if err != nil {
		return err
	}
	srcUrnetd := filepath.Join(srcApp, "Contents", "MacOS", "urnetd")
	if st, err := os.Lstat(srcUrnetd); err != nil || !st.Mode().IsRegular() {
		return errors.New("DMG 应用包内缺少 Contents/MacOS/urnetd")
	}
	if smokeCheck != nil {
		if err := smokeCheck(srcUrnetd); err != nil {
			return err
		}
	}

	if stopFn != nil {
		stopFn()
	}

	if appBundle := detectMacAppBundle(targetExe); appBundle != "" {
		parentDir := filepath.Dir(appBundle)
		stageApp := filepath.Join(parentDir, ".urnetd-upgrade-stage.app")
		defer os.RemoveAll(stageApp)
		if err := copyAppBundle(srcApp, stageApp); err != nil {
			return err
		}

		backupPath := appBundle + ".bak"
		if !autoBackup {
			backupPath = filepath.Join(parentDir, ".urnetd-upgrade-old.app")
		}
		_ = os.RemoveAll(backupPath)

		movedOld := false
		if _, err := os.Stat(appBundle); err == nil {
			if err := os.Rename(appBundle, backupPath); err != nil {
				return fmt.Errorf("备份原应用包失败: %w", err)
			}
			movedOld = true
		}
		if err := os.Rename(stageApp, appBundle); err != nil {
			if movedOld {
				_ = os.Rename(backupPath, appBundle)
			}
			return fmt.Errorf("替换应用包失败: %w", err)
		}
		if !autoBackup && movedOld {
			_ = os.RemoveAll(backupPath)
		}
		return nil
	}

	// 独立二进制形态：从 .app 内提取 urnetd 与 socksproxy 原子替换当前目录对应文件
	if err := atomicReplaceFile(srcUrnetd, targetExe, 0o755, autoBackup); err != nil {
		return fmt.Errorf("替换 urnetd 失败: %w", err)
	}
	srcSocks := filepath.Join(srcApp, "Contents", "Resources", "socksproxy")
	if st, err := os.Lstat(srcSocks); err == nil && st.Mode().IsRegular() {
		socksDst := filepath.Join(filepath.Dir(targetExe), "socksproxy")
		if err := atomicReplaceFile(srcSocks, socksDst, 0o755, autoBackup); err != nil {
			return fmt.Errorf("替换 socksproxy 失败: %w", err)
		}
	}
	return nil
}

func envWithoutKey(key string) []string {
	prefix := key + "="
	env := os.Environ()
	out := make([]string, 0, len(env))
	for _, e := range env {
		if strings.HasPrefix(e, prefix) {
			continue
		}
		out = append(out, e)
	}
	return out
}

func startDetachedCommand(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Env = envWithoutKey("__CFBundleIdentifier")
	cmd.Stdin = nil
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd.Start()
}

func (s *Server) triggerSelfRestart(targetExe, _ string) error {
	s.closeHTTP()

	if runtime.GOOS == "darwin" {
		target := fmt.Sprintf("gui/%d/%s", os.Getuid(), urnetdLabel)
		if exec.Command("launchctl", "print", target).Run() == nil {
			if err := startDetachedCommand("/bin/sh", "-c", `sleep 0.7; launchctl kickstart -k "$1"`, "_", target); err == nil {
				go func() {
					time.Sleep(150 * time.Millisecond)
					os.Exit(0)
				}()
				return nil
			}
		}
	}

	if runtime.GOOS == "linux" {
		if exec.Command("systemctl", "--user", "is-active", "--quiet", "urnetd.service").Run() == nil {
			if err := startDetachedCommand("/bin/sh", "-c", `sleep 0.7; systemctl --user restart urnetd.service`); err == nil {
				go func() {
					time.Sleep(150 * time.Millisecond)
					os.Exit(0)
				}()
				return nil
			}
		}
	}

	if err := startDetachedCommand("/bin/sh", "-c", `sleep 0.8; exec "$1" app-start`, "_", targetExe); err != nil {
		return fmt.Errorf("拉起新进程失败: %w", err)
	}
	go func() {
		time.Sleep(150 * time.Millisecond)
		os.Exit(0)
	}()
	return nil
}

func restartServiceIfActive(_ string) bool {
	if runtime.GOOS == "darwin" {
		target := fmt.Sprintf("gui/%d/%s", os.Getuid(), urnetdLabel)
		if exec.Command("launchctl", "print", target).Run() == nil {
			return exec.Command("launchctl", "kickstart", "-k", target).Run() == nil
		}
		return false
	}
	if runtime.GOOS == "linux" {
		if exec.Command("systemctl", "--user", "is-active", "--quiet", "urnetd.service").Run() == nil {
			return exec.Command("systemctl", "--user", "restart", "urnetd.service").Run() == nil
		}
	}
	return false
}

func cleanupOldWindowsBinary() {}
