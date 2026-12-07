//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const detachedProcess = 0x00000008

func platformInstallUpgrade(targetOS, archivePath, targetExe string, autoBackup bool, stopFn func(), smokeCheck func(string) error) (string, error) {
	switch targetOS {
	case "windows", "":
		return installWindowsFromZip(archivePath, targetExe, autoBackup, stopFn, smokeCheck)
	case "linux":
		return "", installLinuxFromTarGz(archivePath, targetExe, autoBackup, stopFn, smokeCheck)
	default:
		return "", fmt.Errorf("Windows 平台不支持直接安装 %s 安装包", targetOS)
	}
}

func (s *Server) triggerSelfRestart(targetExe, oldPath string) error {
	s.closeHTTP()

	if strings.ContainsAny(targetExe+oldPath, "\"\r\n") {
		return fmt.Errorf("可执行文件路径包含非法字符")
	}

	dir := filepath.Dir(targetExe)
	var oldCleanupLine string
	if oldPath != "" {
		oldCleanupLine = fmt.Sprintf("if exist \"%s\" del /f /q \"%s\" >nul 2>&1\r\n", oldPath, oldPath)
	}
	socksOld := filepath.Join(dir, "socksproxy.exe.old")
	socksOldLine := fmt.Sprintf("if exist \"%s\" del /f /q \"%s\" >nul 2>&1\r\n", socksOld, socksOld)

	script := fmt.Sprintf("@echo off\r\nping -n 3 127.0.0.1 >nul\r\n%s%sstart \"\" /d \"%s\" \"%s\" app-start\r\ndel /f /q \"%%~f0\" >nul 2>&1\r\n",
		oldCleanupLine, socksOldLine, dir, targetExe)

	tmpBat, err := os.CreateTemp("", "urnetd-restart-*.cmd")
	if err != nil {
		return err
	}
	batPath := tmpBat.Name()
	if _, err := tmpBat.WriteString(script); err != nil {
		tmpBat.Close()
		_ = os.Remove(batPath)
		return err
	}
	if err := tmpBat.Close(); err != nil {
		_ = os.Remove(batPath)
		return err
	}

	cmd := exec.Command("cmd.exe", "/c", batPath)
	cmd.Dir = dir
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: createNewProcessGroup | detachedProcess,
		HideWindow:    true,
	}
	if err := cmd.Start(); err != nil {
		_ = os.Remove(batPath)
		return fmt.Errorf("启动 Windows 重启脚本失败: %w", err)
	}

	go func() {
		time.Sleep(150 * time.Millisecond)
		os.Exit(0)
	}()
	return nil
}

func restartServiceIfActive(_ string) bool {
	return false
}

func cleanupOldWindowsBinary() {
	exe := selfPath()
	if exe == "" || exe == "urnetd" {
		return
	}
	_ = os.Remove(exe + ".old")
	_ = os.Remove(filepath.Join(filepath.Dir(exe), "socksproxy.exe.old"))
}
