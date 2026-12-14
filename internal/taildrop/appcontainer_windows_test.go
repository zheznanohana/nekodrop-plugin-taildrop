package taildrop

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/zheznanohana/nekodrop-plugin-taildrop/internal/npp"
)

func TestAppContainerTSNetStartNoAccessDenied(t *testing.T) {
	if os.Getenv("NEKODROP_TAILDROP_AC_CHILD") == "1" {
		dataDir := os.Getenv("NEKODROP_TAILDROP_AC_DATA")
		saveDir := os.Getenv("NEKODROP_TAILDROP_AC_SAVE")
		var logBuf syncBuffer
		logger := npp.NewLogger(&logBuf, npp.NewSecretRedactor())
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		client, closer, err := StartTSNetNode(ctx, Config{
			Hostname:    "ac-probe",
			ControlURL:  "http://127.0.0.1:1",
			PollSeconds: 5,
		}, Options{
			DeviceName: "AppContainerTest",
			DataFolder: dataDir,
			SaveFolder: saveDir,
		}, logger.Printf)
		if err != nil {
			t.Fatalf("StartTSNetNode inside AppContainer failed: %v\nlogs:\n%s", err, logBuf.buf.String())
		}
		if _, err := client.Status(ctx); err != nil {
			_ = closer.Close()
			t.Fatalf("Status inside AppContainer: %v", err)
		}
		if err := closer.Close(); err != nil {
			t.Fatalf("Close inside AppContainer (1st run): %v", err)
		}

		// Second start on the same --data dir exercises overwriting an existing tailscaled.state inside AppContainer.
		client2, closer2, err := StartTSNetNode(ctx, Config{
			Hostname:    "ac-probe",
			ControlURL:  "http://127.0.0.1:1",
			PollSeconds: 5,
		}, Options{
			DeviceName: "AppContainerTest",
			DataFolder: dataDir,
			SaveFolder: saveDir,
		}, logger.Printf)
		if err != nil {
			t.Fatalf("StartTSNetNode (2nd run) inside AppContainer failed: %v\nlogs:\n%s", err, logBuf.buf.String())
		}
		defer func() { _ = closer2.Close() }()
		if _, err := client2.Status(ctx); err != nil {
			t.Fatalf("Status inside AppContainer (2nd run): %v", err)
		}
		if strings.Contains(logBuf.buf.String(), "Access is denied") {
			t.Fatalf("Access is denied in AppContainer tsnet logs:\n%s", logBuf.buf.String())
		}
		return
	}

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	tmpDir := t.TempDir()
	appDir := filepath.Join(tmpDir, "app")
	dataDir := filepath.Join(tmpDir, "data")
	saveDir := filepath.Join(tmpDir, "save")
	for _, d := range []string{appDir, dataDir, saveDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("MkdirAll(%s): %v", d, err)
		}
	}

	childExe := filepath.Join(appDir, filepath.Base(exePath))
	exeBytes, err := os.ReadFile(exePath)
	if err != nil {
		t.Fatalf("ReadFile(exe): %v", err)
	}
	if err := os.WriteFile(childExe, exeBytes, 0o755); err != nil {
		t.Fatalf("WriteFile(childExe): %v", err)
	}

	containerName := "nekodrop.test.taildrop.ac." + filepath.Base(tmpDir)
	if len(containerName) > 64 {
		containerName = containerName[:64]
	}

	userenv := windows.NewLazySystemDLL("userenv.dll")
	createAC := userenv.NewProc("CreateAppContainerProfile")
	deriveAC := userenv.NewProc("DeriveAppContainerSidFromAppContainerName")
	deleteAC := userenv.NewProc("DeleteAppContainerProfile")

	name16, _ := windows.UTF16PtrFromString(containerName)
	disp16, _ := windows.UTF16PtrFromString("nekodrop taildrop test")
	desc16, _ := windows.UTF16PtrFromString("nekodrop taildrop regression test")

	var acSid *windows.SID
	r1, _, _ := createAC.Call(
		uintptr(unsafe.Pointer(name16)),
		uintptr(unsafe.Pointer(disp16)),
		uintptr(unsafe.Pointer(desc16)),
		0, 0,
		uintptr(unsafe.Pointer(&acSid)),
	)
	const hrAlreadyExists = 0x800700B7
	if uint32(r1) == hrAlreadyExists {
		r2, _, _ := deriveAC.Call(uintptr(unsafe.Pointer(name16)), uintptr(unsafe.Pointer(&acSid)))
		if r2 != 0 {
			t.Fatalf("DeriveAppContainerSidFromAppContainerName failed: 0x%x", r2)
		}
	} else if r1 != 0 {
		t.Fatalf("CreateAppContainerProfile failed: 0x%x", r1)
	}
	defer func() {
		_, _, _ = deleteAC.Call(uintptr(unsafe.Pointer(name16)))
		if acSid != nil {
			_ = windows.FreeSid(acSid)
		}
	}()

	// Match ModuleSandbox.cs ACLs: ALL APPLICATION PACKAGES RX on appDir, Modify|Synchronize on dataDir/saveDir (NO WRITE_DAC).
	grantACL(t, appDir, "S-1-15-2-1", "(OI)(CI)RX")
	grantACL(t, dataDir, acSid.String(), "(OI)(CI)(M)")
	grantACL(t, saveDir, acSid.String(), "(OI)(CI)(M)")

	// Grant S-1-15-3-1 (InternetClient) & S-1-15-3-3 (PrivateNetworkClientServer)
	cap1, err := windows.StringToSid("S-1-15-3-1")
	if err != nil {
		t.Fatalf("StringToSid: %v", err)
	}
	cap2, err := windows.StringToSid("S-1-15-3-3")
	if err != nil {
		t.Fatalf("StringToSid: %v", err)
	}

	type sidAndAttributes struct {
		Sid        *windows.SID
		Attributes uint32
	}
	type securityCapabilities struct {
		AppContainerSid *windows.SID
		Capabilities    *sidAndAttributes
		CapabilityCount uint32
		Reserved        uint32
	}
	caps := []sidAndAttributes{
		{Sid: cap1, Attributes: 4},
		{Sid: cap2, Attributes: 4},
	}
	sc := securityCapabilities{
		AppContainerSid: acSid,
		Capabilities:    &caps[0],
		CapabilityCount: uint32(len(caps)),
	}

	attrList, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		t.Fatalf("NewProcThreadAttributeList: %v", err)
	}
	defer attrList.Delete()

	const procThreadAttributeSecurityCapabilities = 0x00020009
	if err := attrList.Update(
		procThreadAttributeSecurityCapabilities,
		unsafe.Pointer(&sc),
		unsafe.Sizeof(sc),
	); err != nil {
		t.Fatalf("attrList.Update: %v", err)
	}

	var stdoutR, stdoutW windows.Handle
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
	if err := windows.CreatePipe(&stdoutR, &stdoutW, &sa, 0); err != nil {
		t.Fatalf("CreatePipe: %v", err)
	}
	defer windows.CloseHandle(stdoutR)
	_ = windows.SetHandleInformation(stdoutR, windows.HANDLE_FLAG_INHERIT, 0)

	cmdLine16, _ := windows.UTF16PtrFromString(`"` + childExe + `" -test.v -test.run=^TestAppContainerTSNetStartNoAccessDenied$`)
	appDir16, _ := windows.UTF16PtrFromString(appDir)

	env := append(os.Environ(),
		"NEKODROP_TAILDROP_AC_CHILD=1",
		"NEKODROP_TAILDROP_AC_DATA="+dataDir,
		"NEKODROP_TAILDROP_AC_SAVE="+saveDir,
		"TEMP="+dataDir,
		"TMP="+dataDir,
	)
	var envBlock []uint16
	for _, e := range env {
		u16, _ := windows.UTF16FromString(e)
		envBlock = append(envBlock, u16...)
	}
	envBlock = append(envBlock, 0)

	var si windows.StartupInfoEx
	si.StartupInfo.Cb = uint32(unsafe.Sizeof(si))
	si.StartupInfo.Flags = windows.STARTF_USESTDHANDLES
	si.StartupInfo.StdOutput = stdoutW
	si.StartupInfo.StdErr = stdoutW
	si.ProcThreadAttributeList = attrList.List()

	var pi windows.ProcessInformation
	flags := uint32(windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_NO_WINDOW | windows.CREATE_UNICODE_ENVIRONMENT)
	if err := windows.CreateProcess(
		nil,
		cmdLine16,
		nil,
		nil,
		true,
		flags,
		&envBlock[0],
		appDir16,
		&si.StartupInfo,
		&pi,
	); err != nil {
		windows.CloseHandle(stdoutW)
		t.Fatalf("CreateProcess in AppContainer: %v", err)
	}
	windows.CloseHandle(stdoutW)
	defer windows.CloseHandle(pi.Process)
	defer windows.CloseHandle(pi.Thread)

	var out bytes.Buffer
	doneRead := make(chan struct{})
	go func() {
		defer close(doneRead)
		buf := make([]byte, 4096)
		for {
			var n uint32
			if err := windows.ReadFile(stdoutR, buf, &n, nil); err != nil || n == 0 {
				break
			}
			out.Write(buf[:n])
		}
	}()

	event, err := windows.WaitForSingleObject(pi.Process, 25_000)
	if err != nil || event != windows.WAIT_OBJECT_0 {
		_ = windows.TerminateProcess(pi.Process, 1)
		t.Fatalf("child AppContainer process timed out or failed wait (event=%d err=%v)", event, err)
	}
	<-doneRead

	var exitCode uint32
	if err := windows.GetExitCodeProcess(pi.Process, &exitCode); err != nil {
		t.Fatalf("GetExitCodeProcess: %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("AppContainer child test failed (exit=%d):\n%s", exitCode, out.String())
	}
}

func grantACL(t *testing.T, path, sidStr, perm string) {
	t.Helper()
	cmd := exec.Command("icacls", path, "/grant", "*"+sidStr+":"+perm)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("icacls %s failed: %v\n%s", path, err, string(out))
	}
}
